#![allow(clippy::not_unsafe_ptr_arg_deref)]
use mla::ArchiveReader;
use mla::ArchiveWriter;
use mla::config::ArchiveReaderConfig;
use mla::config::ArchiveWriterConfig;
use mla::config::IncompleteArchiveReaderConfig;
use mla::crypto::mlakey::MLADecryptionPrivateKey;
use mla::crypto::mlakey::MLAEncryptionPublicKey;
use mla::crypto::mlakey::MLAPrivateKey;
use mla::crypto::mlakey::MLAPublicKey;
use mla::crypto::mlakey::MLASignatureVerificationPublicKey;
use mla::crypto::mlakey::MLASigningPrivateKey;
use mla::entry::ArchiveEntryId;
use mla::entry::EntryName;
use mla::errors::ConfigError;
use mla::errors::Error as MLAError;
use mla::helpers::linear_extract;
use std::collections::HashMap;
use std::convert::TryFrom;
use std::ffi::{CStr, c_void};
use std::io::{Read, Seek, Write};
use std::mem::MaybeUninit;
use std::os::raw::c_char;
use std::path::Path;
use std::ptr::null_mut;
use std::slice;

// Types the caller must understand for error handling and I/O

#[repr(u64)]
pub enum MLAStatus {
    Success = 0x0000_0000,
    IOError = 0x0001_0000,
    WrongMagic = 0x0002_0000,
    UnsupportedVersion = 0x0003_0000,
    InvalidKeyFormat = 0x0004_0000,
    WrongBlockSubFileType = 0x0005_0000,
    UTF8ConversionError = 0x0006_0000,
    EntryNameTooLong = 0x0007_0000,
    WrongArchiveWriterState = 0x0008_0000,
    AssertionError = 0x0009_0000,
    WrongReaderState = 0x000A_0000,
    WrongWriterState = 0x000B_0000,
    // Keep 0x000C_0000 slot for backward compatibility
    // InvalidCipherInit = 0x000C_0000,
    RandError = 0x000D_0000,
    PrivateKeyNeeded = 0x000E_0000,
    DeserializationError = 0x000F_0000,
    SerializationError = 0x0010_0000,
    MissingMetadata = 0x0011_0000,
    BadAPIArgument = 0x0012_0000,
    EndOfStream = 0x0013_0000,

    ConfigErrorIncoherentPersistentConfig = 0x0014_0001,
    ConfigErrorCompressionLevelOutOfRange = 0x0014_0002,
    ConfigErrorEncryptionKeyIsMissing = 0x0014_0003,
    ConfigErrorPrivateKeyNotSet = 0x0014_0004,
    ConfigErrorPrivateKeyNotFound = 0x0014_0005,
    ConfigErrorDHKEMComputationError = 0x0014_0006,
    ConfigErrorKeyCommitmentComputationError = 0x0014_0007,
    ConfigErrorKeyCommitmentCheckingError = 0x0014_0008,
    ConfigErrorNoRecipients = 0x0014_0009,
    ConfigErrorMLKEMComputationError = 0x0014_000A,
    ConfigErrorKeyWrappingComputationError = 0x0014_000B,

    DuplicateEntryName = 0x0015_0000,
    AuthenticatedDecryptionWrongTag = 0x0016_0000,
    HKDFInvalidKeyLength = 0x0017_0000,
    HPKEError = 0x0018_0000,
    InvalidLastTag = 0x0019_0000,
    EncryptionAskedButNotMarkedPresent = 0x0020_0000,
    WrongEndMagic = 0x0021_0000,
    NoValidSignatureFound = 0x0022_0000,
    SignatureVerificationAskedButNoSignatureLayerFound = 0x0023_0000,
    MissingEndOfEncryptedInnerLayerMagic = 0x0024_0000,
    TruncatedTag = 0x0025_0000,
    UnknownTagPosition = 0x0026_0000,
    Other = 0x0027_0000,

    // Keep 0x00F1_0000 slot for backward compatibility
    // Curve25519ParserError = 0x00F1_0000,
    MlaKeyParserError = 0x00F2_0000,
}

/// Implemented by the developer. Takes a buffer of a certain number of bytes of MLA
/// file, and does whatever it wants with it (e.g. write it to a file, to a HTTP stream, etc.)
/// If successful, returns 0 and sets the number of bytes actually written to its last
/// parameter. Otherwise, returns an error code on failure.
type MLAWriteCallback = Option<
    extern "C" fn(
        buffer: *const u8,
        buffer_len: u32,
        context: *mut c_void,
        bytes_written: *mut u32,
    ) -> i32,
>;
// bindgen workaround, as Option<typedef> is gen as an opaque type
type MLAWriteCallbackRaw = extern "C" fn(
    buffer: *const u8,
    buffer_len: u32,
    context: *mut c_void,
    bytes_written: *mut u32,
) -> i32;
/// Implemented by the developer. Should ask the underlying medium (file buffering, HTTP
/// buffering, etc.) to flush any internal buffer.
pub type MLAFlushCallback = Option<extern "C" fn(context: *mut c_void) -> i32>;
// bindgen workaround, as Option<typedef> is gen as an opaque type
type MLAFlushCallbackRaw = extern "C" fn(context: *mut c_void) -> i32;

#[repr(C)]
pub struct FileWriter {
    write_callback: MLAWriteCallback,
    flush_callback: MLAFlushCallback,
    context: *mut c_void,
}
/// Implemented by the developer
/// Return the desired `FileWriter` which is expected to be writable.
/// WARNING, The callback developer is responsible all security checks and parent path creation.
/// See `mla_roarchive_extract` documentation for how to interpret `entry_name`.
pub type MLAFileCallBack = Option<
    extern "C" fn(
        context: *mut c_void,
        entry_name: *const u8,
        entry_name_len: usize,
        file_writer: *mut FileWriter,
    ) -> i32,
>;
// bindgen workaround, as Option<typedef> is gen as an opaque type
type MLAFileCallBackRaw = extern "C" fn(
    context: *mut c_void,
    filename: *const u8,
    filename_len: usize,
    file_writer: *mut FileWriter,
) -> i32;
/// Implemented by the developer. Read between 0 and `buffer_len` into buffer.
/// If successful, returns 0 and sets the number of bytes actually read to its last
/// parameter. Otherwise, returns an error code on failure.
pub type MlaReadCallback = Option<
    extern "C" fn(
        buffer: *mut u8,
        buffer_len: u32,
        context: *mut c_void,
        bytes_read: *mut u32,
    ) -> i32,
>;
// bindgen workaround, as Option<typedef> is gen as an opaque type
type MlaReadCallbackRaw = extern "C" fn(
    buffer: *mut u8,
    buffer_len: u32,
    context: *mut c_void,
    bytes_read: *mut u32,
) -> i32;
/// Implemented by the developer. Seek in the source data.
/// If successful, returns 0 and sets the new position to its last
/// parameter. Otherwise, returns an error code on failure.
pub type MlaSeekCallback =
    Option<extern "C" fn(offset: i64, whence: i32, context: *mut c_void, new_pos: *mut u64) -> i32>;
// bindgen workaround, as Option<typedef> is gen as an opaque type
pub type MlaSeekCallbackRaw =
    extern "C" fn(offset: i64, whence: i32, context: *mut c_void, new_pos: *mut u64) -> i32;

impl From<MLAError> for MLAStatus {
    fn from(err: MLAError) -> Self {
        match err {
            MLAError::IOError(_) => MLAStatus::IOError,
            MLAError::WrongMagic => MLAStatus::WrongMagic,
            MLAError::UnsupportedVersion => MLAStatus::UnsupportedVersion,
            MLAError::InvalidKeyFormat => MLAStatus::InvalidKeyFormat,
            MLAError::WrongBlockSubFileType => MLAStatus::WrongBlockSubFileType,
            MLAError::UTF8ConversionError(_) => MLAStatus::UTF8ConversionError,
            MLAError::EntryNameTooLong => MLAStatus::EntryNameTooLong,
            MLAError::WrongArchiveWriterState {
                current_state: _,
                expected_state: _,
            } => MLAStatus::WrongArchiveWriterState,
            MLAError::AssertionError(_) => MLAStatus::AssertionError,
            MLAError::WrongReaderState(_) => MLAStatus::WrongReaderState,
            MLAError::WrongWriterState(_) => MLAStatus::WrongWriterState,
            MLAError::RandError => MLAStatus::RandError,
            MLAError::PrivateKeyNeeded => MLAStatus::PrivateKeyNeeded,
            MLAError::DeserializationError => MLAStatus::DeserializationError,
            MLAError::SerializationError => MLAStatus::SerializationError,
            MLAError::MissingMetadata => MLAStatus::MissingMetadata,
            MLAError::BadAPIArgument(_) => MLAStatus::BadAPIArgument,
            MLAError::EndOfStream => MLAStatus::EndOfStream,
            MLAError::ConfigError(ConfigError::IncoherentPersistentConfig) => {
                MLAStatus::ConfigErrorIncoherentPersistentConfig
            }
            MLAError::ConfigError(ConfigError::CompressionLevelOutOfRange) => {
                MLAStatus::ConfigErrorCompressionLevelOutOfRange
            }
            MLAError::ConfigError(ConfigError::NoRecipients) => MLAStatus::ConfigErrorNoRecipients,
            MLAError::ConfigError(ConfigError::EncryptionKeyIsMissing) => {
                MLAStatus::ConfigErrorEncryptionKeyIsMissing
            }
            MLAError::ConfigError(ConfigError::PrivateKeyNotSet) => {
                MLAStatus::ConfigErrorPrivateKeyNotSet
            }
            MLAError::ConfigError(ConfigError::PrivateKeyNotFound) => {
                MLAStatus::ConfigErrorPrivateKeyNotFound
            }
            MLAError::ConfigError(ConfigError::DHKEMComputationError) => {
                MLAStatus::ConfigErrorDHKEMComputationError
            }
            MLAError::ConfigError(ConfigError::KeyCommitmentComputationError) => {
                MLAStatus::ConfigErrorKeyCommitmentComputationError
            }
            MLAError::ConfigError(ConfigError::KeyCommitmentCheckingError) => {
                MLAStatus::ConfigErrorKeyCommitmentCheckingError
            }
            MLAError::ConfigError(ConfigError::MLKEMComputationError) => {
                MLAStatus::ConfigErrorMLKEMComputationError
            }
            MLAError::ConfigError(ConfigError::KeyWrappingComputationError) => {
                MLAStatus::ConfigErrorKeyWrappingComputationError
            }
            MLAError::DuplicateEntryName => MLAStatus::DuplicateEntryName,
            MLAError::AuthenticatedDecryptionWrongTag => MLAStatus::AuthenticatedDecryptionWrongTag,
            MLAError::HKDFInvalidKeyLength => MLAStatus::HKDFInvalidKeyLength,
            MLAError::HPKEError => MLAStatus::HPKEError,
            MLAError::InvalidLastTag => MLAStatus::InvalidLastTag,
            MLAError::EncryptionAskedButNotMarkedPresent => {
                MLAStatus::EncryptionAskedButNotMarkedPresent
            }
            MLAError::WrongEndMagic => MLAStatus::WrongEndMagic,
            MLAError::NoValidSignatureFound => MLAStatus::NoValidSignatureFound,
            MLAError::SignatureVerificationAskedButNoSignatureLayerFound => {
                MLAStatus::SignatureVerificationAskedButNoSignatureLayerFound
            }
            MLAError::MissingEndOfEncryptedInnerLayerMagic => {
                MLAStatus::MissingEndOfEncryptedInnerLayerMagic
            }
            MLAError::TruncatedTag => MLAStatus::TruncatedTag,
            MLAError::UnknownTagPosition => MLAStatus::UnknownTagPosition,
            _ => MLAStatus::Other,
        }
    }
}

// Opaque types exposed to C callers (not *mut c_void because of
// file IDs being represented as u64, even on 32-bit systems)

pub type MLAWriterConfigHandle = *mut c_void;
pub type MLAReaderConfigHandle = *mut c_void;
pub type MLAArchiveHandle = *mut c_void;
pub type MLAArchiveEntryHandle = *mut c_void;

// Internal struct definition to create a Write-able from function pointers

struct CallbackOutput {
    write_callback: MLAWriteCallbackRaw,
    flush_callback: MLAFlushCallbackRaw,
    context: *mut c_void,
}

impl Write for CallbackOutput {
    fn write(&mut self, buf: &[u8]) -> Result<usize, std::io::Error> {
        // only write the first 4GB, the callback will get called multiple times
        let len = u32::try_from(buf.len()).unwrap_or(u32::MAX - 1);
        let mut len_written: u32 = 0;
        match (self.write_callback)(buf.as_ptr(), len, self.context, &raw mut len_written) {
            0 => Ok(len_written as usize),
            e => Err(std::io::Error::from_raw_os_error(e)),
        }
    }

    fn flush(&mut self) -> Result<(), std::io::Error> {
        match (self.flush_callback)(self.context) {
            0 => Ok(()),
            e => Err(std::io::Error::from_raw_os_error(e)),
        }
    }
}

trait Key {
    type TYPE1;
    type TYPE2;
    fn deserialize_key(src: impl Read) -> Result<Self, MLAError>
    where
        Self: std::marker::Sized;
    fn get_keys(self) -> (Self::TYPE1, Self::TYPE2);
}

impl Key for MLAPrivateKey {
    type TYPE1 = MLADecryptionPrivateKey;
    type TYPE2 = MLASigningPrivateKey;

    fn deserialize_key(src: impl Read) -> Result<Self, MLAError> {
        Self::deserialize_private_key(src)
    }

    fn get_keys(self) -> (Self::TYPE1, Self::TYPE2) {
        self.get_private_keys()
    }
}

impl Key for MLAPublicKey {
    type TYPE1 = MLAEncryptionPublicKey;
    type TYPE2 = MLASignatureVerificationPublicKey;
    fn deserialize_key(src: impl Read) -> Result<Self, MLAError> {
        Self::deserialize_public_key(src)
    }

    fn get_keys(self) -> (Self::TYPE1, Self::TYPE2) {
        self.get_public_keys()
    }
}

#[allow(clippy::type_complexity)]
unsafe fn keys_from_pointers<K>(
    keys_pointers: *const *const c_char,
    number_of_keys: usize,
) -> Result<(Vec<K::TYPE1>, Vec<K::TYPE2>), MLAStatus>
where
    K: Key,
{
    if keys_pointers.is_null() || number_of_keys == 0 {
        return Err(MLAStatus::BadAPIArgument);
    }

    let keys_pointers = unsafe { std::slice::from_raw_parts(keys_pointers, number_of_keys) };

    let keys = keys_pointers
        .iter()
        .map(|pointer| {
            if pointer.is_null() {
                Err(MLAStatus::BadAPIArgument)
            } else {
                let key_bytes = unsafe { CStr::from_ptr(*pointer) }.to_bytes();
                K::deserialize_key(key_bytes).map_err(|_| MLAStatus::MlaKeyParserError)
            }
        })
        .collect::<Result<Vec<_>, MLAStatus>>()?;
    Ok(keys.into_iter().map(Key::get_keys).unzip())
}

/// Store `config` in a new handle, or return the matching error and leave `handle_out` untouched
fn write_writer_config_handle(
    config: Result<ArchiveWriterConfig, ConfigError>,
    handle_out: *mut MLAWriterConfigHandle,
) -> MLAStatus {
    match config {
        Ok(config) => {
            let ptr = Box::into_raw(Box::new(config));
            unsafe {
                *handle_out = ptr as MLAWriterConfigHandle;
            }
            MLAStatus::Success
        }
        Err(e) => MLAStatus::from(MLAError::ConfigError(e)),
    }
}

// The actual C API exposed to external callers

/// Create a new configuration with encryption and signature and
/// return a handle to it.
///
/// See rust doc for `ArchiveWriterConfig::with_encryption_with_signature` for more info.
///
/// `private_keys_pointers` is an array of pointers to private keys null terminated strings in MLA key format.
///
/// `public_keys_pointers` is an array of pointers to public keys null terminated strings in MLA key format.
#[unsafe(no_mangle)]
pub extern "C" fn create_mla_writer_config_with_encryption_with_signature(
    handle_out: *mut MLAWriterConfigHandle,
    private_keys_pointers: *const *const c_char,
    number_of_private_keys: usize,
    public_keys_pointers: *const *const c_char,
    number_of_public_keys: usize,
) -> MLAStatus {
    if handle_out.is_null() {
        return MLAStatus::BadAPIArgument;
    }

    let (_private_decryption_keys, private_signing_keys) = match unsafe {
        keys_from_pointers::<MLAPrivateKey>(private_keys_pointers, number_of_private_keys)
    } {
        Ok(private_key_pair) => private_key_pair,
        Err(e) => return e,
    };

    let (public_encryption_keys, _public_signature_verification_keys) = match unsafe {
        keys_from_pointers::<MLAPublicKey>(public_keys_pointers, number_of_public_keys)
    } {
        Ok(public_key_pair) => public_key_pair,
        Err(e) => return e,
    };

    let config = ArchiveWriterConfig::with_encryption_with_signature(
        &public_encryption_keys,
        &private_signing_keys,
    );

    write_writer_config_handle(config, handle_out)
}

/// WARNING: Will NOT sign content !
///
/// Create a new configuration with encryption AND WITHOUT SIGNATURE and
/// return a handle to it.
///
/// See rust doc for `ArchiveWriterConfig::with_encryption_without_signature` for more info.
///
/// `public_keys_pointers` is an array of pointers to public keys null terminated strings in MLA key format.
#[unsafe(no_mangle)]
pub extern "C" fn create_mla_writer_config_with_encryption_without_signature(
    handle_out: *mut MLAWriterConfigHandle,
    public_keys_pointers: *const *const c_char,
    number_of_public_keys: usize,
) -> MLAStatus {
    if handle_out.is_null() {
        return MLAStatus::BadAPIArgument;
    }

    let (public_encryption_keys, _public_signature_verification_keys) = match unsafe {
        keys_from_pointers::<MLAPublicKey>(public_keys_pointers, number_of_public_keys)
    } {
        Ok(public_key_pair) => public_key_pair,
        Err(e) => return e,
    };

    let config = ArchiveWriterConfig::with_encryption_without_signature(&public_encryption_keys);

    write_writer_config_handle(config, handle_out)
}

/// WARNING: Will NOT encrypt content !
///
/// Create a new configuration with signature AND WITHOUT ENCRYPTION and
/// return a handle to it.
///
/// See rust doc for `ArchiveWriterConfig::without_encryption_with_signature` for more info.
///
/// `private_keys_pointers` is an array of pointers to private keys null terminated strings in MLA key format.
#[unsafe(no_mangle)]
pub extern "C" fn create_mla_writer_config_without_encryption_with_signature(
    handle_out: *mut MLAWriterConfigHandle,
    private_keys_pointers: *const *const c_char,
    number_of_private_keys: usize,
) -> MLAStatus {
    if handle_out.is_null() {
        return MLAStatus::BadAPIArgument;
    }

    let (_private_decryption_keys, private_signing_keys) = match unsafe {
        keys_from_pointers::<MLAPrivateKey>(private_keys_pointers, number_of_private_keys)
    } {
        Ok(private_key_pair) => private_key_pair,
        Err(e) => return e,
    };

    let config = ArchiveWriterConfig::without_encryption_with_signature(&private_signing_keys);

    write_writer_config_handle(config, handle_out)
}

/// WARNING: Will NOT encrypt content and will NOT sign content !
///
/// Create a new configuration WITHOUT ENCRYPTION and WITHOUT SIGNATURE and
/// return a handle to it.
///
/// See rust doc for `ArchiveWriterConfig::without_encryption_without_signature_verification` for more info.
#[unsafe(no_mangle)]
pub extern "C" fn create_mla_writer_config_without_encryption_without_signature(
    handle_out: *mut MLAWriterConfigHandle,
) -> MLAStatus {
    if handle_out.is_null() {
        return MLAStatus::BadAPIArgument;
    }

    let config = ArchiveWriterConfig::without_encryption_without_signature();

    write_writer_config_handle(config, handle_out)
}

/// Change handle to same config with given compression level
/// Currently this level can only be an integer N with 0 <= N <= 11,
/// and bigger values cause denser but slower compression.
/// Previous handle value becomes invalid after this call.
#[unsafe(no_mangle)]
pub extern "C" fn mla_writer_config_with_compression_level(
    handle_inout: *mut MLAWriterConfigHandle,
    level: u32,
) -> MLAStatus {
    if handle_inout.is_null() {
        return MLAStatus::BadAPIArgument;
    }
    let handle_in_ptr = unsafe { *(handle_inout.cast::<*mut ArchiveWriterConfig>()) };
    // Avoid any use-after-free of this handle by the caller if with_compression_level fails
    unsafe {
        *handle_inout = null_mut();
    }
    let in_config = unsafe { Box::from_raw(handle_in_ptr) };
    match in_config.with_compression_level(level) {
        Ok(out_config) => {
            let ptr = Box::into_raw(Box::new(out_config));
            unsafe {
                *handle_inout = ptr as MLAWriterConfigHandle;
            }
            MLAStatus::Success
        }
        Err(e) => MLAStatus::from(MLAError::ConfigError(e)),
    }
}

/// Change handle to same config without compression.
/// Previous handle value becomes invalid after this call.
#[unsafe(no_mangle)]
pub extern "C" fn mla_writer_config_without_compression(
    handle_inout: *mut MLAWriterConfigHandle,
) -> MLAStatus {
    if handle_inout.is_null() {
        return MLAStatus::BadAPIArgument;
    }
    let handle_in_ptr = unsafe { *(handle_inout.cast::<*mut ArchiveWriterConfig>()) };
    let in_config = unsafe { Box::from_raw(handle_in_ptr) };
    let out_config = in_config.without_compression();

    let ptr = Box::into_raw(Box::new(out_config));
    unsafe {
        *handle_inout = ptr as MLAWriterConfigHandle;
    }
    MLAStatus::Success
}

/// Create a new configuration with encryption and signature and
/// return a handle to it.
///
/// See rust doc for `ArchiveReaderConfig::with_signature` and `IncompleteArchiveReaderConfig::with_encryption` for more info.
///
/// `private_keys_pointers` is an array of pointers to private keys null terminated strings in MLA key format.
///
/// `public_keys_pointers` is an array of pointers to public keys null terminated strings in MLA key format.
#[unsafe(no_mangle)]
pub extern "C" fn create_mla_reader_config_with_encryption_with_signature_verification(
    handle_out: *mut MLAReaderConfigHandle,
    private_keys_pointers: *const *const c_char,
    number_of_private_keys: usize,
    public_keys_pointers: *const *const c_char,
    number_of_public_keys: usize,
) -> MLAStatus {
    create_mla_reader_config_with_encryption_generic_with_signature_verification(
        handle_out,
        private_keys_pointers,
        number_of_private_keys,
        public_keys_pointers,
        number_of_public_keys,
        IncompleteArchiveReaderConfig::with_encryption,
    )
}

/// WARNING: This will accept reading unencrypted archives !
///
/// Create a new configuration with signature and EVENTUALLY encryption and
/// return a handle to it.
///
/// See rust doc for `ArchiveReaderConfig::with_signature` and `IncompleteArchiveReaderConfig::with_encryption_accept_unencrypted` for more info.
///
/// `private_keys_pointers` is an array of pointers to private keys null terminated strings in MLA key format.
///
/// `public_keys_pointers` is an array of pointers to public keys null terminated strings in MLA key format.
#[unsafe(no_mangle)]
pub extern "C" fn create_mla_reader_config_with_encryption_accept_unencrypted_with_signature_verification(
    handle_out: *mut MLAReaderConfigHandle,
    private_keys_pointers: *const *const c_char,
    number_of_private_keys: usize,
    public_keys_pointers: *const *const c_char,
    number_of_public_keys: usize,
) -> MLAStatus {
    create_mla_reader_config_with_encryption_generic_with_signature_verification(
        handle_out,
        private_keys_pointers,
        number_of_private_keys,
        public_keys_pointers,
        number_of_public_keys,
        IncompleteArchiveReaderConfig::with_encryption_accept_unencrypted,
    )
}

fn create_mla_reader_config_with_encryption_generic_with_signature_verification<F>(
    handle_out: *mut MLAReaderConfigHandle,
    private_keys_pointers: *const *const c_char,
    number_of_private_keys: usize,
    public_keys_pointers: *const *const c_char,
    number_of_public_keys: usize,
    f: F,
) -> MLAStatus
where
    F: FnOnce(IncompleteArchiveReaderConfig, &[MLADecryptionPrivateKey]) -> ArchiveReaderConfig,
{
    if handle_out.is_null() {
        return MLAStatus::BadAPIArgument;
    }

    let (_public_encryption_keys, public_signature_verification_keys) = match unsafe {
        keys_from_pointers::<MLAPublicKey>(public_keys_pointers, number_of_public_keys)
    } {
        Ok(public_key_pair) => public_key_pair,
        Err(e) => return e,
    };

    let incomplete_config =
        ArchiveReaderConfig::with_signature_verification(&public_signature_verification_keys);

    let (private_decryption_keys, _private_signing_keys) = match unsafe {
        keys_from_pointers::<MLAPrivateKey>(private_keys_pointers, number_of_private_keys)
    } {
        Ok(private_key_pair) => private_key_pair,
        Err(e) => return e,
    };

    let config = f(incomplete_config, &private_decryption_keys);

    let ptr = Box::into_raw(Box::new(config));
    unsafe {
        *handle_out = ptr as MLAReaderConfigHandle;
    }
    MLAStatus::Success
}

/// Create a new configuration with encryption but SKIPPING signature checking and
/// return a handle to it.
///
/// See rust doc for `ArchiveReaderConfig::without_signature_verification` and `IncompleteArchiveReaderConfig::with_encryption` for more info.
///
/// `private_keys_pointers` is an array of pointers to private keys null terminated strings in MLA key format.
#[unsafe(no_mangle)]
pub extern "C" fn create_mla_reader_config_with_encryption_without_signature_verification(
    handle_out: *mut MLAReaderConfigHandle,
    private_keys_pointers: *const *const c_char,
    number_of_private_keys: usize,
) -> MLAStatus {
    create_mla_reader_config_with_encryption_generic_without_signature_verification(
        handle_out,
        private_keys_pointers,
        number_of_private_keys,
        IncompleteArchiveReaderConfig::with_encryption,
    )
}

/// WARNING: This will accept reading unencrypted and unsigned archives !
///
/// Create a new configuration EVENTUALLY with encryption but SKIPPING signature checking and
/// return a handle to it.
///
/// See rust doc for `ArchiveReaderConfig::without_signature_verification` and `IncompleteArchiveReaderConfig::with_encryption_accept_unencrypted` for more info.
///
/// `private_keys_pointers` is an array of pointers to private keys null terminated strings in MLA key format.
#[unsafe(no_mangle)]
pub extern "C" fn create_mla_reader_config_with_encryption_accept_unencrypted_without_signature_verification(
    handle_out: *mut MLAReaderConfigHandle,
    private_keys_pointers: *const *const c_char,
    number_of_private_keys: usize,
) -> MLAStatus {
    create_mla_reader_config_with_encryption_generic_without_signature_verification(
        handle_out,
        private_keys_pointers,
        number_of_private_keys,
        IncompleteArchiveReaderConfig::with_encryption_accept_unencrypted,
    )
}

fn create_mla_reader_config_with_encryption_generic_without_signature_verification<F>(
    handle_out: *mut MLAReaderConfigHandle,
    private_keys_pointers: *const *const c_char,
    number_of_private_keys: usize,
    f: F,
) -> MLAStatus
where
    F: FnOnce(IncompleteArchiveReaderConfig, &[MLADecryptionPrivateKey]) -> ArchiveReaderConfig,
{
    if handle_out.is_null() {
        return MLAStatus::BadAPIArgument;
    }

    let incomplete_config = ArchiveReaderConfig::without_signature_verification();

    let (private_decryption_keys, _private_signing_keys) = match unsafe {
        keys_from_pointers::<MLAPrivateKey>(private_keys_pointers, number_of_private_keys)
    } {
        Ok(private_key_pair) => private_key_pair,
        Err(e) => return e,
    };

    let config = f(incomplete_config, &private_decryption_keys);

    let ptr = Box::into_raw(Box::new(config));
    unsafe {
        *handle_out = ptr as MLAReaderConfigHandle;
    }
    MLAStatus::Success
}

/// Will NOT accept encrypted archives.
///
/// Create a new configuration WITHOUT encryption and with signature and
/// return a handle to it.
///
/// See rust doc for `ArchiveReaderConfig::with_signature_verification` and `IncompleteArchiveReaderConfig::without_encryption` for more info.
///
/// `pubc_keys_pointers` is an array of pointers to public keys null terminated strings in MLA key format.
pub fn create_mla_reader_config_without_encryption_with_signature_verification(
    handle_out: *mut MLAReaderConfigHandle,
    public_keys_pointers: *const *const c_char,
    number_of_public_keys: usize,
) -> MLAStatus {
    if handle_out.is_null() {
        return MLAStatus::BadAPIArgument;
    }

    let (_public_encryption_keys, public_signature_verification_keys) = match unsafe {
        keys_from_pointers::<MLAPublicKey>(public_keys_pointers, number_of_public_keys)
    } {
        Ok(public_key_pair) => public_key_pair,
        Err(e) => return e,
    };

    let incomplete_config =
        ArchiveReaderConfig::with_signature_verification(&public_signature_verification_keys);

    let config = incomplete_config.without_encryption();

    let ptr = Box::into_raw(Box::new(config));
    unsafe {
        *handle_out = ptr as MLAReaderConfigHandle;
    }
    MLAStatus::Success
}

/// Will NOT accept encrypted archives and will SKIP verification.
///
/// Create a new configuration WITHOUT encryption and SKIP signature checking and
/// return a handle to it.
///
/// See rust doc for `ArchiveReaderConfig::without_signature_verification` and `IncompleteArchiveReaderConfig::without_encryption` for more info.
pub fn create_mla_reader_config_without_encryption_without_signature_verification(
    handle_out: *mut MLAReaderConfigHandle,
) -> MLAStatus {
    if handle_out.is_null() {
        return MLAStatus::BadAPIArgument;
    }

    let config = ArchiveReaderConfig::without_signature_verification().without_encryption();

    let ptr = Box::into_raw(Box::new(config));
    unsafe {
        *handle_out = ptr as MLAReaderConfigHandle;
    }
    MLAStatus::Success
}

/// Open a new MLA archive using the given configuration, which is consumed and freed
/// (its handle cannot be reused to create another archive). The archive is streamed
/// through the `write_callback`, and flushed at least at the end when the last byte is
/// written. The context pointer can be used to hold any information, and is passed
/// as an argument when any of the two callbacks are called.
#[unsafe(no_mangle)]
pub extern "C" fn mla_archive_new(
    config: *mut MLAWriterConfigHandle,
    write_callback: MLAWriteCallback,
    flush_callback: MLAFlushCallback,
    context: *mut c_void,
    handle_out: *mut MLAArchiveHandle,
) -> MLAStatus {
    if config.is_null() || handle_out.is_null() {
        return MLAStatus::BadAPIArgument;
    }

    let Some(write_callback) = write_callback else {
        return MLAStatus::BadAPIArgument;
    };
    let Some(flush_callback) = flush_callback else {
        return MLAStatus::BadAPIArgument;
    };

    let config_ptr = unsafe { *(config.cast::<*mut ArchiveWriterConfig>()) };
    // Avoid any use-after-free of this handle by the caller
    unsafe {
        *config = null_mut();
    }
    let config = unsafe { Box::from_raw(config_ptr) };

    let output = CallbackOutput {
        write_callback,
        flush_callback,
        context,
    };

    let mla: ArchiveWriter<CallbackOutput> = match ArchiveWriter::from_config(output, *config) {
        Ok(mla) => mla,
        Err(e) => {
            return MLAStatus::from(e);
        }
    };

    let ptr = Box::into_raw(Box::new(mla));
    unsafe {
        *handle_out = ptr as MLAArchiveHandle;
    }
    MLAStatus::Success
}

/// You probably want to use `mla_archive_start_entry_with_path_as_name`.
///
/// Starts a new entry in the archive identified by the handle returned by
/// `mla_archive_new()`. The given name must be a non empty array of
/// bytes of `name_size` length.
/// See documentation of rust function `EntryName::from_arbitrary_bytes`.
/// Returns `MLA_STATUS_SUCCESS` on success, or an error code.
#[unsafe(no_mangle)]
pub extern "C" fn mla_archive_start_entry_with_arbitrary_bytes_name(
    archive: MLAArchiveHandle,
    entry_name_arbitrary_bytes: *const u8,
    name_size: usize,
    handle_out: *mut MLAArchiveEntryHandle,
) -> MLAStatus {
    if archive.is_null()
        || entry_name_arbitrary_bytes.is_null()
        || name_size < 1
        || handle_out.is_null()
    {
        return MLAStatus::BadAPIArgument;
    }
    let name_bytes: &[u8] = unsafe { slice::from_raw_parts(entry_name_arbitrary_bytes, name_size) };
    let Ok(entry_name) = EntryName::from_arbitrary_bytes(name_bytes) else {
        return MLAStatus::BadAPIArgument;
    };

    start_entry(archive, entry_name, handle_out)
}

fn start_entry(
    archive: MLAArchiveHandle,
    entry_name: EntryName,
    handle_out: *mut MLAArchiveEntryHandle,
) -> MLAStatus {
    let mut archive = unsafe { Box::from_raw(archive.cast::<ArchiveWriter<CallbackOutput>>()) };
    let res = match archive.start_entry(entry_name) {
        Ok(fileid) => {
            let ptr = Box::into_raw(Box::new(fileid));
            unsafe {
                *handle_out = ptr as MLAArchiveEntryHandle;
            }
            MLAStatus::Success
        }
        Err(e) => MLAStatus::from(e),
    };
    Box::leak(archive);
    res
}

/// Starts a new entry in the archive identified by the handle returned by
/// `mla_archive_new()`. The given name must be a unique non-empty
/// NULL-terminated string.
/// The given `entry_name` is meant to represent a path and must
/// respect rules documented in `doc/ENTRY_NAME.md`.
/// Notably, on Windows, given `entry_name` must be valid slash separated UTF-8.
/// See documentation of rust function `EntryName::from_path`.
/// Returns `MLA_STATUS_SUCCESS` on success, or an error code.
#[unsafe(no_mangle)]
pub extern "C" fn mla_archive_start_entry_with_path_as_name(
    archive: MLAArchiveHandle,
    entry_name: *const c_char,
    handle_out: *mut MLAArchiveEntryHandle,
) -> MLAStatus {
    if archive.is_null() || entry_name.is_null() || handle_out.is_null() {
        return MLAStatus::BadAPIArgument;
    }

    let name_cstr = unsafe { CStr::from_ptr(entry_name) };
    let Some(real_entry_name) =
        cstr_to_path_os(name_cstr).and_then(|p| EntryName::from_path(p).ok())
    else {
        return MLAStatus::BadAPIArgument;
    };
    start_entry(archive, real_entry_name, handle_out)
}

#[cfg(target_family = "unix")]
#[allow(clippy::unnecessary_wraps)]
fn cstr_to_path_os(cstr: &CStr) -> Option<&Path> {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};

    Some(Path::new(OsStr::from_bytes(cstr.to_bytes())))
}

#[cfg(target_family = "windows")]
fn cstr_to_path_os(cstr: &CStr) -> Option<&Path> {
    cstr.to_str().ok().map(Path::new)
}

#[cfg(target_family = "unix")]
#[allow(clippy::unnecessary_wraps)]
fn path_to_bytes_os(p: &Path) -> Option<&[u8]> {
    use std::os::unix::ffi::OsStrExt;

    Some(p.as_os_str().as_bytes())
}

#[cfg(target_family = "windows")]
fn path_to_bytes_os(p: &Path) -> Option<&[u8]> {
    p.to_str().map(str::as_bytes)
}

/// Append data to the end of an already opened file identified by the
/// handle returned by `mla_archive_start_entry_with_path_as_name()`. Returns `MLA_STATUS_SUCCESS` on
/// success, or an error code.
#[unsafe(no_mangle)]
pub extern "C" fn mla_archive_file_append(
    archive: MLAArchiveHandle,
    file: MLAArchiveEntryHandle,
    buffer: *const u8,
    length: u64,
) -> MLAStatus {
    if archive.is_null() || file.is_null() || buffer.is_null() {
        return MLAStatus::BadAPIArgument;
    }
    let Ok(length_usize) = usize::try_from(length) else {
        return MLAStatus::BadAPIArgument;
    };
    let slice = unsafe { std::slice::from_raw_parts(buffer, length_usize) };

    let mut archive = unsafe { Box::from_raw(archive.cast::<ArchiveWriter<CallbackOutput>>()) };
    let file = unsafe { Box::from_raw(file.cast::<ArchiveEntryId>()) };
    let res = match archive.append_entry_content(*file, length, slice) {
        Ok(()) => MLAStatus::Success,
        Err(e) => MLAStatus::from(e),
    };
    Box::leak(archive);
    Box::leak(file);
    res
}

/// Flush any data to be written buffered in MLA to the `write_callback`,
/// then calls the `flush_callback` given during archive initialization.
/// Returns `MLA_STATUS_SUCCESS` on success, or an error code.
#[unsafe(no_mangle)]
pub extern "C" fn mla_archive_flush(archive: MLAArchiveHandle) -> MLAStatus {
    if archive.is_null() {
        return MLAStatus::BadAPIArgument;
    }

    let mut archive = unsafe { Box::from_raw(archive.cast::<ArchiveWriter<CallbackOutput>>()) };
    let res = match archive.flush() {
        Ok(()) => MLAStatus::Success,
        Err(e) => MLAStatus::from(MLAError::IOError(e)),
    };
    Box::leak(archive);
    res
}

/// Close the given file, which queues its End-Of-File marker and integrity
/// checks to be written to the callback. Must be called before closing the
/// archive. The file handle must be passed as a mutable reference so it is
/// cleared and cannot be reused after free by accident. Returns
/// `MLA_STATUS_SUCCESS` on success, or an error code.
#[unsafe(no_mangle)]
pub extern "C" fn mla_archive_file_close(
    archive: MLAArchiveHandle,
    file: *mut MLAArchiveEntryHandle,
) -> MLAStatus {
    if archive.is_null() || file.is_null() {
        return MLAStatus::BadAPIArgument;
    }
    let handle = unsafe { *file };
    if handle.is_null() {
        return MLAStatus::BadAPIArgument;
    }

    // Avoid any use-after-free of this handle by the caller
    unsafe {
        *file = null_mut();
    }

    let mut archive = unsafe { Box::from_raw(archive.cast::<ArchiveWriter<CallbackOutput>>()) };
    let file = unsafe { Box::from_raw(handle.cast::<ArchiveEntryId>()) };

    let res = match archive.end_entry(*file) {
        Ok(()) => MLAStatus::Success,
        Err(e) => MLAStatus::from(e),
    };
    Box::leak(archive);
    res
}

/// Close the given archive (must only be called after all files have been
/// closed), flush the output and free any allocated resource. The archive
/// handle must be passed as a mutable reference so it is cleared and
/// cannot be reused after free by accident. Returns `MLA_STATUS_SUCCESS` on success,
/// or an error code.
#[unsafe(no_mangle)]
pub extern "C" fn mla_archive_close(archive: *mut MLAArchiveHandle) -> MLAStatus {
    if archive.is_null() {
        return MLAStatus::BadAPIArgument;
    }
    let handle = unsafe { *archive };
    if handle.is_null() {
        return MLAStatus::BadAPIArgument;
    }

    // Avoid any use-after-free of this handle by the caller
    unsafe {
        *archive = null_mut();
    }

    let archive = unsafe { Box::from_raw(handle.cast::<ArchiveWriter<CallbackOutput>>()) };
    match archive.finalize() {
        Ok(_) => MLAStatus::Success,
        Err(e) => MLAStatus::from(e),
    }
}

struct CallbackInputRead {
    read_callback: MlaReadCallbackRaw,
    seek_callback: Option<MlaSeekCallbackRaw>,
    context: *mut c_void,
}

impl Read for CallbackInputRead {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, std::io::Error> {
        // only read the first 4GB, the callback will get called multiple times
        let len = u32::try_from(buf.len()).unwrap_or(u32::MAX - 1);
        let mut len_read: u32 = 0;
        match (self.read_callback)(buf.as_mut_ptr(), len, self.context, &raw mut len_read) {
            0 => Ok(len_read as usize),
            e => Err(std::io::Error::from_raw_os_error(e)),
        }
    }
}

impl Seek for CallbackInputRead {
    fn seek(&mut self, style: std::io::SeekFrom) -> Result<u64, std::io::Error> {
        let mut new_pos: u64 = 0;
        let (whence, offset) = match style {
            std::io::SeekFrom::Start(n) => (
                0,
                i64::try_from(n).expect("Failed to convert position to i64"),
            ), // SEEK_SET
            std::io::SeekFrom::Current(n) => (1, n), // SEEK_CUR
            std::io::SeekFrom::End(n) => (2, n),     // SEEK_END
        };
        match (self.seek_callback.unwrap())(offset, whence, self.context, &raw mut new_pos) {
            0 => Ok(new_pos),
            e => Err(std::io::Error::from_raw_os_error(e)),
        }
    }
}

/// Open and extract an existing MLA archive, using the given configuration.
/// `read_callback` and `seek_callback` are used to read the archive data.
/// `file_callback` is used to convert each archive entry's name to `FileWriter`s.
/// `number_of_keys_with_valid_signature` receives the number of keys with a valid signature found in the archive.
/// WARNING, The caller is responsible of all security checks related to callback provided paths.
/// If `give_raw_name_as_arbitrary_bytes_to_file_callback` is true, then entry name's raw content (arbitrary bytes)
/// are given as argument to `file_callback`. This is dangerous, see Rust lib `EntryName::raw_content_as_bytes` documentation.
/// Else, it is given the almost arbitraty bytes (still some dangers) of `EntryName::to_pathbuf` (encoded as UTF-8 on Windows).
/// See Rust lib `EntryName::to_pathbuf` documentation.
#[unsafe(no_mangle)]
pub extern "C" fn mla_roarchive_extract(
    config: *mut MLAReaderConfigHandle,
    read_callback: MlaReadCallback,
    seek_callback: MlaSeekCallback,
    file_callback: MLAFileCallBack,
    context: *mut c_void,
    give_raw_name_as_arbitrary_bytes_to_file_callback: bool,
    number_of_keys_with_valid_signature: *mut u32,
) -> MLAStatus {
    if config.is_null() {
        return MLAStatus::BadAPIArgument;
    }

    let Some(read_callback) = read_callback else {
        return MLAStatus::BadAPIArgument;
    };
    let Some(seek_callback) = seek_callback else {
        return MLAStatus::BadAPIArgument;
    };
    let Some(file_callback) = file_callback else {
        return MLAStatus::BadAPIArgument;
    };
    if number_of_keys_with_valid_signature.is_null() {
        return MLAStatus::BadAPIArgument;
    }

    let reader = CallbackInputRead {
        read_callback,
        seek_callback: Some(seek_callback),
        context,
    };
    #[allow(clippy::used_underscore_items)]
    _mla_roarchive_extract(
        config,
        reader,
        file_callback,
        give_raw_name_as_arbitrary_bytes_to_file_callback,
        context,
        number_of_keys_with_valid_signature,
    )
}

// internal function to open and extract an existing MLA archive
#[allow(clippy::extra_unused_lifetimes)]
fn _mla_roarchive_extract<'a, R: Read + Seek + 'a>(
    config: *mut MLAReaderConfigHandle,
    src: R,
    file_callback: MLAFileCallBackRaw,
    give_raw_name_as_arbitrary_bytes_to_file_callback: bool,
    context: *mut c_void,
    number_of_keys_with_valid_signature: *mut u32,
) -> MLAStatus {
    let config_ptr = unsafe { *(config.cast::<*mut ArchiveReaderConfig>()) };
    // Avoid any use-after-free of this handle by the caller
    unsafe {
        *config = null_mut();
    }
    let config = unsafe { Box::from_raw(config_ptr) };

    let mut mla: ArchiveReader<'a, R> = match ArchiveReader::from_config(src, *config) {
        Ok((mla, keys_with_valid_signature)) => {
            let count = u32::try_from(keys_with_valid_signature.len())
                .expect("Failed to convert keys length to u32");
            unsafe {
                *number_of_keys_with_valid_signature = count;
            }
            mla
        }
        Err(e) => {
            return MLAStatus::from(e);
        }
    };

    let mut iter: Vec<EntryName> = match mla.list_entries() {
        Ok(v) => v.cloned().collect(),
        Err(_) => return MLAStatus::BadAPIArgument,
    };
    iter.sort();

    let mut export: HashMap<&EntryName, CallbackOutput> = HashMap::new();
    for entry_name in &iter {
        let mut file_writer: MaybeUninit<FileWriter> = MaybeUninit::uninit();
        let name_for_callback = if give_raw_name_as_arbitrary_bytes_to_file_callback {
            entry_name.as_arbitrary_bytes().to_vec()
        } else {
            let path = entry_name.to_pathbuf();
            match path.ok().as_deref().and_then(path_to_bytes_os) {
                Some(bytes) => bytes.to_vec(),
                None => return MLAStatus::BadAPIArgument,
            }
        };

        if (file_callback)(
            context,
            name_for_callback.as_ptr(),
            name_for_callback.len(),
            file_writer.as_mut_ptr(),
        ) == 0
        {
            let file_writer = unsafe { file_writer.assume_init() };
            export.insert(
                entry_name,
                CallbackOutput {
                    write_callback: match file_writer.write_callback {
                        // Rust FFI guarantees Option<x> as equal to x
                        Some(x) => x,
                        None => return MLAStatus::BadAPIArgument,
                    },
                    flush_callback: match file_writer.flush_callback {
                        // Rust FFI guarantees Option<x> as equal to x
                        Some(x) => x,
                        None => return MLAStatus::BadAPIArgument,
                    },
                    context: file_writer.context,
                },
            );
        }
    }
    match linear_extract(&mut mla, &mut export) {
        Ok(()) => MLAStatus::Success,
        Err(e) => MLAStatus::from(e),
    }
}

/// Structure for MLA archive info
#[repr(C)]
pub struct ArchiveInfo {
    version: u32,
    is_encryption_enabled: u8,
    is_signature_enabled: u8,
}

/// Get info on an existing MLA archive
#[unsafe(no_mangle)]
pub extern "C" fn mla_roarchive_info(
    read_callback: MlaReadCallback,
    context: *mut c_void,
    info_out: *mut ArchiveInfo,
) -> MLAStatus {
    if info_out.is_null() {
        return MLAStatus::BadAPIArgument;
    }
    let Some(read_callback) = read_callback else {
        return MLAStatus::BadAPIArgument;
    };

    let mut reader = CallbackInputRead {
        read_callback,
        seek_callback: None,
        context,
    };
    #[allow(clippy::used_underscore_items)]
    _mla_roarchive_info(&mut reader, info_out)
}

// internal function to get info on an existing MLA archive
fn _mla_roarchive_info<R: Read>(src: &mut R, info_out: *mut ArchiveInfo) -> MLAStatus {
    let info = match mla::info::read_info(src) {
        Ok(info) => info,
        Err(e) => return MLAStatus::from(e),
    };
    let version = info.get_format_version();
    let is_encryption_enabled = info.is_encryption_enabled();
    let is_signature_enabled = info.is_signature_enabled();

    unsafe {
        (*info_out).version = version;
        (*info_out).is_encryption_enabled = u8::from(is_encryption_enabled);
        (*info_out).is_signature_enabled = u8::from(is_signature_enabled);
    }
    MLAStatus::Success
}

/// Single source of truth for the status variants: each entry feeds one
/// `TryFrom<u64>` arm, one `status_name` arm and one `ALL_VARIANTS` element.
///
/// To add a variant: extend the enum, then add one entry here; the build
/// fails with a non-exhaustive-match error until you do, because
/// `status_name`'s generated match has no wildcard arm. Never add a wildcard
/// arm to `status_name_match!`: exhaustiveness is the safety net.
///
/// Why the invocations below look the way they do: a `macro_rules!` body
/// must expand to a whole expression, never to a bare list of match
/// arms, so each callback builds its match or table from the whole
/// list; and it cannot use variables from the surrounding code, so the
/// matched value (`value`, `status`) travels through the invocation.
/// Worked example, for two entries and one callback:
///
/// ```text
/// for_each_status!(try_from_u64_match value)
/// // expands to:
/// match value {
///     v if v == Self::Success as u64 => Ok(Self::Success),
///     v if v == Self::IOError as u64 => Ok(Self::IOError),
///     /* ... the whole list ... */
///     _ => Err(()),
/// }
/// ```
macro_rules! for_each_status {
    ($callback:ident $($extra:tt)*) => {
        $callback!({
            (Success, c"success"),
            (IOError, c"I/O error"),
            (WrongMagic, c"wrong magic value"),
            (UnsupportedVersion, c"unsupported archive version"),
            (InvalidKeyFormat, c"invalid key format"),
            (WrongBlockSubFileType, c"wrong block sub-file type"),
            (UTF8ConversionError, c"conversion to UTF-8 failed"),
            (EntryNameTooLong, c"entry name too long"),
            (WrongArchiveWriterState, c"archive writer in the wrong state"),
            (AssertionError, c"internal assertion failed"),
            (WrongReaderState, c"reader in the wrong state"),
            (WrongWriterState, c"writer in the wrong state"),
            (RandError, c"random number generation failed"),
            (PrivateKeyNeeded, c"a private key is required"),
            (DeserializationError, c"deserialization failed"),
            (SerializationError, c"serialization failed"),
            (MissingMetadata, c"required metadata is missing"),
            (BadAPIArgument, c"invalid argument"),
            (EndOfStream, c"end of stream reached"),
            (ConfigErrorIncoherentPersistentConfig, c"configuration error: inconsistent persistent configuration"),
            (ConfigErrorCompressionLevelOutOfRange, c"configuration error: compression level out of range"),
            (ConfigErrorEncryptionKeyIsMissing, c"configuration error: encryption key is missing"),
            (ConfigErrorPrivateKeyNotSet, c"configuration error: private key is not set"),
            (ConfigErrorPrivateKeyNotFound, c"configuration error: private key not found"),
            (ConfigErrorDHKEMComputationError, c"configuration error: DHKEM key agreement failed"),
            (ConfigErrorKeyCommitmentComputationError, c"configuration error: key commitment computation failed"),
            (ConfigErrorKeyCommitmentCheckingError, c"configuration error: key commitment check failed"),
            (ConfigErrorNoRecipients, c"configuration error: no recipients specified"),
            (ConfigErrorMLKEMComputationError, c"configuration error: ML-KEM computation failed"),
            (ConfigErrorKeyWrappingComputationError, c"configuration error: key wrapping computation failed"),
            (DuplicateEntryName, c"duplicate entry name"),
            (AuthenticatedDecryptionWrongTag, c"wrong authentication tag during decryption"),
            (HKDFInvalidKeyLength, c"invalid HKDF key length"),
            (HPKEError, c"hybrid public-key encryption failed"),
            (InvalidLastTag, c"invalid last authentication tag"),
            (EncryptionAskedButNotMarkedPresent, c"encryption requested but the archive is not marked as encrypted"),
            (WrongEndMagic, c"wrong end magic value"),
            (NoValidSignatureFound, c"no valid signature found"),
            (SignatureVerificationAskedButNoSignatureLayerFound, c"signature verification requested but no signature layer is present"),
            (MissingEndOfEncryptedInnerLayerMagic, c"missing end magic of the encrypted inner layer"),
            (TruncatedTag, c"truncated authentication tag"),
            (UnknownTagPosition, c"unknown authentication tag position"),
            (Other, c"other error"),
            (MlaKeyParserError, c"MLA key parsing failed"),
        } $($extra)*)
    };
}

/// Callback for `for_each_status!`: expands the list into the match of
/// `TryFrom<u64>`. The matched value is a raw `u64`: its 2^64 possible
/// codes cannot be listed arm by arm, so this one carries the
/// `_ => Err(())` fallback and no exhaustiveness check.
macro_rules! try_from_u64_match {
    ({ $(($variant:ident, $name:expr)),* $(,)? } $value:ident) => {
        match $value {
            $(v if v == Self::$variant as u64 => Ok(Self::$variant),)*
            _ => Err(()),
        }
    };
}

impl TryFrom<u64> for MLAStatus {
    type Error = ();

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        for_each_status!(try_from_u64_match value)
    }
}

/// Callback for `for_each_status!`: expands the list into the exhaustive
/// variant-to-name match of `status_name`. No wildcard arm here: this is
/// what makes a variant missing from the list fail the build.
macro_rules! status_name_match {
    ({ $(($variant:ident, $name:expr)),* $(,)? } $status:ident) => {
        match $status {
            $(MLAStatus::$variant => $name,)*
        }
    };
}

/// Human-readable name for each `MLAStatus` variant (no wildcard arm: see
/// `for_each_status!` for why that matters).
fn status_name(status: &MLAStatus) -> &'static CStr {
    for_each_status!(status_name_match status)
}

/// Return a human-readable name for an `MLAStatus` code. The returned string
/// is statically allocated and must not be freed: it stays valid for the
/// whole program lifetime. Returns "Unknown" for codes not part of the enum
/// (callers may pass any `uint64_t`). It never returns NULL.
#[unsafe(no_mangle)]
pub extern "C" fn mla_status_to_string(status: u64) -> *const c_char {
    match MLAStatus::try_from(status) {
        Ok(status) => status_name(&status).as_ptr(),
        Err(()) => c"Unknown".as_ptr(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writer_config_error_is_returned() {
        let mut handle: MLAWriterConfigHandle = null_mut();
        let status = write_writer_config_handle(
            ArchiveWriterConfig::with_encryption_without_signature(&[]),
            &raw mut handle,
        );
        assert!(matches!(
            status,
            MLAStatus::ConfigErrorEncryptionKeyIsMissing
        ));
        assert!(handle.is_null());
    }

    /// Callback for `for_each_status!`: expands the list into the test
    /// table of (code, identifier, name) tuples iterated by
    /// `every_registered_variant_round_trips_and_is_named`, so the
    /// runtime coverage cannot drift from the data list.
    macro_rules! all_variants {
        ({ $(($variant:ident, $name:expr)),* $(,)? }) => {
            &[$((MLAStatus::$variant as u64, stringify!($variant), $name),)*]
        };
    }
    const ALL_VARIANTS: &[(u64, &str, &CStr)] = for_each_status!(all_variants);

    #[test]
    fn unknown_codes_fall_back_to_unknown() {
        // 0x000C_0000 and 0x00F1_0000 are retired compatibility slots that
        // old clients may still send. 0x0099_0000 was never assigned and
        // u64::MAX probes an extreme value.
        for code in [0x000C_0000u64, 0x00F1_0000, 0x0099_0000, u64::MAX] {
            let ptr = mla_status_to_string(code);
            assert!(
                !ptr.is_null(),
                "unknown code {code:#010x} returned a NULL pointer"
            );
            let name = unsafe { CStr::from_ptr(ptr) };
            assert_eq!(name, c"Unknown");
        }
    }

    /// Runtime coverage: every variant from `for_each_status!` round-trips
    /// through `TryFrom<u64>`, and `mla_status_to_string` returns a real,
    /// never-NULL name (not the "Unknown" fallback) that is a human-readable
    /// text rather than the raw variant identifier, so a copy-pasted
    /// identifier in `for_each_status!` fails this test.
    #[test]
    fn every_registered_variant_round_trips_and_is_named() {
        for &(raw, ident, name) in ALL_VARIANTS {
            assert_eq!(
                MLAStatus::try_from(raw).map(|parsed| parsed as u64),
                Ok(raw),
                "variant {raw:#010x} missing from for_each_status!"
            );
            assert_ne!(
                name.to_str(),
                Ok(ident),
                "variant {raw:#010x} uses its raw identifier instead of a human-readable text"
            );
            let ptr = mla_status_to_string(raw);
            assert!(
                !ptr.is_null(),
                "variant {raw:#010x} returned a NULL pointer"
            );
            let returned = unsafe { CStr::from_ptr(ptr) };
            assert_eq!(
                returned, name,
                "variant {raw:#010x} is not returned as declared"
            );
            assert_ne!(name, c"Unknown", "variant {raw:#010x} has no name");
        }
    }
}
