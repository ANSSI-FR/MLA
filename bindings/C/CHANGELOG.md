# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- `mla_roarchive_extract` now rejects a NULL `number_of_keys_with_valid_signature` output parameter with `MLA_STATUS_BAD_API_ARGUMENT` instead of dereferencing it (reported by @Darshan060224)
- `create_mla_writer_config_*` functions now store the configuration itself in the handle instead of a `Result`, and return its error if any

## [2.1.0] - 2026-06-23

### Added / Changed

- Update headers to match MLA 2.1.0 changes

## [2.0.0] - 2026-02-16

### Added / Changed since 1.2.0

- Redesigned APIs and CLI for improved **simplicity, safety, and semver compatibility**
- Improve documentation, usage, examples and tests

### Added / Changed since 2.0.0-beta

- Reformatted README

## [2.0.0-beta] – 2025-12-20

### Added / Changed

- API adjustments according to MLA updates
- Improve documentation, usage, examples and tests

### Fixed

- Fix Windows debugging and stack sizes for some debug scenarios

## [2.0.0-alpha] – 2025-08-01

### Added/Changed

- Redesigned APIs and CLI for improved **simplicity, safety, and semver compatibility**

### Fixed

### Previous relevant entries

## [1.2.0] - 2021-09-28

### Added/Changed

- C/CPP bindings now support partial writes and error codes

## [1.1.0] - 2021-01-26

### Added/Changed

- C/CPP bindings (for archive writing), and associated tests
- MLA releases (through the CI), including:
  * `.h` and `.hpp` headers, generated but provided to ease use without Rust toolchain
  * Static and dynamic libraries for Linux and Windows targets
