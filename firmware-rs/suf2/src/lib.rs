// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

//! Portable, heap-free SUF2 receiver library.
//!
//! This crate mirrors the C library in `firmware/suf2/`: the same operations,
//! limits, result codes and validation order. Collection, duplicate tracking,
//! storage, destination policy and installation belong to the integration.
//!
//! | C header | Rust module |
//! | --- | --- |
//! | `suf2_types.h`, `suf2_build_config.h` | [`types`] |
//! | `suf2_session.h` | [`session`] |
//! | `suf2_manifest.h` | [`manifest`] |
//! | `suf2_region.h` | [`region`] |
//! | `suf2_disk.h` | [`disk`] |
//! | `port/suf2_crypto_port.h` | [`crypto_port`] |
//! | `port/suf2_key_port.h` | [`key_port`] |
//! | `port/suf2_disk_port.h` | [`disk_port`] |
//!
//! The crate has no dependencies and never allocates. Cryptography and key
//! storage are supplied through the port traits; use an established
//! cryptographic library, not custom primitives.
//!
//! Authenticated output is not authorized output. Plaintext returned by
//! [`session::PackageCryptoSession::process`] is a candidate until the
//! manifest signature and every region digest have been verified.
#![cfg_attr(not(test), no_std)]
#![deny(unsafe_code)]

mod common;
mod format;

pub mod crypto_port;
pub mod disk;
pub mod disk_port;
pub mod key_port;
pub mod manifest;
pub mod region;
pub mod session;
pub mod types;

pub use types::*;

#[cfg(test)]
mod test_support;
