// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

//! Integration contracts a board or host supplies to the receiver.
//!
//! Mirrors the C `port/` headers: [`crypto`] (hashing, signatures, AES, HKDF),
//! [`key`] (trusted key storage) and [`disk`] (the virtual drive's write sink).

pub mod crypto;
pub mod disk;
pub mod key;
