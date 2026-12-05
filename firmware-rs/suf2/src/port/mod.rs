// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

//! Integration contracts a board or host supplies to the receiver.
//!
//! Mirrors the C `port/` headers: [`crypto`] (hashing, signatures, AES, HKDF),
//! [`key`] (trusted key storage) and [`disk`] (the virtual drive's write sink).

//!
//! Error types follow the C headers: crypto and disk operations report the
//! shared [`Status`](crate::Status), while key lookup has its own
//! [`KeyError`](key::KeyError) so a missing key is distinct from a backend
//! failure. Callers map both into their module's error type.

pub mod crypto;
pub mod disk;
pub mod key;
