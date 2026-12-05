// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

//! Shared private helpers, mirroring `suf2_common.h`.

use crate::port::crypto::{CryptoPort, Sha256Hasher};
use crate::types::{Status, DIGEST_SIZE};

/// Erase a byte range with volatile stores.
///
/// Used for keys, crypto contexts and temporary plaintext.
#[allow(unsafe_code)]
pub(crate) fn erase(data: &mut [u8]) {
    for byte in data.iter_mut() {
        // SAFETY: `byte` is a valid, aligned, exclusive reference.
        unsafe { core::ptr::write_volatile(byte, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Decode a little-endian `u32` at `offset`.
pub(crate) fn rd32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

/// Whether every byte is zero; true for an empty range.
pub(crate) fn all_zero(bytes: &[u8]) -> bool {
    bytes.iter().fold(0u8, |acc, b| acc | b) == 0
}

/// Compare two equal-length ranges without a data-dependent early exit.
pub(crate) fn equal_ct(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Hash up to two byte ranges in order with SHA-256.
///
/// Returns the first backend error.
pub(crate) fn sha256<C: CryptoPort>(
    crypto: &C,
    a: &[u8],
    b: &[u8],
    digest: &mut [u8; DIGEST_SIZE],
) -> Result<(), Status> {
    let mut hasher = crypto.sha256_start()?;
    hasher.update(a)?;
    if !b.is_empty() {
        hasher.update(b)?;
    }
    hasher.finish(digest)
}
