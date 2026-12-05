// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

//! Cryptographic backend contract for the SUF2 core.
//!
//! The core declares but does not implement these operations. Provide a
//! backend using an established cryptographic library or platform service; do
//! not implement custom primitives.
//!
//! This mirrors `suf2_crypto_port.h`, with two Rust-specific differences:
//!
//! * Contexts are associated types owned by the caller, so the core needs no
//!   opaque storage macros. A failed or dropped context releases its resources.
//! * AES-256-GCM decryption is one call. The portable core only ever decrypts
//!   one block of at most
//!   [`BLOCK_PLAINTEXT_MAX`](crate::types::BLOCK_PLAINTEXT_MAX) bytes, so the
//!   streaming `start`/`update`/`finish` split of the C port is unnecessary
//!   and would force buffering backends to expose unauthenticated plaintext.

use crate::types::{
    Status, AES_KEY_SIZE, DIGEST_SIZE, NONCE_SIZE, PUBLIC_KEY_SIZE, SALT_SIZE, SIGNATURE_SIZE,
    TAG_SIZE,
};

/// An active incremental SHA-256 calculation.
pub trait Sha256Hasher: Sized {
    /// Add bytes; updates may use any chunking, but order matters.
    ///
    /// Returns [`Status::CryptoBackend`] on provider failure. After a failure
    /// the caller drops the hasher without finishing it.
    fn update(&mut self, data: &[u8]) -> Result<(), Status>;

    /// Finish the calculation and write the digest.
    ///
    /// Consumes the hasher and releases provider resources on every return.
    /// Returns [`Status::CryptoBackend`] on provider failure.
    fn finish(self, digest: &mut [u8; DIGEST_SIZE]) -> Result<(), Status>;
}

/// Cryptographic backend used by the core.
///
/// Calls take `&self`: backends with mutable hardware state use interior
/// mutability. Separate calls may run concurrently if the backend is safe to
/// share or externally serialized.
pub trait CryptoPort {
    /// Incremental SHA-256 context type.
    type Sha256: Sha256Hasher;

    /// Start a SHA-256 calculation.
    ///
    /// Returns [`Status::CryptoBackend`] if initialization fails.
    fn sha256_start(&self) -> Result<Self::Sha256, Status>;

    /// Verify a raw ECDSA P-256 signature over a SHA-256 digest.
    ///
    /// `public_key` is an uncompressed point and `signature` is raw `r || s`.
    /// The core checks scalar ranges and low-S before calling this function.
    /// The backend must validate the public key and verify the supplied digest
    /// without hashing it again.
    ///
    /// Returns [`Status::Signature`] on mismatch, or
    /// [`Status::CryptoBackend`] for an invalid key or provider failure.
    fn p256_verify(
        &self,
        public_key: &[u8; PUBLIC_KEY_SIZE],
        hash: &[u8; DIGEST_SIZE],
        signature: &[u8; SIGNATURE_SIZE],
    ) -> Result<(), Status>;

    /// Derive one AES-256 key with RFC 5869 HKDF-SHA-256.
    ///
    /// Implement Extract and Expand and produce one output block. Key-port
    /// adapters may use this helper to implement
    /// [`KeyPort::get_encryption_key`](crate::port::key::KeyPort::get_encryption_key);
    /// the core does not call it directly.
    ///
    /// Returns [`Status::CryptoBackend`] if derivation fails.
    fn hkdf_sha256(
        &self,
        salt: &[u8; SALT_SIZE],
        ikm: &[u8; AES_KEY_SIZE],
        info: &[u8],
        out: &mut [u8; AES_KEY_SIZE],
    ) -> Result<(), Status>;

    /// Authenticate and decrypt one AES-256-GCM message.
    ///
    /// `plaintext` must have exactly the length of `ciphertext`. Authenticate
    /// before releasing plaintext. On failure, leave no plaintext in the
    /// output and discard everything from the operation; the core also erases
    /// its buffer.
    ///
    /// Returns [`Status::GcmTag`] on authentication mismatch, or
    /// [`Status::CryptoBackend`] on provider failure or a length mismatch.
    fn gcm_decrypt(
        &self,
        key: &[u8; AES_KEY_SIZE],
        nonce: &[u8; NONCE_SIZE],
        aad: &[u8],
        ciphertext: &[u8],
        tag: &[u8; TAG_SIZE],
        plaintext: &mut [u8],
    ) -> Result<(), Status>;
}
