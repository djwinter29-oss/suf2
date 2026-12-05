// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

//! Integration contract for provisioned key lookup.
//!
//! The integration implements these operations using trusted local
//! provisioning; the portable core provides no key store. Never select a
//! package-supplied key or substitute another key when lookup fails.
//!
//! Key IDs may map to non-exportable hardware master keys. Derived package
//! keys are returned as bytes under the current crypto-port contract.
//! Configure the backend before processing and keep provisioning unchanged
//! while in use. This port does not manage session state.

use crate::types::{AES_KEY_SIZE, PUBLIC_KEY_SIZE, SALT_SIZE};

/// Failure of one key-port operation, numbered like the C `suf2_key_result_t`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum KeyError {
    /// A required argument is invalid, such as a zero key ID.
    InvalidArgument = 1,
    /// The requested key is not provisioned.
    NotFound,
    /// The provisioned key is invalid or unsuitable for the requested use.
    Invalid,
    /// Provider access, validation or derivation failed.
    BackendFailed,
}

/// Trusted key lookup supplied by the integration.
pub trait KeyPort {
    /// Copy an authorized P-256 verification key.
    ///
    /// Return the uncompressed public point, never a private key. Return only
    /// keys authorized for manifest verification; report other IDs as
    /// [`KeyError::NotFound`], even if a broader provider stores them. The
    /// crypto backend validates the point during verification. Leave
    /// `public_key` unchanged on failure.
    fn get_public_key(
        &self,
        key_id: u32,
        public_key: &mut [u8; PUBLIC_KEY_SIZE],
    ) -> Result<(), KeyError>;

    /// Derive the package encryption key from a provisioned master key.
    ///
    /// Follow the key derivation in specification section 7.2, including its
    /// domain-separation info, using an established provider. Software
    /// adapters may use
    /// [`CryptoPort::hkdf_sha256`](crate::port::crypto::CryptoPort::hkdf_sha256).
    /// Never return the master key or use another derivation.
    ///
    /// Leave `package_key` unchanged on failure and erase temporary secrets on
    /// every path. The caller erases the derived key when finished. The
    /// session layer enforces key binding and one derivation attempt; do not
    /// retry failures.
    fn get_encryption_key(
        &self,
        key_id: u32,
        salt: &[u8; SALT_SIZE],
        package_key: &mut [u8; AES_KEY_SIZE],
    ) -> Result<(), KeyError>;
}
