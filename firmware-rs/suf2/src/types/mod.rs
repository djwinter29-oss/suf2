// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

//! Public sizes, limits and shared status codes.

/// Size of one SUF2 transport block in bytes.
pub const BLOCK_SIZE: usize = 512;
/// SHA-256 digest size in bytes.
pub const DIGEST_SIZE: usize = 32;
/// Uncompressed P-256 public point size in bytes.
pub const PUBLIC_KEY_SIZE: usize = 65;
/// Raw `r || s` ECDSA signature size in bytes.
pub const SIGNATURE_SIZE: usize = 64;
/// AES-256 key size in bytes.
pub const AES_KEY_SIZE: usize = 32;
/// Package salt size in bytes.
pub const SALT_SIZE: usize = 16;
/// AES-GCM authentication tag size in bytes.
pub const TAG_SIZE: usize = 16;
/// AES-GCM nonce size in bytes.
pub const NONCE_SIZE: usize = 12;
/// Fixed width of the zero-padded manifest product name.
pub const PRODUCT_NAME_SIZE: usize = 12;
/// Fixed width of the manifest creator name.
pub const CREATOR_NAME_SIZE: usize = 16;

/// Maximum number of regions a manifest may declare.
///
/// Fixed at 4, the default of the C `SUF2_MAX_REGIONS` option. It sets
/// [`MAX_MANIFEST_SIZE`].
pub const MAX_REGIONS: usize = 4;

/// Largest serialized manifest accepted: 120 bytes plus 40 per region.
pub const MAX_MANIFEST_SIZE: usize = 120 + 40 * MAX_REGIONS;

/// Maximum plaintext content bytes carried by one transport block.
pub const BLOCK_PLAINTEXT_MAX: usize = 432;

/// Capacity of the text scratch buffer in a virtual drive.
pub const DISK_TEXT_SIZE: usize = 4096;
/// Number of 512-byte sectors exposed by the virtual FAT16 volume.
pub const DISK_SECTOR_COUNT: u32 = 64069;

/// Shared status codes, numerically identical to the C `suf2_status_t`.
///
/// Success is `Ok(())`; the C `SUF2_OK` value `0` has no variant. Session and
/// manifest operations use their own error enums. Several values remain for
/// demo compatibility; collection, policy and storage handling belong to the
/// integration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum Status {
    /// Transport block encoding is not canonical.
    BlockFormat = 10,
    /// Block index, length or range is out of bounds.
    BlockBounds,
    /// Package count, family, key ID or salt changed.
    PackageMismatch,
    /// Duplicate block carries different content.
    ConflictingDuplicate,
    /// Declared block count is invalid.
    BlockCount,
    /// Nonzero bytes follow the useful content.
    Padding,
    /// The session already failed.
    SessionFailed,
    /// Input does not exactly cover the declared length.
    Coverage,
    /// Manifest structure is invalid.
    ManifestFormat = 30,
    /// Product name does not match policy.
    PolicyProduct = 50,
    /// Destination address violates policy.
    PolicyAddress,
    /// Image size violates policy.
    PolicySize,
    /// Policy requires encryption.
    PolicyEncryptionRequired,
    /// Family ID does not match policy.
    PolicyFamily,
    /// Signing key is unknown.
    UnknownKey = 70,
    /// Signature is invalid.
    Signature,
    /// No decryption key is provisioned.
    NoDecryptionKey,
    /// Plaintext digest does not match the manifest.
    PlaintextDigest,
    /// The cryptographic backend failed.
    CryptoBackend,
    /// GCM authentication failed.
    GcmTag,
    /// Storage failed.
    Storage = 90,
    /// An argument or range is invalid.
    Argument,
}

impl Status {
    /// Numeric value, identical to the C enumerator.
    pub const fn code(self) -> u32 {
        self as u32
    }

    /// Stable diagnostic name, identical to `suf2_status_name`.
    pub const fn name(self) -> &'static str {
        match self {
            Status::BlockFormat => "BLOCK_FORMAT",
            Status::BlockBounds => "BLOCK_BOUNDS",
            Status::PackageMismatch => "PACKAGE_MISMATCH",
            Status::ConflictingDuplicate => "CONFLICTING_DUPLICATE",
            Status::BlockCount => "BLOCK_COUNT",
            Status::Padding => "PADDING",
            Status::SessionFailed => "SESSION_FAILED",
            Status::Coverage => "COVERAGE",
            Status::ManifestFormat => "MANIFEST_FORMAT",
            Status::PolicyProduct => "POLICY_PRODUCT",
            Status::PolicyAddress => "POLICY_ADDRESS",
            Status::PolicySize => "POLICY_SIZE",
            Status::PolicyEncryptionRequired => "POLICY_ENCRYPTION_REQUIRED",
            Status::PolicyFamily => "POLICY_FAMILY",
            Status::UnknownKey => "UNKNOWN_KEY",
            Status::Signature => "SIGNATURE",
            Status::NoDecryptionKey => "NO_DECRYPTION_KEY",
            Status::PlaintextDigest => "PLAINTEXT_DIGEST",
            Status::CryptoBackend => "CRYPTO_BACKEND",
            Status::GcmTag => "GCM_TAG",
            Status::Storage => "STORAGE",
            Status::Argument => "ARGUMENT",
        }
    }
}

/// Stable diagnostic name for a numeric status; `"UNKNOWN"` if undefined.
///
/// `0` is the C success value and maps to `"OK"`.
pub const fn status_name(code: u32) -> &'static str {
    match code {
        0 => "OK",
        10 => Status::BlockFormat.name(),
        11 => Status::BlockBounds.name(),
        12 => Status::PackageMismatch.name(),
        13 => Status::ConflictingDuplicate.name(),
        14 => Status::BlockCount.name(),
        15 => Status::Padding.name(),
        16 => Status::SessionFailed.name(),
        17 => Status::Coverage.name(),
        30 => Status::ManifestFormat.name(),
        50 => Status::PolicyProduct.name(),
        51 => Status::PolicyAddress.name(),
        52 => Status::PolicySize.name(),
        53 => Status::PolicyEncryptionRequired.name(),
        54 => Status::PolicyFamily.name(),
        70 => Status::UnknownKey.name(),
        71 => Status::Signature.name(),
        72 => Status::NoDecryptionKey.name(),
        73 => Status::PlaintextDigest.name(),
        74 => Status::CryptoBackend.name(),
        75 => Status::GcmTag.name(),
        90 => Status::Storage.name(),
        91 => Status::Argument.name(),
        _ => "UNKNOWN",
    }
}

#[cfg(test)]
mod tests;
