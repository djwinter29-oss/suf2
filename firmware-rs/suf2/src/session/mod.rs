// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

//! Block validation and per-package decryption, mirroring `suf2_session.h`.
//!
//! Collection, duplicate detection, image authorization and installation
//! belong to the integration. See the cryptographic construction in the
//! specification, section 7.

use crate::common::{all_zero, equal_ct, erase, rd32};
use crate::port::crypto::CryptoPort;
use crate::format::{
    ADDRESS_LIMIT, BLOCK_FLAGS, CONTENT_OFFSET, ENVELOPE_SIZE, MAGIC_END, MAGIC_START0,
    MAGIC_START1, MANIFEST_FIXED_SIZE, REGION_ENTRY_SIZE, TRANSPORT_IMAGE,
    TRANSPORT_MANIFEST_ENCRYPTED, UF2_FLAG_FAMILY_ID,
};
use crate::port::key::{KeyError, KeyPort};
use crate::types::{
    Status, AES_KEY_SIZE, BLOCK_PLAINTEXT_MAX, BLOCK_SIZE, MAX_MANIFEST_SIZE, NONCE_SIZE,
    SALT_SIZE, TAG_SIZE,
};

/// Block-AAD domain separator, including its terminating NUL byte.
const AAD_DOMAIN: &[u8; 24] = b"SUF2-PACKAGE-BLOCK-AEAD\0";

/// Trusted limits and family selection for [`PackageCryptoSession::process`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockPolicy {
    /// Required family ID; other families are ignored as foreign traffic.
    pub family_id: u32,
    /// Largest accepted block count, at least 2.
    pub max_blocks: u32,
    /// Largest accepted manifest, from 160 through [`MAX_MANIFEST_SIZE`].
    pub max_manifest_size: u32,
    /// Most image bytes per block, from 1 through [`BLOCK_PLAINTEXT_MAX`].
    pub image_capacity: u32,
    /// Most manifest bytes per block, from 1 through [`BLOCK_PLAINTEXT_MAX`].
    pub manifest_capacity: u32,
    /// Reject plaintext image blocks.
    pub require_encryption: bool,
}

/// Content type of a block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockKind {
    /// Firmware image data.
    Image,
    /// Region-manifest fragment.
    Manifest,
}

/// Where a block's plaintext belongs; replaces the C location union.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockLocation {
    /// Image target address.
    Image(u32),
    /// Byte offset in the reassembled manifest.
    Manifest(u32),
}

/// Identity of an accepted block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockMetadata {
    /// Block content type.
    pub kind: BlockKind,
    /// Image address or manifest offset.
    pub location: BlockLocation,
    /// Zero-based block number.
    pub block_no: u32,
    /// Declared block count.
    pub num_blocks: u32,
    /// Plaintext bytes written to the output buffer.
    pub plaintext_length: u32,
    /// Whether the block was encrypted and authenticated.
    pub encrypted: bool,
}

/// Block failure, numbered like the C `suf2_session_result_t`.
///
/// A successful block is `Ok(Some(_))` and foreign traffic is `Ok(None)`.
/// The C `REJECTED` value (2) is unused by the C library and has no variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum SessionError {
    /// Invalid trusted policy; session state is unchanged.
    InvalidArgument = 3,
    /// Block header or envelope is malformed.
    InvalidFormat,
    /// Nonzero bytes follow the useful content.
    InvalidPadding,
    /// Block number, count, length or address is out of bounds.
    OutOfBounds,
    /// Policy requires encrypted images.
    EncryptionRequired,
    /// Count, family, key ID or salt differs from the bound package.
    PackageMismatch,
    /// The package encryption key is unavailable.
    KeyUnavailable,
    /// GCM authentication failed.
    InvalidTag,
    /// Key or cryptographic backend failed.
    BackendFailed,
    /// An earlier block failed; clear the session first.
    Failed,
}

impl SessionError {
    /// Numeric value, identical to the C enumerator.
    pub const fn code(self) -> u32 {
        self as u32
    }
}

/// Per-package decryption state.
///
/// Create one per package, clear it with [`clear`](Self::clear) after
/// collection ends or fails, and serialize calls. Dropping erases the key.
pub struct PackageCryptoSession {
    key: [u8; AES_KEY_SIZE],
    salt: [u8; SALT_SIZE],
    key_id: u32,
    family: u32,
    count: u32,
    bound: bool,
    failed: bool,
}

impl Default for PackageCryptoSession {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for PackageCryptoSession {
    fn drop(&mut self) {
        self.clear();
    }
}

impl PackageCryptoSession {
    /// Create a cleared session.
    pub const fn new() -> Self {
        Self {
            key: [0; AES_KEY_SIZE],
            salt: [0; SALT_SIZE],
            key_id: 0,
            family: 0,
            count: 0,
            bound: false,
            failed: false,
        }
    }

    /// Erase package crypto state, including the failure latch.
    ///
    /// This does not reset integration-owned collection state.
    pub fn clear(&mut self) {
        erase(&mut self.key);
        erase(&mut self.salt);
        self.key_id = 0;
        self.family = 0;
        self.count = 0;
        self.bound = false;
        self.failed = false;
    }

    /// Bind the first key ID and salt, derive once, then authenticate and
    /// decrypt. A failed derivation is never retried.
    fn decrypt<C: CryptoPort, K: KeyPort>(
        &mut self,
        crypto: &C,
        keys: &K,
        b: &[u8; BLOCK_SIZE],
        useful: usize,
        plaintext: &mut [u8; BLOCK_PLAINTEXT_MAX],
    ) -> Result<(), SessionError> {
        let id = rd32(b, 40);
        let block_salt: &[u8; SALT_SIZE] = b[44..44 + SALT_SIZE].try_into().expect("fixed");
        if self.bound {
            if id != self.key_id || !equal_ct(block_salt, &self.salt) {
                return Err(SessionError::PackageMismatch);
            }
        } else {
            self.bound = true;
            self.key_id = id;
            self.salt = *block_salt;
            keys.get_encryption_key(id, &self.salt, &mut self.key)
                .map_err(|e| match e {
                    KeyError::BackendFailed => SessionError::BackendFailed,
                    _ => SessionError::KeyUnavailable,
                })?;
        }

        let mut aad = [0u8; 68];
        aad[..24].copy_from_slice(AAD_DOMAIN);
        aad[24..28].copy_from_slice(&b[28..32]);
        aad[28..36].copy_from_slice(&b[36..44]);
        aad[36..40].copy_from_slice(&b[24..28]);
        aad[40..44].copy_from_slice(&b[20..24]);
        aad[44..48].copy_from_slice(&b[12..16]);
        aad[48..52].copy_from_slice(&b[32..36]);
        aad[52..68].copy_from_slice(block_salt);
        let mut nonce = [0u8; NONCE_SIZE];
        nonce[..4].copy_from_slice(&b[20..24]);
        let tag: &[u8; TAG_SIZE] = b[60..60 + TAG_SIZE].try_into().expect("fixed");

        let mut output = [0u8; BLOCK_PLAINTEXT_MAX];
        let result = crypto.gcm_decrypt(
            &self.key,
            &nonce,
            &aad,
            &b[CONTENT_OFFSET..CONTENT_OFFSET + useful],
            tag,
            &mut output[..useful],
        );
        if result.is_ok() {
            plaintext[..useful].copy_from_slice(&output[..useful]);
        }
        erase(&mut output);
        result.map_err(|e| match e {
            Status::GcmTag => SessionError::InvalidTag,
            _ => SessionError::BackendFailed,
        })
    }

    /// Validate a block and publish its plaintext and metadata.
    ///
    /// Returns `Ok(None)` for foreign traffic, which leaves all state
    /// unchanged, and `Ok(Some(metadata))` when `plaintext[..plaintext_length]`
    /// holds an accepted block. Outputs change only on success. Invalid
    /// policy leaves state unchanged; any other failure on matching traffic
    /// latches [`SessionError::Failed`] and erases the key until
    /// [`clear`](Self::clear). Plaintext blocks are not authenticated here;
    /// manifest, image and destination checks remain separate.
    pub fn process<C: CryptoPort, K: KeyPort>(
        &mut self,
        crypto: &C,
        keys: &K,
        policy: &BlockPolicy,
        packet: &[u8; BLOCK_SIZE],
        plaintext: &mut [u8; BLOCK_PLAINTEXT_MAX],
    ) -> Result<Option<BlockMetadata>, SessionError> {
        let capacity = 1..=BLOCK_PLAINTEXT_MAX as u32;
        if policy.max_blocks < 2
            || policy.max_manifest_size < (MANIFEST_FIXED_SIZE + REGION_ENTRY_SIZE) as u32
            || policy.max_manifest_size > MAX_MANIFEST_SIZE as u32
            || !capacity.contains(&policy.image_capacity)
            || !capacity.contains(&policy.manifest_capacity)
        {
            return Err(SessionError::InvalidArgument);
        }
        let p = packet;
        if rd32(p, 0) != MAGIC_START0
            || rd32(p, 4) != MAGIC_START1
            || rd32(p, 508) != MAGIC_END
            || rd32(p, 8) & UF2_FLAG_FAMILY_ID == 0
            || rd32(p, 28) != policy.family_id
        {
            return Ok(None);
        }
        if self.failed {
            return Err(SessionError::Failed);
        }

        let result = self.accept(crypto, keys, policy, p, plaintext);
        if result.is_err() {
            self.failed = true;
            erase(&mut self.key);
        }
        result.map(Some)
    }

    fn accept<C: CryptoPort, K: KeyPort>(
        &mut self,
        crypto: &C,
        keys: &K,
        policy: &BlockPolicy,
        p: &[u8; BLOCK_SIZE],
        plaintext: &mut [u8; BLOCK_PLAINTEXT_MAX],
    ) -> Result<BlockMetadata, SessionError> {
        let flags = rd32(p, 36);
        let useful = rd32(p, 32);
        let count = rd32(p, 24);
        let number = rd32(p, 20);
        let address = rd32(p, 12);
        let encrypted = flags & 1 != 0;
        let manifest = flags & 2 != 0;
        if rd32(p, 8) != BLOCK_FLAGS
            || !(TRANSPORT_IMAGE..=TRANSPORT_MANIFEST_ENCRYPTED).contains(&flags)
            || !(1..=BLOCK_PLAINTEXT_MAX as u32).contains(&useful)
            || rd32(p, 16) != 4 * ((ENVELOPE_SIZE as u32 + useful + 3) / 4)
        {
            return Err(SessionError::InvalidFormat);
        }
        let useful_len = useful as usize;
        if !all_zero(&p[CONTENT_OFFSET + useful_len..508]) {
            return Err(SessionError::InvalidPadding);
        }
        let envelope_ok = if encrypted {
            rd32(p, 40) != 0
        } else {
            all_zero(&p[40..40 + 4 + SALT_SIZE + TAG_SIZE])
        };
        if !envelope_ok {
            return Err(SessionError::InvalidFormat);
        }
        let capacity = if manifest { policy.manifest_capacity } else { policy.image_capacity };
        let limit = if manifest { u64::from(policy.max_manifest_size) } else { ADDRESS_LIMIT };
        if count < 2
            || count > policy.max_blocks
            || number >= count
            || useful > capacity
            || u64::from(address) + u64::from(useful) > limit
        {
            return Err(SessionError::OutOfBounds);
        }
        if !manifest && !encrypted && policy.require_encryption {
            return Err(SessionError::EncryptionRequired);
        }
        if self.count != 0 && (self.count != count || self.family != policy.family_id) {
            return Err(SessionError::PackageMismatch);
        }
        self.count = count;
        self.family = policy.family_id;
        if encrypted {
            self.decrypt(crypto, keys, p, useful_len, plaintext)?;
        } else {
            plaintext[..useful_len].copy_from_slice(&p[CONTENT_OFFSET..CONTENT_OFFSET + useful_len]);
        }
        Ok(BlockMetadata {
            kind: if manifest { BlockKind::Manifest } else { BlockKind::Image },
            location: if manifest {
                BlockLocation::Manifest(address)
            } else {
                BlockLocation::Image(address)
            },
            block_no: number,
            num_blocks: count,
            plaintext_length: useful,
            encrypted,
        })
    }
}

#[cfg(test)]
mod tests;
