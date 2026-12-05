// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

//! Block validation and per-package decryption, mirroring `suf2_session.h`.
//!
//! Collection, duplicate detection, image authorization and installation
//! belong to the integration. See the cryptographic construction in the
//! specification, section 7.

use crate::common::{all_zero, equal_ct, erase, rd32};
use crate::format::{
    ADDRESS_LIMIT, BLOCK_FLAGS, CONTENT_OFFSET, ENVELOPE_SIZE, MAGIC_END, MAGIC_START0,
    MAGIC_START1, MANIFEST_FIXED_SIZE, OFF_ADDRESS, OFF_BLOCK_NO, OFF_FAMILY, OFF_KEY_ID,
    OFF_MAGIC_END, OFF_MAGIC_START1, OFF_NUM_BLOCKS, OFF_PAYLOAD_SIZE, OFF_SALT, OFF_TAG,
    OFF_TRANSPORT_FLAGS, OFF_UF2_FLAGS, OFF_USEFUL, REGION_ENTRY_SIZE, TRANSPORT_IMAGE,
    TRANSPORT_MANIFEST_ENCRYPTED, UF2_FLAG_FAMILY_ID,
};
use crate::port::crypto::CryptoPort;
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

/// Validated, parsed block header fields.
struct Header {
    useful: u32,
    count: u32,
    number: u32,
    address: u32,
    encrypted: bool,
    manifest: bool,
}

impl Header {
    /// Framing, padding, envelope and bounds checks, in the C library's order.
    fn parse(p: &[u8; BLOCK_SIZE], policy: &BlockPolicy) -> Result<Self, SessionError> {
        let flags = rd32(p, OFF_TRANSPORT_FLAGS);
        let h = Self {
            useful: rd32(p, OFF_USEFUL),
            count: rd32(p, OFF_NUM_BLOCKS),
            number: rd32(p, OFF_BLOCK_NO),
            address: rd32(p, OFF_ADDRESS),
            encrypted: flags & 1 != 0,
            manifest: flags & 2 != 0,
        };
        if rd32(p, OFF_UF2_FLAGS) != BLOCK_FLAGS
            || !(TRANSPORT_IMAGE..=TRANSPORT_MANIFEST_ENCRYPTED).contains(&flags)
            || !(1..=BLOCK_PLAINTEXT_MAX as u32).contains(&h.useful)
            || rd32(p, OFF_PAYLOAD_SIZE) != 4 * (ENVELOPE_SIZE as u32 + h.useful).div_ceil(4)
        {
            return Err(SessionError::InvalidFormat);
        }
        if !all_zero(&p[CONTENT_OFFSET + h.useful as usize..OFF_MAGIC_END]) {
            return Err(SessionError::InvalidPadding);
        }
        let envelope_ok = if h.encrypted {
            rd32(p, OFF_KEY_ID) != 0
        } else {
            all_zero(&p[OFF_KEY_ID..OFF_KEY_ID + 4 + SALT_SIZE + TAG_SIZE])
        };
        if !envelope_ok {
            return Err(SessionError::InvalidFormat);
        }
        let capacity = if h.manifest {
            policy.manifest_capacity
        } else {
            policy.image_capacity
        };
        let limit = if h.manifest {
            u64::from(policy.max_manifest_size)
        } else {
            ADDRESS_LIMIT
        };
        if h.count < 2
            || h.count > policy.max_blocks
            || h.number >= h.count
            || h.useful > capacity
            || u64::from(h.address) + u64::from(h.useful) > limit
        {
            return Err(SessionError::OutOfBounds);
        }
        Ok(h)
    }

    /// Image blocks must be encrypted when the policy demands it.
    fn violates_encryption_policy(&self, policy: &BlockPolicy) -> bool {
        !self.manifest && !self.encrypted && policy.require_encryption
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
        let id = rd32(b, OFF_KEY_ID);
        let block_salt: &[u8; SALT_SIZE] =
            b[OFF_SALT..OFF_SALT + SALT_SIZE].try_into().expect("fixed");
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
        aad[24..28].copy_from_slice(&b[OFF_FAMILY..OFF_FAMILY + 4]);
        aad[28..36].copy_from_slice(&b[OFF_TRANSPORT_FLAGS..OFF_TRANSPORT_FLAGS + 8]);
        aad[36..40].copy_from_slice(&b[OFF_NUM_BLOCKS..OFF_NUM_BLOCKS + 4]);
        aad[40..44].copy_from_slice(&b[OFF_BLOCK_NO..OFF_BLOCK_NO + 4]);
        aad[44..48].copy_from_slice(&b[OFF_ADDRESS..OFF_ADDRESS + 4]);
        aad[48..52].copy_from_slice(&b[OFF_USEFUL..OFF_USEFUL + 4]);
        aad[52..68].copy_from_slice(block_salt);
        let mut nonce = [0u8; NONCE_SIZE];
        nonce[..4].copy_from_slice(&b[OFF_BLOCK_NO..OFF_BLOCK_NO + 4]);
        let tag: &[u8; TAG_SIZE] = b[OFF_TAG..OFF_TAG + TAG_SIZE].try_into().expect("fixed");

        // Decrypt into scratch so the caller's buffer changes only on success.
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
            || rd32(p, OFF_MAGIC_START1) != MAGIC_START1
            || rd32(p, OFF_MAGIC_END) != MAGIC_END
            || rd32(p, OFF_UF2_FLAGS) & UF2_FLAG_FAMILY_ID == 0
            || rd32(p, OFF_FAMILY) != policy.family_id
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
        let h = Header::parse(p, policy)?;
        if h.violates_encryption_policy(policy) {
            return Err(SessionError::EncryptionRequired);
        }
        if self.count != 0 && (self.count != h.count || self.family != policy.family_id) {
            return Err(SessionError::PackageMismatch);
        }
        let Header {
            count,
            number,
            address,
            encrypted,
            manifest,
            useful,
            ..
        } = h;
        let useful_len = useful as usize;
        self.count = count;
        self.family = policy.family_id;
        if encrypted {
            self.decrypt(crypto, keys, p, useful_len, plaintext)?;
        } else {
            plaintext[..useful_len]
                .copy_from_slice(&p[CONTENT_OFFSET..CONTENT_OFFSET + useful_len]);
        }
        Ok(BlockMetadata {
            kind: if manifest {
                BlockKind::Manifest
            } else {
                BlockKind::Image
            },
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
