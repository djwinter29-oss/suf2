// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

//! Block validation and per-package decryption, mirroring `suf2_session.h`.
//!
//! Collection, duplicate detection, image authorization and installation
//! belong to the integration. See the cryptographic construction in the
//! specification, section 7.

use crate::common::{all_zero, equal_ct, erase, rd32};
use crate::crypto_port::CryptoPort;
use crate::format::{
    ADDRESS_LIMIT, BLOCK_FLAGS, CONTENT_OFFSET, ENVELOPE_SIZE, MAGIC_END, MAGIC_START0,
    MAGIC_START1, MANIFEST_FIXED_SIZE, REGION_ENTRY_SIZE, TRANSPORT_IMAGE,
    TRANSPORT_MANIFEST_ENCRYPTED, UF2_FLAG_FAMILY_ID,
};
use crate::key_port::{KeyError, KeyPort};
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
mod tests {
    use super::*;
    use crate::test_support::{MockCrypto, MockKeys};

    const FAMILY: u32 = 0x1234_5678;

    fn policy() -> BlockPolicy {
        BlockPolicy {
            family_id: FAMILY,
            max_blocks: 8,
            max_manifest_size: MAX_MANIFEST_SIZE as u32,
            image_capacity: 256,
            manifest_capacity: 256,
            require_encryption: false,
        }
    }

    fn put(b: &mut [u8], at: usize, v: u32) {
        b[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn block(kind: u32, number: u32, count: u32, address: u32, content: &[u8]) -> [u8; 512] {
        let mut b = [0u8; 512];
        put(&mut b, 0, MAGIC_START0);
        put(&mut b, 4, MAGIC_START1);
        put(&mut b, 8, BLOCK_FLAGS);
        put(&mut b, 12, address);
        put(&mut b, 16, 4 * ((44 + content.len() as u32 + 3) / 4));
        put(&mut b, 20, number);
        put(&mut b, 24, count);
        put(&mut b, 28, FAMILY);
        put(&mut b, 32, content.len() as u32);
        put(&mut b, 36, kind);
        if kind & 1 != 0 {
            put(&mut b, 40, 7);
            b[44..60].copy_from_slice(&[9; 16]);
            b[60..76].copy_from_slice(&[3; 16]);
        }
        b[76..76 + content.len()].copy_from_slice(content);
        put(&mut b, 508, MAGIC_END);
        b
    }

    struct Rig {
        crypto: MockCrypto,
        keys: MockKeys,
        session: PackageCryptoSession,
        out: [u8; 432],
    }

    impl Rig {
        fn new() -> Self {
            Self {
                crypto: MockCrypto::default(),
                keys: MockKeys::default(),
                session: PackageCryptoSession::new(),
                out: [0; 432],
            }
        }

        fn run(&mut self, p: &BlockPolicy, b: &[u8; 512]) -> Result<Option<BlockMetadata>, SessionError> {
            self.session.process(&self.crypto, &self.keys, p, b, &mut self.out)
        }
    }

    #[test]
    fn plaintext_image_block_is_published_with_metadata() {
        let mut r = Rig::new();
        let m = r.run(&policy(), &block(8, 1, 3, 0x2000, b"abcd")).unwrap().unwrap();
        assert_eq!(m.kind, BlockKind::Image);
        assert_eq!(m.location, BlockLocation::Image(0x2000));
        assert_eq!((m.block_no, m.num_blocks, m.plaintext_length, m.encrypted), (1, 3, 4, false));
        assert_eq!(&r.out[..4], b"abcd");
    }

    #[test]
    fn foreign_traffic_is_ignored_without_state_change() {
        let mut r = Rig::new();
        for mutate in [(0usize, 0u32), (4, 0), (508, 0), (28, 1)] {
            let mut b = block(8, 0, 2, 0, b"x");
            put(&mut b, mutate.0, mutate.1);
            assert_eq!(r.run(&policy(), &b), Ok(None));
        }
        let mut b = block(8, 0, 2, 0, b"x");
        put(&mut b, 8, 0);
        assert_eq!(r.run(&policy(), &b), Ok(None));
        assert!(r.run(&policy(), &block(8, 0, 2, 0, b"x")).unwrap().is_some());
    }

    #[test]
    fn invalid_policy_does_not_latch_failure() {
        let mut r = Rig::new();
        let b = block(8, 0, 2, 0, b"x");
        for bad in [
            BlockPolicy { max_blocks: 1, ..policy() },
            BlockPolicy { max_manifest_size: 159, ..policy() },
            BlockPolicy { max_manifest_size: MAX_MANIFEST_SIZE as u32 + 1, ..policy() },
            BlockPolicy { image_capacity: 0, ..policy() },
            BlockPolicy { manifest_capacity: 433, ..policy() },
        ] {
            assert_eq!(r.run(&bad, &b), Err(SessionError::InvalidArgument));
        }
        assert!(r.run(&policy(), &b).unwrap().is_some());
    }

    #[test]
    fn malformed_blocks_are_rejected_and_latch_failure() {
        let cases: [(fn(&mut [u8; 512]), SessionError); 5] = [
            (|b| put(b, 8, 0x2000), SessionError::InvalidFormat),
            (|b| put(b, 36, 12), SessionError::InvalidFormat),
            (|b| put(b, 16, 100), SessionError::InvalidFormat),
            (|b| b[300] = 1, SessionError::InvalidPadding),
            (|b| b[44] = 1, SessionError::InvalidFormat),
        ];
        for (mutate, error) in cases {
            let mut r = Rig::new();
            let mut b = block(8, 0, 2, 0, b"abcd");
            mutate(&mut b);
            assert_eq!(r.run(&policy(), &b), Err(error));
            assert_eq!(r.run(&policy(), &block(8, 0, 2, 0, b"abcd")), Err(SessionError::Failed));
            r.session.clear();
            assert!(r.run(&policy(), &block(8, 0, 2, 0, b"abcd")).unwrap().is_some());
        }
    }

    #[test]
    fn bounds_and_policy_checks() {
        let big = [1u8; 257];
        let cases = [
            (block(8, 0, 1, 0, b"x"), SessionError::OutOfBounds),
            (block(8, 0, 9, 0, b"x"), SessionError::OutOfBounds),
            (block(8, 2, 2, 0, b"x"), SessionError::OutOfBounds),
            (block(8, 0, 2, 0, &big), SessionError::OutOfBounds),
            (block(8, 0, 2, u32::MAX, b"xx"), SessionError::OutOfBounds),
            (block(10, 0, 2, MAX_MANIFEST_SIZE as u32, b"x"), SessionError::OutOfBounds),
        ];
        for (b, error) in cases {
            assert_eq!(Rig::new().run(&policy(), &b), Err(error));
        }
        let strict = BlockPolicy { require_encryption: true, ..policy() };
        assert_eq!(
            Rig::new().run(&strict, &block(8, 0, 2, 0, b"x")),
            Err(SessionError::EncryptionRequired)
        );
        let mut r = Rig::new();
        assert!(r.run(&strict, &block(10, 0, 2, 0, b"x")).unwrap().is_some());
    }

    #[test]
    fn count_change_is_a_package_mismatch() {
        let mut r = Rig::new();
        r.run(&policy(), &block(8, 0, 3, 0, b"x")).unwrap();
        assert_eq!(r.run(&policy(), &block(8, 1, 4, 0, b"x")), Err(SessionError::PackageMismatch));
    }

    #[test]
    fn encrypted_block_derives_once_and_binds_the_aad() {
        let mut r = Rig::new();
        let b = block(9, 2, 5, 0x1000, b"secret");
        let m = r.run(&policy(), &b).unwrap().unwrap();
        assert!(m.encrypted);
        assert_eq!(r.out[0], b's' ^ 0xA5);
        r.run(&policy(), &block(9, 3, 5, 0x1100, b"more")).unwrap();
        assert_eq!(r.keys.derive_calls.get(), 1);

        let aad = r.crypto.last_aad.borrow().clone();
        assert_eq!(aad.len(), 68);
        assert_eq!(&aad[..24], b"SUF2-PACKAGE-BLOCK-AEAD\0");
        assert_eq!(&aad[24..28], &FAMILY.to_le_bytes());
        assert_eq!(&aad[28..32], &9u32.to_le_bytes());
        assert_eq!(&aad[32..36], &7u32.to_le_bytes());
        assert_eq!(&aad[36..40], &5u32.to_le_bytes());
        assert_eq!(&aad[40..44], &3u32.to_le_bytes());
        assert_eq!(&aad[44..48], &0x1100u32.to_le_bytes());
        assert_eq!(&aad[48..52], &4u32.to_le_bytes());
        assert_eq!(&aad[52..], &[9; 16]);
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&3u32.to_le_bytes());
        assert_eq!(r.crypto.last_nonce.get(), nonce);
    }

    #[test]
    fn key_or_salt_change_is_a_package_mismatch() {
        let mut r = Rig::new();
        r.run(&policy(), &block(9, 0, 3, 0, b"a")).unwrap();
        let mut other_salt = block(9, 1, 3, 0, b"a");
        other_salt[50] ^= 1;
        assert_eq!(r.run(&policy(), &other_salt), Err(SessionError::PackageMismatch));

        let mut r = Rig::new();
        r.run(&policy(), &block(9, 0, 3, 0, b"a")).unwrap();
        let mut other_key = block(9, 1, 3, 0, b"a");
        put(&mut other_key, 40, 8);
        assert_eq!(r.run(&policy(), &other_key), Err(SessionError::PackageMismatch));
    }

    #[test]
    fn key_failures_map_and_are_never_retried() {
        for (key, error) in [
            (KeyError::NotFound, SessionError::KeyUnavailable),
            (KeyError::Invalid, SessionError::KeyUnavailable),
            (KeyError::BackendFailed, SessionError::BackendFailed),
        ] {
            let mut r = Rig::new();
            r.keys.encryption.set(Some(key));
            assert_eq!(r.run(&policy(), &block(9, 0, 2, 0, b"a")), Err(error));
            r.keys.encryption.set(None);
            assert_eq!(r.run(&policy(), &block(9, 1, 2, 0, b"a")), Err(SessionError::Failed));
            assert_eq!(r.keys.derive_calls.get(), 1);
        }
    }

    #[test]
    fn gcm_failures_leave_outputs_untouched() {
        for (status, error) in [
            (Status::GcmTag, SessionError::InvalidTag),
            (Status::CryptoBackend, SessionError::BackendFailed),
        ] {
            let mut r = Rig::new();
            r.out = [0x55; 432];
            r.crypto.gcm_result.set(Some(status));
            assert_eq!(r.run(&policy(), &block(9, 0, 2, 0, b"abc")), Err(error));
            assert_eq!(r.out, [0x55; 432]);
        }
    }
}
