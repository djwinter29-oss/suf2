// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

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
    put(&mut b, 16, 4 * (44 + content.len() as u32).div_ceil(4));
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

    fn run(
        &mut self,
        p: &BlockPolicy,
        b: &[u8; 512],
    ) -> Result<Option<BlockMetadata>, SessionError> {
        self.session
            .process(&self.crypto, &self.keys, p, b, &mut self.out)
    }
}

#[test]
fn plaintext_image_block_is_published_with_metadata() {
    let mut r = Rig::new();
    let m = r
        .run(&policy(), &block(8, 1, 3, 0x2000, b"abcd"))
        .unwrap()
        .unwrap();
    assert_eq!(m.kind, BlockKind::Image);
    assert_eq!(m.location, BlockLocation::Image(0x2000));
    assert_eq!(
        (m.block_no, m.num_blocks, m.plaintext_length, m.encrypted),
        (1, 3, 4, false)
    );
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
    assert!(r
        .run(&policy(), &block(8, 0, 2, 0, b"x"))
        .unwrap()
        .is_some());
}

#[test]
fn invalid_policy_does_not_latch_failure() {
    let mut r = Rig::new();
    let b = block(8, 0, 2, 0, b"x");
    for bad in [
        BlockPolicy {
            max_blocks: 1,
            ..policy()
        },
        BlockPolicy {
            max_manifest_size: 159,
            ..policy()
        },
        BlockPolicy {
            max_manifest_size: MAX_MANIFEST_SIZE as u32 + 1,
            ..policy()
        },
        BlockPolicy {
            image_capacity: 0,
            ..policy()
        },
        BlockPolicy {
            manifest_capacity: 433,
            ..policy()
        },
    ] {
        assert_eq!(r.run(&bad, &b), Err(SessionError::InvalidArgument));
    }
    assert!(r.run(&policy(), &b).unwrap().is_some());
}

#[test]
fn malformed_blocks_are_rejected_and_latch_failure() {
    type Mutation = fn(&mut [u8; 512]);
    let cases: [(Mutation, SessionError); 5] = [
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
        assert_eq!(
            r.run(&policy(), &block(8, 0, 2, 0, b"abcd")),
            Err(SessionError::Failed)
        );
        r.session.clear();
        assert!(r
            .run(&policy(), &block(8, 0, 2, 0, b"abcd"))
            .unwrap()
            .is_some());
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
        (
            block(10, 0, 2, MAX_MANIFEST_SIZE as u32, b"x"),
            SessionError::OutOfBounds,
        ),
    ];
    for (b, error) in cases {
        assert_eq!(Rig::new().run(&policy(), &b), Err(error));
    }
    let strict = BlockPolicy {
        require_encryption: true,
        ..policy()
    };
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
    assert_eq!(
        r.run(&policy(), &block(8, 1, 4, 0, b"x")),
        Err(SessionError::PackageMismatch)
    );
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
    assert_eq!(
        r.run(&policy(), &other_salt),
        Err(SessionError::PackageMismatch)
    );

    let mut r = Rig::new();
    r.run(&policy(), &block(9, 0, 3, 0, b"a")).unwrap();
    let mut other_key = block(9, 1, 3, 0, b"a");
    put(&mut other_key, 40, 8);
    assert_eq!(
        r.run(&policy(), &other_key),
        Err(SessionError::PackageMismatch)
    );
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
        assert_eq!(
            r.run(&policy(), &block(9, 1, 2, 0, b"a")),
            Err(SessionError::Failed)
        );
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
