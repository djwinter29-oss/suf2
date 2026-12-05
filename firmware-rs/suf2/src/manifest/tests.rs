// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

use super::*;
use crate::port::crypto::Sha256Hasher;
use crate::test_support::{MockCrypto, MockKeys};

const FAMILY: u32 = 0xABCD_0001;

fn put(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn manifest(regions: &[(u32, u32)]) -> Vec<u8> {
    let mut m = vec![0u8; MANIFEST_FIXED_SIZE + REGION_ENTRY_SIZE * regions.len()];
    m[..4].copy_from_slice(b"SUF2");
    m[4..13].copy_from_slice(b"suf2 test");
    put(&mut m, 16, 1);
    put(&mut m, 20, regions.len() as u32);
    m[24..32].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    m[32..37].copy_from_slice(b"tests");
    put(&mut m, 48, 5);
    put(&mut m, 52, FAMILY);
    for (i, &(start, len)) in regions.iter().enumerate() {
        let at = MANIFEST_HEADER_SIZE + REGION_ENTRY_SIZE * i;
        put(&mut m, at, start);
        put(&mut m, at + 4, len);
        m[at + 8..at + 40].fill(i as u8 + 1);
    }
    let n = m.len();
    m[n - 64..n - 32].fill(0x11);
    m[n - 32..].fill(0x22);
    m
}

fn policy() -> ManifestPolicy<'static> {
    ManifestPolicy {
        family_id: FAMILY,
        max_regions: MAX_REGIONS as u32,
        product_name: Some(b"suf2 test\0\0\0"),
        min_security_version: Some(5),
    }
}

fn check(m: &[u8]) -> Result<VerifiedManifest<'_>, ManifestError> {
    verify(&MockCrypto::default(), &MockKeys::default(), m, &policy())
}

#[test]
fn valid_manifest_exposes_its_fields() {
    let m = manifest(&[(0x1000, 16), (0x2000, 32)]);
    let v = check(&m).unwrap();
    assert_eq!(v.creator(), "tests");
    assert_eq!(v.timestamp(), &[1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(v.security_version(), 5);
    assert_eq!(v.region_count(), 2);
    let r = v.region(1).unwrap();
    assert_eq!(
        (r.start(), r.length(), r.digest()),
        (0x2000, 32, &[2u8; 32])
    );
    assert!(v.region(2).is_none());
    assert_eq!(v.regions().count(), 2);
}

#[test]
fn signature_is_over_the_domain_and_body() {
    let m = manifest(&[(0, 1)]);
    let crypto = MockCrypto::default();
    verify(&crypto, &MockKeys::default(), &m, &policy()).unwrap();
    let mut expected = Vec::from(&b"SUF2-REGION-MANIFEST\0"[..]);
    expected.extend_from_slice(&m[..m.len() - 64]);
    let mut hasher = crypto.sha256_start().unwrap();
    hasher.update(&expected).unwrap();
    let mut digest = [0; 32];
    hasher.finish(&mut digest).unwrap();
    assert_eq!(crypto.last_hash.get(), digest);
}

#[test]
fn invalid_policy_is_rejected_first() {
    let m = manifest(&[(0, 1)]);
    for bad in [
        ManifestPolicy {
            max_regions: 0,
            ..policy()
        },
        ManifestPolicy {
            max_regions: MAX_REGIONS as u32 + 1,
            ..policy()
        },
        ManifestPolicy {
            product_name: Some(b"bad\x01\0\0\0\0\0\0\0\0"),
            ..policy()
        },
    ] {
        assert_eq!(
            verify(&MockCrypto::default(), &MockKeys::default(), &m, &bad).err(),
            Some(ManifestError::InvalidArgument)
        );
    }
}

#[test]
fn structure_errors() {
    let ok = manifest(&[(0x1000, 16), (0x2000, 16)]);
    let mutated = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut m = ok.clone();
        f(&mut m);
        check(&m).err()
    };
    assert_eq!(check(&ok[..100]).err(), Some(ManifestError::InvalidFormat));
    assert_eq!(
        mutated(&|m| m[0] = b'X'),
        Some(ManifestError::InvalidFormat)
    );
    assert_eq!(
        mutated(&|m| put(m, 20, 0)),
        Some(ManifestError::InvalidFormat)
    );
    assert_eq!(
        mutated(&|m| put(m, 20, 3)),
        Some(ManifestError::InvalidFormat)
    );
    assert_eq!(
        mutated(&|m| put(m, 20, MAX_REGIONS as u32 + 1)),
        Some(ManifestError::TooLarge)
    );
    assert_eq!(mutated(&|m| m.push(0)), Some(ManifestError::InvalidFormat));
    assert_eq!(
        mutated(&|m| m[4] = 0x01),
        Some(ManifestError::InvalidFormat)
    );
    assert_eq!(
        mutated(&|m| m[32..48].fill(b'a')),
        Some(ManifestError::InvalidFormat)
    );
    assert_eq!(
        mutated(&|m| m[40] = b'x'),
        Some(ManifestError::InvalidFormat)
    );
    assert_eq!(
        mutated(&|m| put(m, 60, 0)),
        Some(ManifestError::InvalidFormat)
    );
    assert_eq!(
        mutated(&|m| put(m, 96, 0x1010)),
        Some(ManifestError::InvalidFormat)
    );
    assert_eq!(
        mutated(&|m| put(m, 96, 0x0F00)),
        Some(ManifestError::InvalidFormat)
    );
    assert_eq!(
        check(&vec![0u8; MAX_MANIFEST_SIZE + 1]).err(),
        Some(ManifestError::TooLarge)
    );
}

#[test]
fn region_end_may_touch_the_address_space_limit_but_not_cross_it() {
    let ok = manifest(&[(0xFFFF_F000, 0x1000)]);
    assert!(check(&ok).is_ok());
    let over = manifest(&[(0xFFFF_F000, 0x1001)]);
    assert_eq!(check(&over).err(), Some(ManifestError::InvalidFormat));
}

#[test]
fn adjacent_regions_are_rejected() {
    let m = manifest(&[(0x1000, 16), (0x1010, 16)]);
    assert_eq!(check(&m).err(), Some(ManifestError::InvalidFormat));
}

#[test]
fn policy_mismatches() {
    let mut m = manifest(&[(0, 1)]);
    put(&mut m, 52, 1);
    assert_eq!(check(&m).err(), Some(ManifestError::WrongFamily));
    let mut m = manifest(&[(0, 1)]);
    m[4] = b'S';
    assert_eq!(check(&m).err(), Some(ManifestError::WrongProduct));
    let mut m = manifest(&[(0, 1)]);
    put(&mut m, 48, 4);
    assert_eq!(check(&m).err(), Some(ManifestError::VersionTooOld));
}

#[test]
fn signature_scalars_must_be_in_range_and_low_s() {
    let half_n_plus_one = {
        let mut s = HALF_N;
        s[31] += 1;
        s
    };
    let n = {
        let mut r = N_MINUS_1;
        r[31] += 1;
        r
    };
    for (r, s) in [
        ([0u8; 32], [1u8; 32]),
        ([1u8; 32], [0u8; 32]),
        (n, [1u8; 32]),
        ([1u8; 32], half_n_plus_one),
    ] {
        let mut m = manifest(&[(0, 1)]);
        let len = m.len();
        m[len - 64..len - 32].copy_from_slice(&r);
        m[len - 32..].copy_from_slice(&s);
        assert_eq!(check(&m).err(), Some(ManifestError::InvalidSignature));
    }
    let mut m = manifest(&[(0, 1)]);
    let len = m.len();
    m[len - 64..len - 32].copy_from_slice(&N_MINUS_1);
    m[len - 32..].copy_from_slice(&HALF_N);
    assert!(check(&m).is_ok());
}

#[test]
fn key_and_backend_errors_map() {
    let mut m = manifest(&[(0, 1)]);
    let (crypto, keys) = (MockCrypto::default(), MockKeys::default());
    keys.public.set(Some(KeyError::NotFound));
    assert_eq!(
        verify(&crypto, &keys, &m, &policy()).err(),
        Some(ManifestError::KeyUnavailable)
    );
    keys.public.set(Some(KeyError::BackendFailed));
    assert_eq!(
        verify(&crypto, &keys, &m, &policy()).err(),
        Some(ManifestError::BackendFailed)
    );
    keys.public.set(None);
    crypto.verify_result.set(Some(Status::Signature));
    assert_eq!(
        verify(&crypto, &keys, &m, &policy()).err(),
        Some(ManifestError::InvalidSignature)
    );
    crypto.verify_result.set(Some(Status::CryptoBackend));
    assert_eq!(
        verify(&crypto, &keys, &m, &policy()).err(),
        Some(ManifestError::BackendFailed)
    );
    crypto.verify_result.set(None);
    crypto.fail_hash_update.set(true);
    assert_eq!(
        verify(&crypto, &keys, &m, &policy()).err(),
        Some(ManifestError::BackendFailed)
    );
    put(&mut m, 16, 0);
    crypto.fail_hash_update.set(false);
    assert_eq!(
        verify(&crypto, &keys, &m, &policy()).err(),
        Some(ManifestError::KeyUnavailable)
    );
}
