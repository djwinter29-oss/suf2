// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

//! Authenticated region-manifest verification, mirroring `suf2_manifest.h`.
//!
//! [`verify`] checks structure, signing policy and the signature. It does not
//! validate destination addresses, image size policy or region digests; the
//! integration does that after verification.

use crate::common::{all_zero, rd32, sha256};
use crate::crypto_port::CryptoPort;
use crate::format::{
    ADDRESS_LIMIT, MANIFEST_FIXED_SIZE, MANIFEST_HEADER_SIZE, REGION_ENTRY_SIZE,
};
use crate::key_port::{KeyError, KeyPort};
use crate::types::{
    Status, CREATOR_NAME_SIZE, DIGEST_SIZE, MAX_MANIFEST_SIZE, MAX_REGIONS, PRODUCT_NAME_SIZE,
    PUBLIC_KEY_SIZE, SIGNATURE_SIZE,
};

/// Domain separator signed ahead of the manifest, including its final NUL.
const SIGN_DOMAIN: &[u8] = b"SUF2-REGION-MANIFEST\0";

const N_MINUS_1: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x50,
];
const HALF_N: [u8; 32] = [
    0x7F, 0xFF, 0xFF, 0xFF, 0x80, 0x00, 0x00, 0x00, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xDE, 0x73, 0x7D, 0x56, 0xD3, 0x8B, 0xCF, 0x42, 0x79, 0xDC, 0xE5, 0x61, 0x7E, 0x31, 0x92, 0xA8,
];

/// One 40-byte region entry of an authenticated manifest.
///
/// Fields are decoded without native alignment requirements.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegionView<'a>(&'a [u8; REGION_ENTRY_SIZE]);

impl<'a> RegionView<'a> {
    /// Wrap a 40-byte region entry.
    pub fn new(entry: &'a [u8; REGION_ENTRY_SIZE]) -> Self {
        Self(entry)
    }

    /// Decode the region's start address.
    pub fn start(&self) -> u32 {
        rd32(self.0, 0)
    }

    /// Decode the region's exact plaintext length.
    pub fn length(&self) -> u32 {
        rd32(self.0, 4)
    }

    /// Expected SHA-256 digest of the region's plaintext.
    pub fn digest(&self) -> &'a [u8; DIGEST_SIZE] {
        self.0[8..8 + DIGEST_SIZE]
            .try_into()
            .expect("entry layout is fixed")
    }
}

/// Trusted local policy for manifest verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManifestPolicy<'p> {
    /// Expected signed target-family identifier.
    pub family_id: u32,
    /// Local region-count limit, from 1 through [`MAX_REGIONS`].
    pub max_regions: u32,
    /// Optional expected zero-padded product name bytes.
    pub product_name: Option<&'p [u8; PRODUCT_NAME_SIZE]>,
    /// Optional inclusive security-version floor.
    pub min_security_version: Option<u32>,
}

/// Manifest failure, numbered like the C `suf2_manifest_result_t`.
///
/// Success is [`VerifiedManifest`]; the C `SUF2_MANIFEST_OK` has no variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum ManifestError {
    /// Invalid trusted policy.
    InvalidArgument = 1,
    /// Serialized manifest structure is invalid.
    InvalidFormat,
    /// Product name does not match policy.
    WrongProduct,
    /// Family ID does not match policy.
    WrongFamily,
    /// Security version is below the policy floor.
    VersionTooOld,
    /// Manifest or region count exceeds its limit.
    TooLarge,
    /// Signing key is unavailable or unauthorized.
    KeyUnavailable,
    /// Signature is invalid or not low-S.
    InvalidSignature,
    /// Key or cryptographic backend failed.
    BackendFailed,
}

impl ManifestError {
    /// Numeric value, identical to the C enumerator.
    pub const fn code(self) -> u32 {
        self as u32
    }
}

/// An authenticated manifest borrowed from the caller's buffer.
#[derive(Clone, Copy, Debug)]
pub struct VerifiedManifest<'a> {
    manifest: &'a [u8],
    count: usize,
}

impl<'a> VerifiedManifest<'a> {
    /// Creator name bytes; printable ASCII before the first NUL.
    pub fn creator(&self) -> &'a str {
        let field = &self.manifest[32..32 + CREATOR_NAME_SIZE];
        let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
        core::str::from_utf8(&field[..end]).unwrap_or("")
    }

    /// Eight timestamp bytes, as stored by the packer.
    pub fn timestamp(&self) -> &'a [u8; 8] {
        self.manifest[24..32].try_into().expect("fixed layout")
    }

    /// Security version carried by the manifest.
    pub fn security_version(&self) -> u32 {
        rd32(self.manifest, 48)
    }

    /// Number of regions, from 1 through [`MAX_REGIONS`].
    pub fn region_count(&self) -> usize {
        self.count
    }

    /// Region entry `index`, or `None` if out of range.
    pub fn region(&self, index: usize) -> Option<RegionView<'a>> {
        if index >= self.count {
            return None;
        }
        let at = MANIFEST_HEADER_SIZE + REGION_ENTRY_SIZE * index;
        let entry: &'a [u8; REGION_ENTRY_SIZE] = self.manifest[at..at + REGION_ENTRY_SIZE]
            .try_into()
            .expect("fixed layout");
        Some(RegionView(entry))
    }

    /// Iterate over the authenticated regions in address order.
    pub fn regions(&self) -> impl Iterator<Item = RegionView<'a>> + '_ {
        (0..self.count).filter_map(|i| self.region(i))
    }
}

/// Printable ASCII followed only by zero padding; optionally require a NUL.
fn name_ok(bytes: &[u8], terminated: bool) -> bool {
    let printable = bytes
        .iter()
        .take_while(|&&b| (0x20..=0x7e).contains(&b))
        .count();
    (!terminated || printable < bytes.len()) && all_zero(&bytes[printable..])
}

/// Verify a reassembled manifest against trusted local policy.
///
/// Checks run in the same order as the C library: policy arguments, size,
/// structure, family, product, version floor, signature scalar ranges
/// (including low-S), key lookup, then the ECDSA signature.
pub fn verify<'a, C: CryptoPort, K: KeyPort>(
    crypto: &C,
    keys: &K,
    manifest: &'a [u8],
    policy: &ManifestPolicy<'_>,
) -> Result<VerifiedManifest<'a>, ManifestError> {
    let max_regions = policy.max_regions as usize;
    if policy.max_regions == 0
        || max_regions > MAX_REGIONS
        || policy.product_name.is_some_and(|n| !name_ok(n, false))
    {
        return Err(ManifestError::InvalidArgument);
    }
    let m = manifest;
    let length = m.len();
    if length > MAX_MANIFEST_SIZE {
        return Err(ManifestError::TooLarge);
    }
    if length < MANIFEST_FIXED_SIZE + REGION_ENTRY_SIZE || &m[..4] != b"SUF2" {
        return Err(ManifestError::InvalidFormat);
    }
    let count = rd32(m, 20) as usize;
    if count == 0 {
        return Err(ManifestError::InvalidFormat);
    }
    if count > MAX_REGIONS || count > max_regions {
        return Err(ManifestError::TooLarge);
    }
    if length != MANIFEST_FIXED_SIZE + REGION_ENTRY_SIZE * count
        || !name_ok(&m[4..4 + PRODUCT_NAME_SIZE], false)
        || !name_ok(&m[32..32 + CREATOR_NAME_SIZE], true)
    {
        return Err(ManifestError::InvalidFormat);
    }
    let mut total: u64 = 0;
    let mut previous_end: u64 = 0;
    for i in 0..count {
        let at = MANIFEST_HEADER_SIZE + REGION_ENTRY_SIZE * i;
        let start = u64::from(rd32(m, at));
        let size = u64::from(rd32(m, at + 4));
        let end = start + size;
        if size == 0 || end > ADDRESS_LIMIT || (i > 0 && start <= previous_end) {
            return Err(ManifestError::InvalidFormat);
        }
        total += size;
        previous_end = end;
    }
    if total > u64::from(u32::MAX) {
        return Err(ManifestError::InvalidFormat);
    }
    if rd32(m, 52) != policy.family_id {
        return Err(ManifestError::WrongFamily);
    }
    if policy.product_name.is_some_and(|n| m[4..4 + PRODUCT_NAME_SIZE] != n[..]) {
        return Err(ManifestError::WrongProduct);
    }
    if policy.min_security_version.is_some_and(|floor| rd32(m, 48) < floor) {
        return Err(ManifestError::VersionTooOld);
    }

    let body_len = length - SIGNATURE_SIZE;
    let signature: &[u8; SIGNATURE_SIZE] = m[body_len..].try_into().expect("length checked");
    let (r, s) = signature.split_at(32);
    if all_zero(r) || r > &N_MINUS_1[..] || all_zero(s) || s > &HALF_N[..] {
        return Err(ManifestError::InvalidSignature);
    }
    let id = rd32(m, 16);
    if id == 0 {
        return Err(ManifestError::KeyUnavailable);
    }
    let mut key = [0u8; PUBLIC_KEY_SIZE];
    keys.get_public_key(id, &mut key).map_err(|e| match e {
        KeyError::BackendFailed => ManifestError::BackendFailed,
        _ => ManifestError::KeyUnavailable,
    })?;
    let mut hash = [0u8; DIGEST_SIZE];
    sha256(crypto, SIGN_DOMAIN, &m[..body_len], &mut hash)
        .map_err(|_| ManifestError::BackendFailed)?;
    crypto
        .p256_verify(&key, &hash, signature)
        .map_err(|e| match e {
            Status::Signature => ManifestError::InvalidSignature,
            _ => ManifestError::BackendFailed,
        })?;
    Ok(VerifiedManifest { manifest: m, count })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto_port::Sha256Hasher;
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
        assert_eq!((r.start(), r.length(), r.digest()), (0x2000, 32, &[2u8; 32]));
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
            ManifestPolicy { max_regions: 0, ..policy() },
            ManifestPolicy { max_regions: MAX_REGIONS as u32 + 1, ..policy() },
            ManifestPolicy { product_name: Some(b"bad\x01\0\0\0\0\0\0\0\0"), ..policy() },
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
        assert_eq!(mutated(&|m| m[0] = b'X'), Some(ManifestError::InvalidFormat));
        assert_eq!(mutated(&|m| put(m, 20, 0)), Some(ManifestError::InvalidFormat));
        assert_eq!(mutated(&|m| put(m, 20, 3)), Some(ManifestError::InvalidFormat));
        assert_eq!(mutated(&|m| put(m, 20, MAX_REGIONS as u32 + 1)), Some(ManifestError::TooLarge));
        assert_eq!(mutated(&|m| m.push(0)), Some(ManifestError::InvalidFormat));
        assert_eq!(mutated(&|m| m[4] = 0x01), Some(ManifestError::InvalidFormat));
        assert_eq!(mutated(&|m| m[32..48].fill(b'a')), Some(ManifestError::InvalidFormat));
        assert_eq!(mutated(&|m| m[40] = b'x'), Some(ManifestError::InvalidFormat));
        assert_eq!(mutated(&|m| put(m, 60, 0)), Some(ManifestError::InvalidFormat));
        assert_eq!(mutated(&|m| put(m, 96, 0x1010)), Some(ManifestError::InvalidFormat));
        assert_eq!(mutated(&|m| put(m, 96, 0x0F00)), Some(ManifestError::InvalidFormat));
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
        assert_eq!(verify(&crypto, &keys, &m, &policy()).err(), Some(ManifestError::KeyUnavailable));
        keys.public.set(Some(KeyError::BackendFailed));
        assert_eq!(verify(&crypto, &keys, &m, &policy()).err(), Some(ManifestError::BackendFailed));
        keys.public.set(None);
        crypto.verify_result.set(Some(Status::Signature));
        assert_eq!(verify(&crypto, &keys, &m, &policy()).err(), Some(ManifestError::InvalidSignature));
        crypto.verify_result.set(Some(Status::CryptoBackend));
        assert_eq!(verify(&crypto, &keys, &m, &policy()).err(), Some(ManifestError::BackendFailed));
        crypto.verify_result.set(None);
        crypto.fail_hash_update.set(true);
        assert_eq!(verify(&crypto, &keys, &m, &policy()).err(), Some(ManifestError::BackendFailed));
        put(&mut m, 16, 0);
        crypto.fail_hash_update.set(false);
        assert_eq!(verify(&crypto, &keys, &m, &policy()).err(), Some(ManifestError::KeyUnavailable));
    }
}
