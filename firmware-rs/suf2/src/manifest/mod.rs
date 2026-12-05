// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

//! Authenticated region-manifest verification, mirroring `suf2_manifest.h`.
//!
//! [`verify`] checks structure, signing policy and the signature. It does not
//! validate destination addresses, image size policy or region digests; the
//! integration does that after verification.

use crate::common::{all_zero, rd32, sha256};
use crate::format::{ADDRESS_LIMIT, MANIFEST_FIXED_SIZE, MANIFEST_HEADER_SIZE, REGION_ENTRY_SIZE};
use crate::port::crypto::CryptoPort;
use crate::port::key::{KeyError, KeyPort};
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
    let count = check_structure(manifest, max_regions)?;
    check_policy(manifest, policy)?;
    check_signature(crypto, keys, manifest)?;
    Ok(VerifiedManifest { manifest, count })
}

/// Size, magic, region count, names and region geometry. Returns the count.
fn check_structure(m: &[u8], max_regions: usize) -> Result<usize, ManifestError> {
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
    Ok(count)
}

/// Family, product and security-version floor from the trusted local policy.
fn check_policy(m: &[u8], policy: &ManifestPolicy<'_>) -> Result<(), ManifestError> {
    if rd32(m, 52) != policy.family_id {
        return Err(ManifestError::WrongFamily);
    }
    if policy
        .product_name
        .is_some_and(|n| m[4..4 + PRODUCT_NAME_SIZE] != n[..])
    {
        return Err(ManifestError::WrongProduct);
    }
    if policy
        .min_security_version
        .is_some_and(|floor| rd32(m, 48) < floor)
    {
        return Err(ManifestError::VersionTooOld);
    }
    Ok(())
}

/// Low-S scalar ranges, key lookup, then the ECDSA check over the domain hash.
fn check_signature<C: CryptoPort, K: KeyPort>(
    crypto: &C,
    keys: &K,
    m: &[u8],
) -> Result<(), ManifestError> {
    let body_len = m.len() - SIGNATURE_SIZE;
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
        })
}

#[cfg(test)]
mod tests;
