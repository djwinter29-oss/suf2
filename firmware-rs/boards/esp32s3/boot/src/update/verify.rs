// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

use suf2_receiver::manifest::{self, ManifestError, ManifestPolicy, VerifiedManifest};
use suf2_receiver::port::crypto::{CryptoPort, Sha256Hasher};
use suf2_receiver::port::key::KeyPort;
use suf2_receiver::region::Region;
use suf2_receiver::Status;

use super::{Policy, Reader, Target};

pub const PACKAGE_ID_SIZE: usize = 16;

/// First 16 bytes of the SHA-256 of the signed manifest.
pub fn package_id<C: CryptoPort>(
    crypto: &C,
    manifest: &[u8],
) -> Result<[u8; PACKAGE_ID_SIZE], Status> {
    let mut hasher = crypto.sha256_start()?;
    hasher.update(manifest)?;
    let mut digest = [0u8; 32];
    hasher.finish(&mut digest)?;
    let mut id = [0u8; PACKAGE_ID_SIZE];
    id.copy_from_slice(&digest[..PACKAGE_ID_SIZE]);
    Ok(id)
}

fn manifest_status(error: ManifestError) -> Status {
    match error {
        ManifestError::InvalidFormat => Status::ManifestFormat,
        ManifestError::WrongProduct => Status::PolicyProduct,
        ManifestError::WrongFamily => Status::PolicyFamily,
        ManifestError::VersionTooOld | ManifestError::TooLarge => Status::PolicySize,
        ManifestError::KeyUnavailable => Status::UnknownKey,
        ManifestError::InvalidSignature => Status::Signature,
        ManifestError::InvalidArgument => Status::Argument,
        ManifestError::BackendFailed => Status::CryptoBackend,
    }
}

/// Verify the signed manifest and that every region fits the target window.
pub(crate) fn verify_manifest<'a, C: CryptoPort, K: KeyPort>(
    crypto: &C,
    keys: &K,
    manifest: &'a [u8],
    policy: &Policy,
    target: &Target,
) -> Result<VerifiedManifest<'a>, Status> {
    let manifest_policy = ManifestPolicy {
        family_id: policy.family_id,
        max_regions: policy.max_regions,
        product_name: Some(&policy.product_name),
        min_security_version: None,
    };
    let info =
        manifest::verify(crypto, keys, manifest, &manifest_policy).map_err(manifest_status)?;
    let window_end = u64::from(target.execution_base) + u64::from(target.max_image_size);
    for region in info.regions() {
        let start = u64::from(region.start());
        if start < u64::from(target.execution_base)
            || start + u64::from(region.length()) > window_end
            || (start - u64::from(target.execution_base)) % u64::from(target.region_alignment) != 0
        {
            return Err(Status::PolicyAddress);
        }
    }
    Ok(info)
}

/// Hash each region from `reader` and compare with the signed digest.
pub(crate) fn verify_regions<C: CryptoPort>(
    crypto: &C,
    info: &VerifiedManifest<'_>,
    target: &Target,
    reader: &dyn Reader,
) -> Result<(), Status> {
    let mut buf = [0u8; 256];
    for region in info.regions() {
        let mut hash = Region::<C::Sha256>::new();
        hash.init(crypto, region.length())?;
        let mut done = 0u32;
        while done < region.length() {
            let n = (region.length() - done).min(buf.len() as u32) as usize;
            reader.read(region.start() - target.execution_base + done, &mut buf[..n])?;
            hash.update(&buf[..n])?;
            done += n as u32;
        }
        let mut digest = [0u8; 32];
        hash.finish(Some(&mut digest))?;
        if digest != *region.digest() {
            return Err(Status::PlaintextDigest);
        }
    }
    Ok(())
}

/// Boot-time check of the installed application against its stored manifest; returns the authenticated length of the single signed region.
pub fn verify_installed_length<C: CryptoPort, K: KeyPort>(
    crypto: &C,
    keys: &K,
    manifest: &[u8],
    policy: &Policy,
    target: &Target,
    installed: &dyn Reader,
) -> Result<u32, Status> {
    let info = verify_manifest(crypto, keys, manifest, policy, target)?;
    verify_regions(crypto, &info, target, installed)?;
    match info.region(0) {
        Some(region) if info.region_count() == 1 => Ok(region.length()),
        _ => Err(Status::PolicyAddress),
    }
}
