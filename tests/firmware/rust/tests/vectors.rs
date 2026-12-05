// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

//! Runs the frozen shared vectors through the Rust receiver with real crypto.
//!
//! Mirrors `tests/firmware/native/verify_package.c`: process every block,
//! reject duplicates, assemble the manifest, verify it, then hash each region
//! and compare the digests. This is library conformance evidence only; it says
//! nothing about any board or bootloader.

use std::cell::Cell;
use std::path::PathBuf;

use serde_json::Value;
#[path = "../port.rs"]
mod port;
use port::RustCryptoPort;
use suf2_receiver::manifest::{self, ManifestError, ManifestPolicy};
use suf2_receiver::port::crypto::CryptoPort;
use suf2_receiver::port::key::{KeyError, KeyPort};
use suf2_receiver::region::Region;
use suf2_receiver::session::{
    BlockKind, BlockLocation, BlockMetadata, BlockPolicy, PackageCryptoSession, SessionError,
};
use suf2_receiver::{
    AES_KEY_SIZE, BLOCK_PLAINTEXT_MAX, BLOCK_SIZE, MAX_MANIFEST_SIZE, MAX_REGIONS, PUBLIC_KEY_SIZE,
    SALT_SIZE,
};

const FAMILY: u32 = 0x1234_5678;
const PRODUCT: &[u8; 12] = b"suf2 test\0\0\0";

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0);
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

struct TestKeys {
    signing_id: u32,
    public: [u8; PUBLIC_KEY_SIZE],
    master_id: u32,
    master: [u8; AES_KEY_SIZE],
    derivations: Cell<u32>,
}

impl KeyPort for TestKeys {
    fn get_public_key(&self, id: u32, out: &mut [u8; PUBLIC_KEY_SIZE]) -> Result<(), KeyError> {
        if id == 0 {
            return Err(KeyError::InvalidArgument);
        }
        if id != self.signing_id {
            return Err(KeyError::NotFound);
        }
        *out = self.public;
        Ok(())
    }

    fn get_encryption_key(
        &self,
        id: u32,
        salt: &[u8; SALT_SIZE],
        out: &mut [u8; AES_KEY_SIZE],
    ) -> Result<(), KeyError> {
        self.derivations.set(self.derivations.get() + 1);
        if id == 0 {
            return Err(KeyError::InvalidArgument);
        }
        if id != self.master_id {
            return Err(KeyError::NotFound);
        }
        RustCryptoPort
            .hkdf_sha256(salt, &self.master, b"SUF2-PACKAGE-AEAD-v1", out)
            .map_err(|_| KeyError::BackendFailed)
    }
}

struct Fixture {
    json: Value,
    public: [u8; PUBLIC_KEY_SIZE],
    master: [u8; AES_KEY_SIZE],
}

fn fixture() -> Fixture {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../vectors/dashboard.json");
    let json: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let public = unhex(json["public_key_hex"].as_str().unwrap())
        .try_into()
        .unwrap();
    let master = unhex(json["test_master_hex"].as_str().unwrap())
        .try_into()
        .unwrap();
    Fixture {
        json,
        public,
        master,
    }
}

fn keys_for(f: &Fixture, vector: &Value) -> TestKeys {
    TestKeys {
        signing_id: vector["signing_key_id"].as_u64().unwrap() as u32,
        public: f.public,
        master_id: vector["master_key_id"].as_u64().unwrap() as u32,
        master: f.master,
        derivations: Cell::new(0),
    }
}

fn policy(count: usize) -> BlockPolicy {
    BlockPolicy {
        family_id: FAMILY,
        max_blocks: count as u32,
        max_manifest_size: MAX_MANIFEST_SIZE as u32,
        image_capacity: BLOCK_PLAINTEXT_MAX as u32,
        manifest_capacity: BLOCK_PLAINTEXT_MAX as u32,
        require_encryption: false,
    }
}

struct Accepted {
    metadata: BlockMetadata,
    plaintext: Vec<u8>,
}

/// Process a whole package; the first rejected block is reported with its index.
fn process_package(
    keys: &TestKeys,
    package: &[u8],
) -> Result<Vec<Accepted>, (usize, SessionError)> {
    let count = package.len() / BLOCK_SIZE;
    let policy = policy(count);
    let mut session = PackageCryptoSession::new();
    let mut slots: Vec<Option<Accepted>> = (0..count).map(|_| None).collect();
    for (i, chunk) in package.chunks_exact(BLOCK_SIZE).enumerate() {
        let packet: &[u8; BLOCK_SIZE] = chunk.try_into().unwrap();
        let mut plaintext = [0u8; BLOCK_PLAINTEXT_MAX];
        let metadata = session
            .process(&RustCryptoPort, keys, &policy, packet, &mut plaintext)
            .map_err(|e| (i, e))?
            .expect("test traffic is never foreign");
        assert_eq!(metadata.num_blocks as usize, count);
        let slot = &mut slots[metadata.block_no as usize];
        assert!(slot.is_none(), "duplicate block index");
        *slot = Some(Accepted {
            metadata,
            plaintext: plaintext[..metadata.plaintext_length as usize].to_vec(),
        });
    }
    Ok(slots
        .into_iter()
        .map(|s| s.expect("every block index present"))
        .collect())
}

fn assemble_manifest(blocks: &[Accepted]) -> Vec<u8> {
    try_assemble_manifest(blocks).expect("manifest fragments must tile exactly")
}

/// `None` when manifest fragments overlap or leave a gap.
fn try_assemble_manifest(blocks: &[Accepted]) -> Option<Vec<u8>> {
    let mut manifest = [0u8; MAX_MANIFEST_SIZE];
    let mut covered = [false; MAX_MANIFEST_SIZE];
    let mut length = 0;
    for block in blocks
        .iter()
        .filter(|b| b.metadata.kind == BlockKind::Manifest)
    {
        let BlockLocation::Manifest(offset) = block.metadata.location else {
            panic!("manifest block without a manifest offset");
        };
        let offset = offset as usize;
        for (j, &byte) in block.plaintext.iter().enumerate() {
            if covered[offset + j] {
                return None;
            }
            covered[offset + j] = true;
            manifest[offset + j] = byte;
        }
        length = length.max(offset + block.plaintext.len());
    }
    covered[..length]
        .iter()
        .all(|&c| c)
        .then(|| manifest[..length].to_vec())
}

fn manifest_policy() -> ManifestPolicy<'static> {
    ManifestPolicy {
        family_id: FAMILY,
        max_regions: MAX_REGIONS as u32,
        product_name: Some(PRODUCT),
        min_security_version: None,
    }
}

/// Hash each region from the accepted image blocks; compare with the manifest.
fn verify_regions(blocks: &[Accepted], verified: &manifest::VerifiedManifest<'_>) -> Vec<Vec<u8>> {
    let mut used = vec![false; blocks.len()];
    let mut images = Vec::new();
    for region in verified.regions() {
        let (start, length) = (region.start(), region.length());
        let mut covering: Vec<(usize, &Accepted)> = blocks
            .iter()
            .enumerate()
            .filter(|(_, b)| {
                matches!(b.metadata.location, BlockLocation::Image(a)
                    if b.metadata.kind == BlockKind::Image
                        && u64::from(a) >= u64::from(start)
                        && u64::from(a) < u64::from(start) + u64::from(length))
            })
            .collect();
        covering.sort_by_key(|(_, b)| match b.metadata.location {
            BlockLocation::Image(a) => a,
            BlockLocation::Manifest(_) => unreachable!(),
        });
        let mut hash = Region::new();
        hash.init(&RustCryptoPort, length).unwrap();
        let mut next = start;
        let mut image = Vec::new();
        for (index, block) in covering {
            let BlockLocation::Image(address) = block.metadata.location else {
                unreachable!()
            };
            assert_eq!(address, next, "gap or overlap inside a signed region");
            hash.update(&block.plaintext).unwrap();
            image.extend_from_slice(&block.plaintext);
            used[index] = true;
            next += block.plaintext.len() as u32;
        }
        let mut digest = [0u8; 32];
        hash.finish(Some(&mut digest))
            .expect("exact region coverage");
        assert_eq!(&digest, region.digest(), "region digest mismatch");
        images.push(image);
    }
    for (block, used) in blocks.iter().zip(used) {
        assert!(
            used || block.metadata.kind == BlockKind::Manifest,
            "image bytes outside regions"
        );
    }
    images
}

#[test]
fn all_vectors_behave_as_expected() {
    let f = fixture();
    let vectors = f.json["vectors"].as_array().unwrap();
    assert!(vectors.len() >= 15);
    for vector in vectors {
        let name = vector["name"].as_str().unwrap();
        let package = unhex(vector["package_hex"].as_str().unwrap());
        let keys = keys_for(&f, vector);

        if vector["expected_result"].as_str() == Some("reject") {
            assert_eq!(vector["failure_stage"].as_str(), Some("GCM"), "{name}");
            let (_, error) = process_package(&keys, &package)
                .err()
                .unwrap_or_else(|| panic!("{name}: expected a rejection"));
            assert_eq!(error, SessionError::InvalidTag, "{name}");
            continue;
        }

        if vector["regions"].as_array().unwrap().len() > MAX_REGIONS {
            // Beyond this build's region limit: some stage must refuse it.
            let refused = match process_package(&keys, &package) {
                Err(_) => true,
                Ok(blocks) => {
                    let m = assemble_manifest(&blocks);
                    manifest::verify(&RustCryptoPort, &keys, &m, &manifest_policy()).is_err()
                }
            };
            assert!(refused, "{name}: accepted beyond MAX_REGIONS");
            continue;
        }

        let blocks = process_package(&keys, &package)
            .unwrap_or_else(|(i, e)| panic!("{name}: block {i} rejected: {e:?}"));
        let manifest_bytes = assemble_manifest(&blocks);
        assert_eq!(
            manifest_bytes,
            unhex(vector["manifest_hex"].as_str().unwrap()),
            "{name}"
        );
        let verified =
            manifest::verify(&RustCryptoPort, &keys, &manifest_bytes, &manifest_policy())
                .unwrap_or_else(|e| panic!("{name}: manifest rejected: {e:?}"));
        let images = verify_regions(&blocks, &verified);

        let expected = vector["regions"].as_array().unwrap();
        assert_eq!(images.len(), expected.len(), "{name}");
        for ((image, region), want) in images.iter().zip(verified.regions()).zip(expected) {
            assert_eq!(
                region.start() as u64,
                want["address"].as_u64().unwrap(),
                "{name}"
            );
            assert_eq!(
                *image,
                unhex(want["plaintext_hex"].as_str().unwrap()),
                "{name}"
            );
        }
        // Decryption runs once per package, never once per block.
        assert!(keys.derivations.get() <= 1, "{name}");
    }
}

#[test]
fn tampered_manifest_is_rejected() {
    let f = fixture();
    let vector = &f.json["vectors"][0];
    let keys = keys_for(&f, vector);
    let blocks = process_package(&keys, &unhex(vector["package_hex"].as_str().unwrap())).unwrap();
    let good = assemble_manifest(&blocks);
    let check = |m: &[u8], policy: &ManifestPolicy<'_>| {
        manifest::verify(&RustCryptoPort, &keys, m, policy).err()
    };
    assert_eq!(check(&good, &manifest_policy()), None);

    let mut body = good.clone();
    body[60] ^= 1; // region length
    assert_eq!(
        check(&body, &manifest_policy()),
        Some(ManifestError::InvalidSignature)
    );

    let mut signature = good.clone();
    let last = signature.len() - 1;
    signature[last] ^= 1;
    assert_eq!(
        check(&signature, &manifest_policy()),
        Some(ManifestError::InvalidSignature)
    );

    let wrong_family = ManifestPolicy {
        family_id: FAMILY + 1,
        ..manifest_policy()
    };
    assert_eq!(
        check(&good, &wrong_family),
        Some(ManifestError::WrongFamily)
    );
    let wrong_product = ManifestPolicy {
        product_name: Some(b"other\0\0\0\0\0\0\0"),
        ..manifest_policy()
    };
    assert_eq!(
        check(&good, &wrong_product),
        Some(ManifestError::WrongProduct)
    );
}

#[test]
fn high_s_signature_is_rejected_before_verification() {
    // s -> n - s turns a valid low-S signature into an equally valid high-S one.
    const N: [u8; 32] = [
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63,
        0x25, 0x51,
    ];
    let f = fixture();
    let vector = &f.json["vectors"][0];
    let keys = keys_for(&f, vector);
    let blocks = process_package(&keys, &unhex(vector["package_hex"].as_str().unwrap())).unwrap();
    let mut m = assemble_manifest(&blocks);
    let at = m.len() - 32;
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let d = i16::from(N[i]) - i16::from(m[at + i]) - borrow;
        borrow = i16::from(d < 0);
        m[at + i] = d.rem_euclid(256) as u8;
    }
    let result = manifest::verify(&RustCryptoPort, &keys, &m, &manifest_policy());
    assert_eq!(result.err(), Some(ManifestError::InvalidSignature));
}

#[test]
fn unknown_signing_key_is_unavailable() {
    let f = fixture();
    let vector = &f.json["vectors"][0];
    let mut keys = keys_for(&f, vector);
    let blocks = process_package(&keys, &unhex(vector["package_hex"].as_str().unwrap())).unwrap();
    let m = assemble_manifest(&blocks);
    keys.signing_id += 1;
    assert_eq!(
        manifest::verify(&RustCryptoPort, &keys, &m, &manifest_policy()).err(),
        Some(ManifestError::KeyUnavailable)
    );
}

#[test]
fn encrypted_package_without_a_master_key_fails_closed() {
    let f = fixture();
    let vector = f.json["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["encryption"] == "all" && v["expected_result"].is_null())
        .unwrap();
    let mut keys = keys_for(&f, vector);
    keys.master_id += 1;
    let (_, error) = process_package(&keys, &unhex(vector["package_hex"].as_str().unwrap()))
        .err()
        .unwrap();
    assert_eq!(error, SessionError::KeyUnavailable);
    assert_eq!(keys.derivations.get(), 1);
}

/// Bit-flip robustness: no mutated block may panic the receiver, and a
/// manifest that still verifies must be byte-identical to the original.
#[test]
fn mutated_blocks_never_panic_or_change_a_verified_manifest() {
    let f = fixture();
    let mut checked = 0;
    for vector in f.json["vectors"].as_array().unwrap() {
        if vector["expected_result"].as_str() == Some("reject")
            || vector["regions"].as_array().unwrap().len() > MAX_REGIONS
        {
            continue;
        }
        let package = unhex(vector["package_hex"].as_str().unwrap());
        let original = unhex(vector["manifest_hex"].as_str().unwrap());
        let keys = keys_for(&f, vector);
        for block in 0..package.len() / BLOCK_SIZE {
            let base = block * BLOCK_SIZE;
            let header = 0..80;
            let payload = (80..BLOCK_SIZE).step_by(37);
            for offset in header.chain(payload) {
                for bit in [0u8, 7] {
                    let mut mutated = package.clone();
                    mutated[base + offset] ^= 1 << bit;
                    checked += 1;
                    let Ok(blocks) = process_package_lenient(&keys, &mutated) else {
                        continue;
                    };
                    let Some(manifest_bytes) = try_assemble_manifest(&blocks) else {
                        continue;
                    };
                    if manifest::verify(&RustCryptoPort, &keys, &manifest_bytes, &manifest_policy())
                        .is_ok()
                    {
                        assert_eq!(manifest_bytes, original, "{}", vector["name"]);
                    }
                }
            }
        }
    }
    assert!(checked > 1000);
}

/// Like [`process_package`], but a mutation that duplicates or drops a block
/// index is a rejection rather than a test failure.
fn process_package_lenient(keys: &TestKeys, package: &[u8]) -> Result<Vec<Accepted>, ()> {
    let count = package.len() / BLOCK_SIZE;
    let policy = policy(count);
    let mut session = PackageCryptoSession::new();
    let mut slots: Vec<Option<Accepted>> = (0..count).map(|_| None).collect();
    for chunk in package.chunks_exact(BLOCK_SIZE) {
        let packet: &[u8; BLOCK_SIZE] = chunk.try_into().unwrap();
        let mut plaintext = [0u8; BLOCK_PLAINTEXT_MAX];
        let Ok(Some(metadata)) =
            session.process(&RustCryptoPort, keys, &policy, packet, &mut plaintext)
        else {
            return Err(());
        };
        let slot = slots.get_mut(metadata.block_no as usize).ok_or(())?;
        if slot.is_some() {
            return Err(());
        }
        *slot = Some(Accepted {
            metadata,
            plaintext: plaintext[..metadata.plaintext_length as usize].to_vec(),
        });
    }
    slots.into_iter().collect::<Option<Vec<_>>>().ok_or(())
}
