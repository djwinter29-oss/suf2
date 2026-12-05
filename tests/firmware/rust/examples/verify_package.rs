// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

//! Rust twin of `tests/firmware/native/verify_package.c` for differential
//! checks: the same options and the same stages, exit 0 when the package is
//! accepted, 1 when it is rejected and 2 for usage errors.

#[path = "../port.rs"]
mod port;

use port::RustCryptoPort;
use suf2_receiver::manifest::{self, ManifestPolicy};
use suf2_receiver::port::crypto::CryptoPort;
use suf2_receiver::port::key::{KeyError, KeyPort};
use suf2_receiver::region::Region;
use suf2_receiver::session::{
    BlockKind, BlockLocation, BlockMetadata, BlockPolicy, PackageCryptoSession,
};
use suf2_receiver::{
    AES_KEY_SIZE, BLOCK_PLAINTEXT_MAX, BLOCK_SIZE, MAX_MANIFEST_SIZE, MAX_REGIONS, PUBLIC_KEY_SIZE,
    SALT_SIZE,
};

struct Keys {
    signing_id: u32,
    public: [u8; PUBLIC_KEY_SIZE],
    master: Option<(u32, [u8; AES_KEY_SIZE])>,
}

impl KeyPort for Keys {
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
        let Some((master_id, master)) = &self.master else {
            return Err(KeyError::NotFound);
        };
        if id == 0 {
            return Err(KeyError::InvalidArgument);
        }
        if id != *master_id {
            return Err(KeyError::NotFound);
        }
        RustCryptoPort
            .hkdf_sha256(salt, master, b"SUF2-PACKAGE-AEAD-v1", out)
            .map_err(|_| KeyError::BackendFailed)
    }
}

struct Block {
    metadata: BlockMetadata,
    plaintext: Vec<u8>,
}

fn number(text: &str) -> u32 {
    let parsed = match text.strip_prefix("0x") {
        Some(hex) => u32::from_str_radix(hex, 16),
        None => text.parse(),
    };
    parsed.unwrap_or_else(|_| usage())
}

fn usage() -> ! {
    eprintln!("usage: verify_package --stream FILE --key ID:PUBLICHEX [--master-file ID:FILE] [--product NAME] [--family N] [--base N] [--max-size N] [--max-regions N]");
    std::process::exit(2)
}

fn id_value(text: &str) -> (u32, &str) {
    let (id, value) = text.split_once(':').unwrap_or_else(|| usage());
    match number(id) {
        0 => usage(),
        id => (id, value),
    }
}

fn unhex(s: &str) -> Vec<u8> {
    if s.len() % 2 != 0 {
        usage();
    }
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap_or_else(|_| usage()))
        .collect()
}

fn reject(why: &str) -> bool {
    eprintln!("{why}");
    false
}

fn verify_images(
    blocks: &[Block],
    verified: &manifest::VerifiedManifest<'_>,
    base: u32,
    capacity: u32,
) -> bool {
    let mut next = 0;
    for region in verified.regions() {
        let mut address = u64::from(region.start());
        let mut remaining = region.length();
        if address < u64::from(base)
            || address + u64::from(remaining) > u64::from(base) + u64::from(capacity)
        {
            return reject("region outside the requested image window");
        }
        let mut hash = Region::new();
        if hash.init(&RustCryptoPort, remaining).is_err() {
            return reject("region start");
        }
        while remaining > 0 {
            while next < blocks.len() && blocks[next].metadata.kind == BlockKind::Manifest {
                next += 1;
            }
            if next == blocks.len() {
                break;
            }
            let block = &blocks[next];
            next += 1;
            let length = block.metadata.plaintext_length;
            let BlockLocation::Image(at) = block.metadata.location else {
                unreachable!()
            };
            if u64::from(at) != address || length > remaining {
                hash.finish(None).ok();
                return reject("noncanonical or excess image bytes");
            }
            if hash.update(&block.plaintext).is_err() {
                return reject("region update");
            }
            address += u64::from(length);
            remaining -= length;
        }
        let mut digest = [0u8; 32];
        if hash.finish(Some(&mut digest)).is_err() || &digest != region.digest() {
            return reject("region digest or coverage failed");
        }
    }
    while next < blocks.len() && blocks[next].metadata.kind == BlockKind::Manifest {
        next += 1;
    }
    next == blocks.len() || reject("image bytes outside the signed regions")
}

#[allow(clippy::too_many_arguments)]
fn verify(
    keys: &Keys,
    package: &[u8],
    product: &[u8; 12],
    family: u32,
    base: u32,
    capacity: u32,
    max_regions: u32,
) -> bool {
    let count = package.len() / BLOCK_SIZE;
    let policy = BlockPolicy {
        family_id: family,
        max_blocks: count as u32,
        max_manifest_size: MAX_MANIFEST_SIZE as u32,
        image_capacity: BLOCK_PLAINTEXT_MAX as u32,
        manifest_capacity: BLOCK_PLAINTEXT_MAX as u32,
        require_encryption: false,
    };
    let mut session = PackageCryptoSession::new();
    let mut slots: Vec<Option<Block>> = (0..count).map(|_| None).collect();
    for chunk in package.chunks_exact(BLOCK_SIZE) {
        let packet: &[u8; BLOCK_SIZE] = chunk.try_into().unwrap();
        let mut plaintext = [0u8; BLOCK_PLAINTEXT_MAX];
        let Ok(Some(metadata)) =
            session.process(&RustCryptoPort, keys, &policy, packet, &mut plaintext)
        else {
            return reject("block rejected");
        };
        if metadata.num_blocks as usize != count || slots[metadata.block_no as usize].is_some() {
            return reject("inconsistent count or duplicate block index");
        }
        slots[metadata.block_no as usize] = Some(Block {
            metadata,
            plaintext: plaintext[..metadata.plaintext_length as usize].to_vec(),
        });
    }
    let blocks: Vec<Block> = slots
        .into_iter()
        .map(|s| s.expect("every index present"))
        .collect();
    let mut manifest_bytes = [0u8; MAX_MANIFEST_SIZE];
    let mut covered = [false; MAX_MANIFEST_SIZE];
    let mut length = 0;
    for block in blocks
        .iter()
        .filter(|b| b.metadata.kind == BlockKind::Manifest)
    {
        let BlockLocation::Manifest(offset) = block.metadata.location else {
            unreachable!()
        };
        let offset = offset as usize;
        for (j, &byte) in block.plaintext.iter().enumerate() {
            if covered[offset + j] {
                return reject("overlapping manifest fragments");
            }
            covered[offset + j] = true;
            manifest_bytes[offset + j] = byte;
        }
        length = length.max(offset + block.plaintext.len());
    }
    if !covered[..length].iter().all(|&c| c) {
        return reject("incomplete manifest coverage");
    }
    let manifest_policy = ManifestPolicy {
        family_id: family,
        max_regions,
        product_name: Some(product),
        min_security_version: None,
    };
    match manifest::verify(
        &RustCryptoPort,
        keys,
        &manifest_bytes[..length],
        &manifest_policy,
    ) {
        Ok(verified) => verify_images(&blocks, &verified, base, capacity),
        Err(e) => reject(&format!("manifest rejected: {e:?}")),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() % 2 != 0 {
        usage();
    }
    let (mut path, mut signing, mut master_file) = (None, None, None);
    let mut product = *b"suf2 test\0\0\0";
    let (mut family, mut base, mut capacity, mut max_regions) =
        (0x1234_5678, 0x1002_0000, 65536, MAX_REGIONS as u32);
    for pair in args.chunks_exact(2) {
        let value = pair[1].as_str();
        match pair[0].as_str() {
            "--stream" => path = Some(value.to_string()),
            "--key" => signing = Some(id_value(value)),
            "--master-file" => master_file = Some(id_value(value)),
            "--product" => {
                if value.len() > product.len() {
                    usage();
                }
                product = [0; 12];
                product[..value.len()].copy_from_slice(value.as_bytes());
            }
            "--family" => family = number(value),
            "--base" => base = number(value),
            "--max-size" => capacity = number(value),
            "--max-regions" => max_regions = number(value),
            _ => usage(),
        }
    }
    let (Some(path), Some((signing_id, public_hex))) = (path, signing) else {
        usage()
    };
    if capacity == 0
        || max_regions == 0
        || max_regions as usize > MAX_REGIONS
        || u64::from(base) + u64::from(capacity) > 1 << 32
    {
        usage();
    }
    let public: [u8; PUBLIC_KEY_SIZE] = unhex(public_hex).try_into().unwrap_or_else(|_| usage());
    let master = master_file.map(|(id, file)| {
        let key = std::fs::read(file).unwrap_or_else(|_| usage());
        (
            id,
            <[u8; AES_KEY_SIZE]>::try_from(key).unwrap_or_else(|_| usage()),
        )
    });
    let package = std::fs::read(path).unwrap_or_else(|_| usage());
    if package.len() < 2 * BLOCK_SIZE
        || package.len() % BLOCK_SIZE != 0
        || (package.len() / BLOCK_SIZE) as u64 > u64::from(capacity) + MAX_MANIFEST_SIZE as u64
    {
        eprintln!("invalid package file size");
        std::process::exit(1);
    }
    let keys = Keys {
        signing_id,
        public,
        master,
    };
    std::process::exit(
        if verify(
            &keys,
            &package,
            &product,
            family,
            base,
            capacity,
            max_regions,
        ) {
            0
        } else {
            1
        },
    );
}
