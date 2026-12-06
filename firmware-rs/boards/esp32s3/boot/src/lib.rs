// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

//! SUF2 boot-time check for the ESP32-S3 second stage.
//!
//! The ESP-IDF bootloader still initializes the chip, reads the partition table
//! and loads the application image. This static library replaces the C
//! `flash_store.c` / `image_verify.c` boot path: it reads the retained
//! manifest, authenticates it and rehashes the installed image through the
//! shared `suf2-receiver` crate and its own `update` module, using the IDF ROM SHA
//! and micro-ecc as the crypto backend like the C loader. Its boot decision has a
//! functional hardware check; see `firmware-rs/boards/README.md`.

#![no_std]

use core::ffi::c_void;
use core::panic::PanicInfo;

use suf2_receiver::port::crypto::{CryptoPort, Sha256Hasher};
use suf2_receiver::port::key::{KeyError, KeyPort};
use suf2_receiver::types::{AES_KEY_SIZE, PUBLIC_KEY_SIZE, SALT_SIZE};
use suf2_receiver::{Status, DIGEST_SIZE, NONCE_SIZE, SIGNATURE_SIZE, TAG_SIZE};
use update::journal::{self, MetaState, COMMIT_SIZE, JOURNAL_SIZE};
use update::{package_id, verify_installed_length, Policy, Reader, Target};

#[allow(dead_code)]
mod update;

mod signing {
    include!(concat!(env!("OUT_DIR"), "/signing_keys.rs"));
}

const _: () = assert!(
    signing::TRUSTED_KEYS.len() == 1,
    "this loader requires one signing public key"
);

// META is one erase sector (the region alignment); the commit record fills its last page.
const PAGE_SIZE: u32 = 256;

type EspErr = i32;
const ESP_OK: EspErr = 0;

extern "C" {
    fn bootloader_flash_read(
        src_addr: usize,
        dest: *mut c_void,
        size: usize,
        allow_decrypt: bool,
    ) -> EspErr;
    fn bootloader_sha256_start() -> *mut c_void;
    fn bootloader_sha256_data(handle: *mut c_void, data: *const c_void, data_len: usize);
    fn bootloader_sha256_finish(handle: *mut c_void, digest: *mut u8);
    fn uECC_secp256r1() -> *const c_void;
    fn uECC_valid_public_key(public_key: *const u8, curve: *const c_void) -> i32;
    fn uECC_verify_antifault(
        public_key: *const u8,
        message_hash: *const u8,
        hash_size: u32,
        signature: *const u8,
        curve: *const c_void,
        verified_hash: *mut u8,
    ) -> i32;
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {}
}

/// Configuration the C boot code derives from the generated board header.
#[repr(C)]
pub struct BootConfig {
    pub meta_offset: u32,
    pub app_offset: u32,
    pub slot_size: u32,
    pub flash_size: u32,
    pub execution_base: u32,
    pub region_alignment: u32,
    pub family_id: u32,
    pub product_name: [u8; 12],
}

/// `suf2_rs_boot_check` result when no committed image exists (not an error).
pub const NO_COMMITTED_IMAGE: i32 = -1;

struct Sha(*mut c_void);

impl Sha256Hasher for Sha {
    fn update(&mut self, data: &[u8]) -> Result<(), Status> {
        // SAFETY: the handle came from bootloader_sha256_start and is live.
        unsafe { bootloader_sha256_data(self.0, data.as_ptr().cast(), data.len()) };
        Ok(())
    }

    fn finish(self, digest: &mut [u8; DIGEST_SIZE]) -> Result<(), Status> {
        // SAFETY: the handle is live; finish releases it.
        unsafe { bootloader_sha256_finish(self.0, digest.as_mut_ptr()) };
        Ok(())
    }
}

/// IDF ROM SHA and micro-ecc, the same backend as the C second stage.
struct Crypto;

impl CryptoPort for Crypto {
    type Sha256 = Sha;

    fn sha256_start(&self) -> Result<Sha, Status> {
        // SAFETY: plain call into the IDF bootloader support library.
        let handle = unsafe { bootloader_sha256_start() };
        if handle.is_null() {
            Err(Status::CryptoBackend)
        } else {
            Ok(Sha(handle))
        }
    }

    fn p256_verify(
        &self,
        public_key: &[u8; PUBLIC_KEY_SIZE],
        hash: &[u8; DIGEST_SIZE],
        signature: &[u8; SIGNATURE_SIZE],
    ) -> Result<(), Status> {
        let mut verified = [0u8; DIGEST_SIZE];
        // SAFETY: all pointers reference live arrays of the sizes micro-ecc expects.
        unsafe {
            let curve = uECC_secp256r1();
            if public_key[0] != 4 || uECC_valid_public_key(public_key.as_ptr().add(1), curve) == 0 {
                return Err(Status::CryptoBackend);
            }
            let ok = uECC_verify_antifault(
                public_key.as_ptr().add(1),
                hash.as_ptr(),
                DIGEST_SIZE as u32,
                signature.as_ptr(),
                curve,
                verified.as_mut_ptr(),
            );
            if ok != 1 || verified != *hash {
                return Err(Status::Signature);
            }
        }
        Ok(())
    }

    fn hkdf_sha256(
        &self,
        _: &[u8; SALT_SIZE],
        _: &[u8; AES_KEY_SIZE],
        _: &[u8],
        _: &mut [u8; AES_KEY_SIZE],
    ) -> Result<(), Status> {
        Err(Status::CryptoBackend)
    }

    fn gcm_decrypt(
        &self,
        _: &[u8; AES_KEY_SIZE],
        _: &[u8; NONCE_SIZE],
        _: &[u8],
        _: &[u8],
        _: &[u8; TAG_SIZE],
        _: &mut [u8],
    ) -> Result<(), Status> {
        Err(Status::CryptoBackend)
    }
}

/// Boot needs only the public key: it never decrypts.
struct Keys;

impl KeyPort for Keys {
    fn get_public_key(
        &self,
        key_id: u32,
        public_key: &mut [u8; PUBLIC_KEY_SIZE],
    ) -> Result<(), KeyError> {
        if key_id == 0 {
            return Err(KeyError::InvalidArgument);
        }
        if key_id != signing::TRUSTED_KEYS[0].0 {
            return Err(KeyError::NotFound);
        }
        public_key.copy_from_slice(&signing::TRUSTED_KEYS[0].1);
        Ok(())
    }

    fn get_encryption_key(
        &self,
        _: u32,
        _: &[u8; SALT_SIZE],
        _: &mut [u8; AES_KEY_SIZE],
    ) -> Result<(), KeyError> {
        Err(KeyError::NotFound)
    }
}

/// Flash reads through the bootloader's ROM-backed reader, which needs
/// word-aligned addresses, buffers and lengths.
fn read_flash(flash_size: u32, offset: u32, buf: &mut [u8]) -> Result<(), Status> {
    let end = offset
        .checked_add(buf.len() as u32)
        .ok_or(Status::Storage)?;
    if end > flash_size {
        return Err(Status::Storage);
    }
    let mut words = [0u32; 64];
    let mut offset = offset as usize;
    let mut done = 0;
    while done < buf.len() {
        let lead = offset % 4;
        let n = (buf.len() - done).min(core::mem::size_of_val(&words) - lead);
        let aligned = (lead + n + 3) & !3;
        // SAFETY: `words` is a live, word-aligned buffer of at least `aligned` bytes.
        let result = unsafe {
            bootloader_flash_read(offset - lead, words.as_mut_ptr().cast(), aligned, false)
        };
        if result != ESP_OK {
            return Err(Status::Storage);
        }
        // SAFETY: the buffer is plain bytes and `lead + n <= aligned`.
        let bytes = unsafe { core::slice::from_raw_parts(words.as_ptr().cast::<u8>(), aligned) };
        buf[done..done + n].copy_from_slice(&bytes[lead..lead + n]);
        offset += n;
        done += n;
    }
    Ok(())
}

struct AppReader<'a>(&'a BootConfig);

impl Reader for AppReader<'_> {
    fn read(&self, offset: u32, buf: &mut [u8]) -> Result<(), Status> {
        let end = offset
            .checked_add(buf.len() as u32)
            .ok_or(Status::Storage)?;
        if end > self.0.slot_size {
            return Err(Status::Storage);
        }
        read_flash(self.0.flash_size, self.0.app_offset + offset, buf)
    }
}

fn check(config: &BootConfig) -> Result<Option<u32>, Status> {
    let mut journal_bytes = [0u8; JOURNAL_SIZE];
    read_flash(config.flash_size, config.meta_offset, &mut journal_bytes)?;
    let Some(length) = journal::decode_journal(&journal_bytes) else {
        return Ok(None);
    };
    let mut commit = [0u8; COMMIT_SIZE];
    read_flash(
        config.flash_size,
        config.meta_offset + config.region_alignment - PAGE_SIZE,
        &mut commit,
    )?;
    let manifest = &journal_bytes[12..12 + length];
    let Some(committed) = journal::decode_commit(&commit) else {
        return Ok(None);
    };
    let state = if package_id(&Crypto, manifest)? == committed {
        MetaState::Committed
    } else {
        MetaState::Pending
    };
    if state != MetaState::Committed {
        return Ok(None);
    }
    let policy = Policy {
        product_name: config.product_name,
        family_id: config.family_id,
        max_regions: 1,
        require_encryption: false,
        has_decryption_key: false,
    };
    let target = Target {
        execution_base: config.execution_base,
        max_image_size: config.slot_size,
        region_alignment: config.region_alignment,
    };
    verify_installed_length(
        &Crypto,
        &Keys,
        manifest,
        &policy,
        &target,
        &AppReader(config),
    )
    .map(Some)
}

/// Authenticate the committed application against its retained manifest.
///
/// Returns 0 and the signed image length when the installed image is
/// authentic, [`NO_COMMITTED_IMAGE`] when there is nothing to boot, or a
/// positive `suf2_receiver::Status` code on failure.
///
/// # Safety
/// `config` and `image_length` must be valid for reads and writes.
#[no_mangle]
pub unsafe extern "C" fn suf2_rs_boot_check(
    config: *const BootConfig,
    image_length: *mut u32,
) -> i32 {
    let (config, image_length) = (&*config, &mut *image_length);
    match check(config) {
        Ok(Some(length)) => {
            *image_length = length;
            0
        }
        Ok(None) => NO_COMMITTED_IMAGE,
        Err(status) => status as i32,
    }
}
