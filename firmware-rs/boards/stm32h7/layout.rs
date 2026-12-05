// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

// Flash layout shared by the loader and application build scripts, mirroring
// firmware/boards/stm32h7/suf2_stm32h7.cmake:
//
//   [0, L)         loader
//   [L, L+128K)    META: install journal and commit record (one erase sector)
//   [L+128K, end)  application slot
//
// Included with `include!` from each build.rs, after it defines DEFAULT_FLASH_SIZE.

const SECTOR: u32 = 0x2_0000;
const FLASH_BASE: u32 = 0x0800_0000;

#[allow(dead_code)]
struct Layout {
    flash_size: u32,
    loader_size: u32,
    meta_offset: u32,
    app_offset: u32,
    slot_size: u32,
    max_image_size: u32,
}

fn env_u32(name: &str, default: u32) -> u32 {
    println!("cargo:rerun-if-env-changed={name}");
    match std::env::var(name) {
        Ok(text) => {
            let text = text.trim();
            let parsed = match text.strip_prefix("0x") {
                Some(hex) => u32::from_str_radix(hex, 16),
                None => text.parse(),
            };
            parsed.unwrap_or_else(|_| panic!("{name} must be an integer"))
        }
        Err(_) => default,
    }
}

fn layout() -> Layout {
    let flash_size = env_u32("SUF2_FLASH_SIZE", DEFAULT_FLASH_SIZE);
    let loader_size = env_u32("SUF2_LOADER_SIZE", SECTOR);
    assert!(loader_size >= SECTOR && loader_size % SECTOR == 0, "SUF2_LOADER_SIZE must be a nonzero multiple of 128 KiB");
    let app_offset = loader_size + SECTOR;
    assert!(app_offset < flash_size, "SUF2_LOADER_SIZE leaves no application slot");
    let slot_size = (flash_size - app_offset) / SECTOR * SECTOR;
    let max_image_size = match env_u32("SUF2_MAX_IMAGE_SIZE", 0) {
        0 => slot_size,
        size => size.min(slot_size),
    };
    Layout { flash_size, loader_size, meta_offset: loader_size, app_offset, slot_size, max_image_size }
}
