// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

use std::path::{Path, PathBuf};
use std::process::Command;
use std::{env, fs};

include!("../layout.rs");

fn env_string(name: &str) -> Option<String> {
    println!("cargo:rerun-if-env-changed={name}");
    env::var(name).ok()
}

fn generate_keys(repo: &Path, out: &Path, key_type: &str, specs: &[String], production: bool) {
    let mut command = Command::new("python3");
    command
        .arg(repo.join("tools/firmware/lib/suf2_keys_rust.py"))
        .args(["--key-type", key_type, "--output"])
        .arg(out.join(format!("{key_type}_keys.rs")));
    if production {
        command
            .arg("--production")
            .arg("--forbid-dir")
            .arg(repo.join("secret"));
    }
    command.args(specs);
    let status = command
        .status()
        .expect("python3 is required to generate key tables");
    assert!(status.success(), "key table generation failed");
}

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let repo = fs::canonicalize(manifest.join("../../../..")).unwrap();
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let layout = layout();

    let production = env_string("SUF2_PRODUCTION").is_some_and(|v| v != "0" && !v.is_empty());
    let signing = env_string("SUF2_SIGNING_KEY")
        .unwrap_or_else(|| format!("1:{}", repo.join("secret/signing-public.pem").display()));
    let decryption = env_string("SUF2_DECRYPTION_KEYS")
        .unwrap_or_else(|| format!("1:{}", repo.join("secret/master-key.pem").display()));
    let master: Vec<String> = decryption
        .split_whitespace()
        .filter(|s| *s != "none")
        .map(String::from)
        .collect();
    assert!(
        master.len() <= 1,
        "this loader supports at most one SUF2_DECRYPTION_KEYS entry"
    );
    let signing_id: u32 = signing
        .split(':')
        .next()
        .unwrap()
        .parse()
        .expect("SUF2_SIGNING_KEY must be ID:PATH");

    generate_keys(
        &repo,
        &out,
        "signing",
        std::slice::from_ref(&signing),
        production,
    );
    generate_keys(&repo, &out, "master", &master, production);
    println!(
        "cargo:rerun-if-changed={}",
        repo.join("tools/firmware/lib/suf2_keys_rust.py").display()
    );
    for spec in master.iter().chain([&signing]) {
        if let Some((_, path)) = spec.split_once(':') {
            println!("cargo:rerun-if-changed={path}");
        }
    }

    let rp2350 = env::var("TARGET").unwrap().starts_with("thumbv8m");
    let (default_product, default_family) = if rp2350 {
        ("SUF2RP2350", 0xe48b_ff59)
    } else {
        ("SUF2RP2040", 0xe48b_ff56)
    };
    let product = env_string("SUF2_PRODUCT_NAME").unwrap_or_else(|| default_product.into());
    assert!(
        product.len() <= 12 && product.is_ascii(),
        "SUF2_PRODUCT_NAME must be at most 12 ASCII characters"
    );
    let mut name = [0u8; 12];
    name[..product.len()].copy_from_slice(product.as_bytes());
    let family = env_u32("SUF2_FAMILY_ID", default_family);
    let max_blocks = env_u32("SUF2_MAX_PACKAGE_BLOCKS", 4200);
    let vid = env_u32("SUF2_USB_VID", 0x1209);
    let pid = env_u32("SUF2_USB_PID", 0x0001);

    let board = if rp2350 { "rp2350" } else { "rp2040" };
    let config = format!(
        "pub const BOARD_NAME: &str = {board:?};\n\
         pub const FLASH_BASE: u32 = 0x1000_0000;\n\
         pub const REGION_ALIGNMENT: u32 = 4096;\n\
         pub const FLASH_SIZE: u32 = {:#x};\n\
         pub const META_OFFSET: u32 = {:#x};\n\
         pub const APP_OFFSET: u32 = {:#x};\n\
         pub const SLOT_SIZE: u32 = {:#x};\n\
         pub const MAX_IMAGE_SIZE: u32 = {:#x};\n\
         pub const MAX_PACKAGE_BLOCKS: usize = {max_blocks};\n\
         pub const PRODUCT_NAME: [u8; 12] = {name:?};\n\
         pub const FAMILY_ID: u32 = {family:#x};\n\
         pub const SIGNING_KEY_ID: u32 = {signing_id};\n\
         pub const PRODUCTION: bool = {production};\n\
         pub const USB_VID: u16 = {vid:#x};\n\
         pub const USB_PID: u16 = {pid:#x};\n\
         pub const USB_MANUFACTURER: &str = {:?};\n\
         pub const USB_PRODUCT: &str = {:?};\n",
        layout.flash_size,
        layout.meta_offset,
        layout.app_offset,
        layout.slot_size,
        layout.max_image_size,
        env_string("SUF2_USB_MANUFACTURER").unwrap_or_else(|| "SUF2 project".into()),
        env_string("SUF2_USB_PRODUCT").unwrap_or_else(|| "SUF2 Loader".into()),
    );
    fs::write(out.join("config.rs"), config).unwrap();

    println!("cargo:rustc-check-cfg=cfg(rp2350)");
    // RP2350 needs an image definition block first; RP2040 needs the 256-byte boot2 stage first.
    let memory = if rp2350 {
        println!("cargo:rustc-cfg=rp2350");
        format!(
            "MEMORY {{\n    FLASH : ORIGIN = 0x10000000, LENGTH = {:#x}\n    RAM : ORIGIN = 0x20000000, LENGTH = 512K\n}}\n\n\
             SECTIONS {{\n    .start_block : ALIGN(4) {{ KEEP(*(.start_block)); }} > FLASH\n}} INSERT AFTER .vector_table;\n\
             _stext = ADDR(.start_block) + SIZEOF(.start_block);\n\n\
             SECTIONS {{\n    .end_block : ALIGN(4) {{ KEEP(*(.end_block)); }} > FLASH\n}} INSERT AFTER .text;\n",
            layout.loader_size
        )
    } else {
        format!(
            "MEMORY {{\n    BOOT2 : ORIGIN = 0x10000000, LENGTH = 0x100\n    FLASH : ORIGIN = 0x10000100, LENGTH = {:#x}\n    RAM : ORIGIN = 0x20000000, LENGTH = 264K\n}}\n\n\
             SECTIONS {{\n    .boot2 ORIGIN(BOOT2) : {{ KEEP(*(.boot2)); }} > BOOT2\n}} INSERT BEFORE .text;\n",
            layout.loader_size - 0x100
        )
    };
    fs::write(out.join("memory.x"), memory).unwrap();
    println!("cargo:rustc-link-search={}", out.display());
    println!("cargo:rustc-link-arg-bins=--nmagic");
    println!("cargo:rustc-link-arg-bins=-Tlink.x");
    println!("cargo:rerun-if-changed=../layout.rs");
}
