// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

use std::path::PathBuf;
use std::{env, fs};

const DEFAULT_FLASH_SIZE: u32 = 0x8_0000;
const RAM_ORIGIN: u32 = 0x2000_0000;
const RAM_LENGTH: &str = "128K";

include!("../../stm32h7/layout.rs");

fn main() {
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let layout = layout();

    // The slot starts with the vector table: the loader jumps to it.
    let memory = format!(
        "MEMORY {{\n    FLASH : ORIGIN = {:#x}, LENGTH = {:#x}\n    RAM : ORIGIN = {RAM_ORIGIN:#x}, LENGTH = {RAM_LENGTH}\n}}\n",
        FLASH_BASE + layout.app_offset,
        layout.slot_size
    );
    fs::write(out.join("memory.x"), memory).unwrap();
    println!("cargo:rustc-link-search={}", out.display());
    println!("cargo:rustc-link-arg-bins=--nmagic");
    println!("cargo:rustc-link-arg-bins=-Tlink.x");
    println!("cargo:rerun-if-changed=../../stm32h7/layout.rs");
}
