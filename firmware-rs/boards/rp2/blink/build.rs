// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

use std::path::PathBuf;
use std::{env, fs};

include!("../layout.rs");

fn main() {
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let layout = layout();

    // The slot starts with the vector table, so this image has no IMAGE_DEF
    // block: the loader, not the boot ROM, starts it.
    println!("cargo:rustc-check-cfg=cfg(rp2350)");
    let rp2350 = env::var("TARGET").unwrap().starts_with("thumbv8m");
    if rp2350 {
        println!("cargo:rustc-cfg=rp2350");
    }
    let memory = format!(
        "MEMORY {{\n    FLASH : ORIGIN = {:#x}, LENGTH = {:#x}\n    RAM : ORIGIN = 0x20000000, LENGTH = {}\n}}\n",
        XIP_BASE + layout.app_offset,
        layout.slot_size,
        if rp2350 { "512K" } else { "264K" }
    );
    fs::write(out.join("memory.x"), memory).unwrap();
    println!("cargo:rustc-link-search={}", out.display());
    println!("cargo:rustc-link-arg-bins=--nmagic");
    println!("cargo:rustc-link-arg-bins=-Tlink.x");
    println!("cargo:rerun-if-changed=../layout.rs");
}
