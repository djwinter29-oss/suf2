// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

//! Mirrors the C build option `SUF2_MAX_REGIONS` through an environment
//! variable of the same name. The default is 4.

use std::{env, fs, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-env-changed=SUF2_MAX_REGIONS");
    let value = env::var("SUF2_MAX_REGIONS").unwrap_or_else(|_| "4".into());
    let regions: u32 = value
        .parse()
        .unwrap_or_else(|_| panic!("SUF2_MAX_REGIONS must be an integer, got {value:?}"));
    // Keeps 120 + 40 * regions inside a 32-bit manifest length.
    assert!(
        (1..=107_374_179).contains(&regions),
        "SUF2_MAX_REGIONS must be between 1 and 107374179"
    );
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("config.rs");
    fs::write(out, format!("pub const MAX_REGIONS: usize = {regions};\n")).unwrap();
}
