// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

// Generates the trusted signing-key table with the same script the C and the
// other Rust loaders use.

use std::path::PathBuf;
use std::process::Command;
use std::{env, fs};

fn env_string(name: &str) -> Option<String> {
    println!("cargo:rerun-if-env-changed={name}");
    env::var(name).ok()
}

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let repo = fs::canonicalize(manifest.join("../../../..")).unwrap();
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let production = env_string("SUF2_PRODUCTION").is_some_and(|v| v != "0" && !v.is_empty());
    let signing = env_string("SUF2_SIGNING_KEY")
        .unwrap_or_else(|| format!("1:{}", repo.join("secret/signing-public.pem").display()));

    let script = repo.join("tools/firmware/lib/suf2_keys_rust.py");
    let mut command = Command::new("python3");
    command
        .arg(&script)
        .args(["--key-type", "signing", "--output"])
        .arg(out.join("signing_keys.rs"));
    if production {
        command
            .arg("--production")
            .arg("--forbid-dir")
            .arg(repo.join("secret"));
    }
    command.arg(&signing);
    assert!(
        command.status().expect("python3 is required").success(),
        "key table generation failed"
    );
    println!("cargo:rerun-if-changed={}", script.display());
    if let Some((_, path)) = signing.split_once(':') {
        println!("cargo:rerun-if-changed={path}");
    }
}
