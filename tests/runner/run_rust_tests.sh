#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
# Test the experimental Rust receiver: crate unit tests and the shared vectors,
# each with the default and the 8-region build, as the C library is checked.
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
command -v cargo >/dev/null || {
    echo "error: cargo not found; install Rust from https://rustup.rs" >&2
    exit 1
}

if cargo fmt --version >/dev/null 2>&1 && cargo clippy --version >/dev/null 2>&1; then
    for crate in firmware-rs tests/firmware/rust; do
        (cd "$repo/$crate" && cargo fmt --all -- --check &&
            cargo clippy --locked --all-targets -- -D warnings)
    done
else
    echo "skipped: rustfmt/clippy not installed (rustup component add rustfmt clippy)"
fi

(cd "$repo/firmware-rs" && cargo test --locked --workspace)
(cd "$repo/tests/firmware/rust" && cargo test --locked)
(cd "$repo/firmware-rs" && cargo build --locked --workspace --release)

# Differential check against the C receiver; needs cmake and the pinned Mbed TLS.
if command -v cmake >/dev/null && [[ -d $repo/firmware/lib/mbedtls ]]; then
    c_build="$repo/build/validation/rust-vs-c"
    cmake -S "$repo/tests/firmware" -B "$c_build" -DCMAKE_BUILD_TYPE=Release \
        -DSUF2_ENABLE_SANITIZERS=OFF >/dev/null
    cmake --build "$c_build" --target suf2_verify_package --parallel "${CMAKE_BUILD_PARALLEL_LEVEL:-2}" >/dev/null
    (cd "$repo/tests/firmware/rust" && cargo build --locked --release --example verify_package)
    python3 "$repo/tests/firmware/rust/differential.py" \
        "$repo/build/rust-conformance/release/examples/verify_package" \
        "$c_build/native/suf2_verify_package"
else
    echo "skipped: Rust/C differential check needs cmake and firmware/lib/mbedtls"
fi
