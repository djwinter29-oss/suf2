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

for regions in 4 8; do
    echo "== SUF2_MAX_REGIONS=$regions =="
    export SUF2_MAX_REGIONS=$regions
    (cd "$repo/firmware-rs" && cargo test --locked --workspace)
    (cd "$repo/tests/firmware/rust" && cargo test --locked)
done
(cd "$repo/firmware-rs" && cargo build --locked --workspace --release)
