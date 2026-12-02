#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
set -euo pipefail
repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
build="$repo/build/validation/library"
sanitizers=${SUF2_SANITIZERS:-address,undefined}
[[ $sanitizers =~ ^(address|undefined)(,(address|undefined))*$ ]] || {
    echo "error: SUF2_SANITIZERS must select address, undefined, or both" >&2
    exit 2
}
cmake -S "$repo/firmware/suf2" -B "$build/core-only" -DSUF2_ENABLE_SANITIZERS=OFF
cmake --build "$build/core-only" --parallel "${CMAKE_BUILD_PARALLEL_LEVEL:-2}"
printf -v custom_info '%04096d' 0
for profile in default compact sanitized custom-info empty-info provider; do
    args=(-DSUF2_ENABLE_SANITIZERS=OFF)
    if [[ $profile == compact ]]; then
        args+=(-DSUF2_SHA256_CTX_SIZE=256 -DSUF2_GCM_CTX_SIZE=1024
              -DSUF2_MAX_REGIONS=8 -DSUF2_DISK_TEXT_SIZE=128)
    elif [[ $profile == sanitized ]]; then
        args=(-DSUF2_ENABLE_SANITIZERS=ON "-DSUF2_SANITIZERS=$sanitizers")
    elif [[ $profile == custom-info ]]; then
        args=(-DSUF2_ENABLE_SANITIZERS=ON "-DSUF2_SANITIZERS=$sanitizers"
              "-DSUF2_TEST_CUSTOM_DISK_INFO=$custom_info" -DSUF2_DISK_TEXT_SIZE=128)
    elif [[ $profile == empty-info ]]; then
        args+=(-DSUF2_TEST_CUSTOM_DISK_INFO= -DSUF2_DISK_TEXT_SIZE=128)
    elif [[ $profile == provider ]]; then
        args+=(-DSUF2_TEST_PROVIDER_CHECKS=ON)
    fi
    cmake -S "$repo/tests/firmware/consumer" -B "$build/consumer-$profile" \
        -DCMAKE_BUILD_TYPE=Release "${args[@]}"
    cmake --build "$build/consumer-$profile" --parallel "${CMAKE_BUILD_PARALLEL_LEVEL:-2}"
    ctest --test-dir "$build/consumer-$profile" --output-on-failure
done
cmake -S "$repo/tests/firmware/consumer" -B "$build/invalid-disk-info" \
    "-DSUF2_TEST_CUSTOM_DISK_INFO=${custom_info}!" > "$build/invalid-disk-info.log" 2>&1
if cmake --build "$build/invalid-disk-info" >> "$build/invalid-disk-info.log" 2>&1; then
    echo "error: oversized custom disk information accepted" >&2
    exit 1
fi
grep -Fq 'SUF2_DISK_INFO_TEXT exceeds its FAT cluster' "$build/invalid-disk-info.log"
for setting in SUF2_MAX_REGIONS=0 SUF2_DISK_TEXT_SIZE=4097 SUF2_SHA256_CTX_SIZE=0; do
    name=${setting%%=*}
    if cmake -S "$repo/firmware/suf2" -B "$build/invalid-$name" \
        "-D$setting" > "$build/invalid-$name.log" 2>&1; then
        echo "error: invalid configuration accepted: $setting" >&2
        exit 1
    fi
    grep -Eq 'must be a positive decimal integer|limits exceed' "$build/invalid-$name.log"
done
