#!/usr/bin/env bash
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
for profile in default compact sanitized; do
    args=(-DSUF2_ENABLE_SANITIZERS=OFF)
    if [[ $profile == compact ]]; then
        args+=(-DSUF2_SHA256_CTX_SIZE=256 -DSUF2_GCM_CTX_SIZE=1024
              -DSUF2_MAX_REGIONS=8 -DSUF2_DISK_TEXT_SIZE=128)
    elif [[ $profile == sanitized ]]; then
        args=(-DSUF2_ENABLE_SANITIZERS=ON "-DSUF2_SANITIZERS=$sanitizers")
    fi
    cmake -S "$repo/tests/firmware/consumer" -B "$build/consumer-$profile" \
        -DCMAKE_BUILD_TYPE=Release "${args[@]}"
    cmake --build "$build/consumer-$profile" --parallel "${CMAKE_BUILD_PARALLEL_LEVEL:-2}"
    ctest --test-dir "$build/consumer-$profile" --output-on-failure
done
for setting in SUF2_MAX_REGIONS=0 SUF2_DISK_TEXT_SIZE=4097 SUF2_SHA256_CTX_SIZE=0; do
    name=${setting%%=*}
    if cmake -S "$repo/firmware/suf2" -B "$build/invalid-$name" \
        "-D$setting" > "$build/invalid-$name.log" 2>&1; then
        echo "error: invalid configuration accepted: $setting" >&2
        exit 1
    fi
    grep -Eq 'must be a positive decimal integer|limits exceed' "$build/invalid-$name.log"
done
