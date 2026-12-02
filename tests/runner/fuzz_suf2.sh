#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
set -euo pipefail
repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
dir="$repo/build/validation/firmware-fuzz"
seconds=${SUF2_FUZZ_SECONDS:-30}
sanitizers=${SUF2_SANITIZERS:-address,undefined}
[[ $seconds =~ ^[1-9][0-9]*$ ]] || { echo "error: SUF2_FUZZ_SECONDS must be positive" >&2; exit 2; }
[[ $sanitizers =~ ^(address|undefined)(,(address|undefined))*$ ]] || {
    echo "error: SUF2_SANITIZERS must select address, undefined, or both" >&2
    exit 2
}
cmake -S "$repo/tests/firmware" -B "$dir" -DCMAKE_C_COMPILER=clang \
    -DCMAKE_BUILD_TYPE=RelWithDebInfo -DSUF2_BUILD_FUZZER=ON -DSUF2_MAX_REGIONS=8 \
    "-DSUF2_SANITIZERS=$sanitizers"
cmake --build "$dir" --parallel "${CMAKE_BUILD_PARALLEL_LEVEL:-2}"
ctest --test-dir "$dir" --output-on-failure
for mode in crypto structural; do
    corpus="$dir/$mode-corpus"
    mkdir -p "$dir/$mode-crashes"
    python3 "$repo/tests/firmware/fuzz/check_seeds.py" "$dir/native/suf2_fuzz_smoke" "$corpus" \
        > "$dir/$mode-reachability.log"
    executable=suf2_fuzz
    [[ $mode != structural ]] || executable=suf2_fuzz_structural
    {
        printf 'mode=%s seconds=%s max_len=16384 rss_limit_mb=256 sanitizers=%s\n' \
            "$mode" "$seconds" "$sanitizers"
        clang --version | head -n 1
        revision=$(git -C "$repo" rev-parse HEAD)
        printf 'revision=%s\n' "$revision"
        tracked_status=$(git -C "$repo" status --porcelain --untracked-files=no)
        if [[ -z $tracked_status ]]; then
            printf 'tracked_worktree=clean\n'
        else
            printf 'tracked_worktree=modified\ntracked_status:\n%s\n' "$tracked_status"
        fi
    } > "$dir/$mode-campaign.log"
    "$dir/native/$executable" "$corpus" "-max_total_time=$seconds" -max_len=16384 \
        -rss_limit_mb=256 -timeout=5 -print_final_stats=1 "-artifact_prefix=$dir/$mode-crashes/" \
        >> "$dir/$mode-campaign.log" 2>&1
    cat "$dir/$mode-reachability.log"
    tail -n 8 "$dir/$mode-campaign.log"
done
