#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
# Build the SUF2 loader and example app, and optionally run portable firmware tests.
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: tools/firmware/build.sh [options] [rp2040|rp2350|stm32h753|blackpill|esp32s3|all] [-- extra cmake args]

Builds the SUF2 loader and the blink example into build/<board>.
all includes RP2040, RP2350, STM32H753, Black Pill and ESP32-S3. ESP32-S3 requires installed ESP-IDF tools.

Options:
  --key FILE      private key used to sign blink.suf2
                                    (default: secret/signing-private.pem, development only)
  --no-sign       do not pack blink.suf2
  --test          also run portable Ceedling and native library checks
  --test-only     run the tests and build no board
  --clean         delete the build folder first
  --debug         Debug build instead of MinSizeRel
  -h, --help      show this help

Examples:
  tools/firmware/build.sh rp2040
  tools/firmware/build.sh stm32h753
  tools/firmware/build.sh esp32s3
  tools/firmware/build.sh all --test
  tools/firmware/build.sh rp2350 -- -DPICO_BOARD=pimoroni_pico_plus2_rp2350
  tools/firmware/build.sh blackpill
EOF
}

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
board=rp2040
key=""
sign=1
test=0
build_boards=1
clean=0
build_type=""
extra=()

while [[ $# -gt 0 ]]; do
    case $1 in
        rp2040|rp2350|stm32h753|blackpill|esp32s3|all) board=$1 ;;
        --key)
            if [[ $# -lt 2 || -z $2 || $2 == -* ]]; then
                echo "error: --key requires a file path" >&2
                exit 2
            fi
            key=$(realpath "$2"); shift ;;
        --no-sign) sign=0 ;;
        --test) test=1 ;;
        --test-only) test=1; build_boards=0 ;;
        --clean) clean=1 ;;
        --debug) build_type=Debug ;;
        -h|--help) usage; exit 0 ;;
        --) shift; extra=("$@"); break ;;
        *) echo "unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
    shift
done

generator=()
command -v ninja >/dev/null && generator=(-G Ninja)

need_submodules() {
    if [[ ! -f $repo/firmware/lib/mbedtls/CMakeLists.txt ]]; then
        echo "==> fetching Mbed TLS"
        git -C "$repo" submodule update --init firmware/lib/mbedtls
    fi
    if [[ $1 == sdk && ! -f $repo/firmware/lib/pico-sdk/lib/tinyusb/src/tusb.h ]]; then
        echo "==> fetching pico-sdk and TinyUSB"
        git -C "$repo" submodule update --init firmware/lib/pico-sdk
        git -C "$repo/firmware/lib/pico-sdk" submodule update --init lib/tinyusb
    fi
}

prepare_signing_key() {
    if [[ -z $key ]]; then
        key=$repo/secret/signing-private.pem
    fi
    if [[ ! -f $key ]]; then
        echo "error: signing key not found: $key" >&2
        exit 1
    fi
}

run_tests() {
    echo "==> Ceedling portable source tests"
    if [[ $clean == 1 ]]; then
        "$repo/tests/runner/run_unit_tests.sh" clobber
    fi
    "$repo/tests/runner/run_unit_tests.sh"
    need_submodules core
    local dir=$repo/build/tests-firmware
    [[ $clean == 1 ]] && rm -rf "$dir"
    echo "==> native firmware system checks"
    cmake -S "$repo/tests/firmware" -B "$dir" "${generator[@]}" "${extra[@]}"
    cmake --build "$dir"
    ctest --test-dir "$dir" --output-on-failure
}

build_board() {
    local b=$1 dir=$repo/build/$1 args=()
    need_submodules sdk
    [[ $clean == 1 ]] && rm -rf "$dir"
    if [[ -f $dir/CMakeCache.txt ]] &&
        ! grep -Fxq "CMAKE_HOME_DIRECTORY:INTERNAL=$repo/firmware/boards/rp2" "$dir/CMakeCache.txt"; then
        echo "error: $dir uses the old source layout; run tools/firmware/build.sh $b --clean" >&2
        exit 1
    fi
    if [[ $sign == 1 ]]; then
        prepare_signing_key
        args+=("-DSUF2_SIGNING_KEY=$key")
    else
        args+=("-DSUF2_SIGNING_KEY=")
    fi
    [[ -n $build_type ]] && args+=("-DCMAKE_BUILD_TYPE=$build_type")
    echo "==> building $b"
    cmake -S "$repo/firmware/boards/rp2" -B "$dir" "${generator[@]}" \
        "-DSUF2_BOARD=$b" "${args[@]}" "${extra[@]}"
    cmake --build "$dir"
    echo
    echo "$b outputs:"
    for f in "$b.uf2" blink.suf2; do
        if [[ -f $dir/$f ]]; then echo "  ${dir#"$repo"/}/$f"; fi
    done
}

build_stm32() {
    local b=$1 dir=$repo/build/$1 args=()
    local source_dir=$repo/firmware/boards/stm32h7 device_module=cmsis_device_h7
    if [[ $b == blackpill ]]; then
        source_dir=$repo/firmware/boards/blackpill
        device_module=cmsis_device_f4
    fi
    need_submodules core
    local module
    for module in tinyusb CMSIS_5 "$device_module"; do
        if [[ ! -e $repo/firmware/lib/$module/.git ]]; then
            echo "==> fetching $module"
            git -C "$repo" submodule update --init --depth 1 "firmware/lib/$module"
        fi
    done
    [[ $clean == 1 ]] && rm -rf "$dir"
    if [[ $sign == 1 ]]; then
        prepare_signing_key
        args+=("-DSUF2_SIGNING_KEY=$key")
    else
        args+=("-DSUF2_SIGNING_KEY=")
    fi
    [[ -n $build_type ]] && args+=("-DCMAKE_BUILD_TYPE=$build_type")
    echo "==> building $b"
    cmake -S "$source_dir" -B "$dir" "${generator[@]}" \
        "-DSUF2_BOARD=$b" "${args[@]}" "${extra[@]}"
    cmake --build "$dir"
    echo
    echo "$b outputs:"
    echo "  ${dir#"$repo"/}/$b.bin (loader, program at 0x08000000 with ST-LINK/SWD)"
    if [[ -f $dir/blink.suf2 ]]; then echo "  ${dir#"$repo"/}/blink.suf2"; fi
}

build_esp32() {
    local dir=$repo/build/esp32s3 args=()
    if [[ ! -f $repo/firmware/lib/esp-idf/export.sh ]]; then
        git -C "$repo" submodule update --init --recursive firmware/lib/esp-idf
    fi
    if [[ ! -f $repo/firmware/lib/tinyusb/src/tusb.h ]]; then
        git -C "$repo" submodule update --init firmware/lib/tinyusb
    fi
    # shellcheck source=tools/firmware/lib/esp_idf_env.sh
    source "$repo/tools/firmware/lib/esp_idf_env.sh"
    suf2_esp32_environment "$repo"
    [[ $clean == 1 ]] && rm -rf "$dir"
    if [[ $sign == 1 ]]; then
        prepare_signing_key
        args+=("-DSUF2_SIGNING_KEY=$key")
    else
        args+=("-DSUF2_SIGNING_KEY=")
    fi
    [[ -n $build_type ]] && args+=("-DCMAKE_BUILD_TYPE=$build_type")
    local project
    for project in suf2-boot blink; do
        echo "==> building esp32s3/$project"
        idf.py -C "$repo/firmware/boards/esp32s3/$project" -B "$dir/$project" \
            "${args[@]}" "${extra[@]}" build
    done
    echo "esp32s3 outputs:"
    echo "  build/esp32s3/esp32s3.bin (initial serial provisioning at 0x0)"
    if [[ $sign == 1 ]]; then echo "  build/esp32s3/blink.suf2"; fi
}

[[ $test == 1 ]] && run_tests
if [[ $build_boards == 1 ]]; then
    if [[ $board == all ]]; then
        build_board rp2040
        build_board rp2350
        build_stm32 stm32h753
        build_stm32 blackpill
        build_esp32
    elif [[ $board == stm32h753 || $board == blackpill ]]; then
        build_stm32 "$board"
    elif [[ $board == esp32s3 ]]; then
        build_esp32
    else
        build_board "$board"
    fi
fi
