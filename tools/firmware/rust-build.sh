#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
# Build the experimental Rust board demos (firmware-rs/) into build/rust-<board>/,
# next to the layout of the C builds (build/<board>/). Never flashes.
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
tools=$repo/tools/firmware/lib

usage() {
    cat <<'EOF'
usage: tools/firmware/rust-build.sh [options] [rp2040|rp2350|stm32h753|blackpill|esp32s3|all] [-- extra idf.py args]

  --clean       remove build/rust-<board>/ first
  --key FILE    private key used to sign blink.suf2
                (default: secret/signing-private.pem, development only)
  --no-sign     do not pack blink.suf2 or blink-encrypted.suf2

Loader trust keys and layout come from the environment variables read by the
crates (SUF2_SIGNING_KEY=id:public-key, SUF2_PRODUCTION, ...); see
firmware-rs/boards/README.md.

Outputs per board in build/rust-<board>/:
  <board>.{elf,uf2,hex,bin}    loader / second-stage bootloader
  blink.{elf,bin,hex}          example application
  blink.suf2                   signed only
  blink-encrypted.suf2         signed and fully encrypted (secret/master-key.pem, id 1)
  esp32s3 also: partition-table.bin
EOF
}

board=rp2040
clean=0
extra=()
sign=1
key=
while [[ $# -gt 0 ]]; do
    case $1 in
        rp2040 | rp2350 | stm32h753 | blackpill | esp32s3 | all) board=$1 ;;
        --clean) clean=1 ;;
        --no-sign) sign=0 ;;
        --) shift; extra=("$@"); break ;;
        --key) key=${2:?--key needs a file}; shift ;;
        -h | --help) usage; exit 0 ;;
        *) echo "unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
    shift
done

if [[ $sign == 1 ]]; then
    key=${key:-$repo/secret/signing-private.pem}
    [[ -f $key ]] || { echo "error: signing key not found: $key" >&2; exit 1; }
fi
# shellcheck disable=SC1091
[[ -f $HOME/.cargo/env ]] && source "$HOME/.cargo/env"
command -v cargo >/dev/null || { echo "error: cargo not found" >&2; exit 1; }

# pack_blink OUT_DIR INPUT PRODUCT FAMILY BASE
pack_blink() {
    local out=$1
    [[ $sign == 1 ]] || return 0
    rm -f "$out/blink.suf2" "$out/blink-encrypted.suf2"
    "$repo/tools/host/run_python.sh" pack --input "$2" --output "$out/blink.suf2" \
        --key "$key" --key-id 1 --product "$3" --family "$4" --base "$5" \
        --creator suf2-rs
    "$repo/tools/host/run_python.sh" pack --input "$2" --output "$out/blink-encrypted.suf2" \
        --key "$key" --key-id 1 --product "$3" --family "$4" --base "$5" \
        --creator suf2-rs --encrypt all --master-key "$repo/secret/master-key.pem" \
        --master-key-id 1
}

# images OUT_DIR NAME ELF FAMILY FORMAT...: write NAME.<format> from an ELF
images() {
    local out=$1 name=$2 elf=$3 family=$4 fmt
    shift 4
    cp "$elf" "$out/$name.elf"
    for fmt in "$@"; do
        python3 "$tools/elf_image.py" "$elf" "$out/$name.$fmt" --format "$fmt" --family "$family" 2>/dev/null
    done
}

finish() {
    local out=$1
    shift
    echo
    echo "$board outputs (experimental; build-verified only, not flashed):"
    local f
    for f in "$@"; do
        [[ -f $out/$f ]] && echo "  ${out#"$repo"/}/$f"
    done
    return 0
}

# build_cortex BOARD TARGET LOADER_PKG BLINK_PKG PRODUCT FAMILY BASE FORMAT
build_cortex() {
    local b=$1 target=$2 loader=$3 blink=$4 product=$5 family=$6 base=$7
    local out=$repo/build/rust-$b
    [[ $clean == 1 ]] && rm -rf "$out"
    mkdir -p "$out"
    echo "==> building $b"
    (cd "$repo/firmware-rs/boards" &&
        CARGO_TARGET_DIR=$out/cargo cargo build --release --target "$target" -p "$loader" -p "$blink")
    local release=$out/cargo/$target/release
    images "$out" "$b" "$release/$loader" "$family" bin hex uf2
    images "$out" blink "$release/$blink" "$family" bin hex
    pack_blink "$out" "$out/blink.elf" "$product" "$family" "$base"
    finish "$out" "$b".{elf,uf2,hex,bin} blink.{elf,bin,hex,suf2} blink-encrypted.suf2
}

# build_esp32s3_boot BUILD_DIR: IDF second-stage bootloader whose SUF2 boot decision
# is the Rust crate firmware-rs/boards/esp32s3/boot (IDF project: esp32s3/idf).
build_esp32s3_boot() (
    export IDF_PATH=${IDF_PATH:-$repo/firmware/lib/esp-idf}
    # shellcheck source=tools/firmware/lib/esp_idf_env.sh
    source "$tools/esp_idf_env.sh"
    suf2_esp32_environment "$repo"
    # Keep IDF's compiler first: espup's newer GCC fails IDF's tool version check.
    local idf_path_env=$PATH
    # shellcheck disable=SC1091
    [[ -f $HOME/export-esp.sh ]] && source "$HOME/export-esp.sh"
    PATH=$idf_path_env:$PATH
    idf.py -C "$repo/firmware-rs/boards/esp32s3/idf" -B "$1" "${extra[@]}" bootloader partition-table
)

build_esp32s3() {
    local b=esp32s3 out=$repo/build/rust-esp32s3
    [[ $clean == 1 ]] && rm -rf "$out"
    mkdir -p "$out"
    echo "==> building $b second-stage bootloader"
    build_esp32s3_boot "$out/idf"
    local family=0xc47e5767 raw
    cp "$out/idf/bootloader/bootloader.elf" "$out/esp32s3.elf"
    cp "$out/idf/bootloader/bootloader.bin" "$out/esp32s3.bin"
    for raw in hex uf2; do
        python3 "$tools/elf_image.py" "$out/esp32s3.bin" "$out/esp32s3.$raw" --raw-base 0 \
            --format "$raw" --family "$family" 2>/dev/null
    done
    cp "$out/idf/partition_table/partition-table.bin" "$out/partition-table.bin"

    echo "==> building $b blink"
    # shellcheck disable=SC1091
    [[ -f $HOME/export-esp.sh ]] && source "$HOME/export-esp.sh"
    (cd "$repo/firmware-rs/boards/esp32s3" && CARGO_TARGET_DIR=$out/cargo cargo build --release)
    local elf=$out/cargo/xtensa-esp32s3-none-elf/release/suf2-blink-esp32s3
    cp "$elf" "$out/blink.elf"
    # esptool comes from the ESP-IDF Python environment.
    (
        export IDF_PATH=${IDF_PATH:-$repo/firmware/lib/esp-idf}
        set +u
        # shellcheck disable=SC1091
        source "$IDF_PATH/export.sh" >/dev/null
        set -u
        python -m esptool --chip esp32s3 elf2image --flash_mode dio --flash_freq 80m \
            --flash_size 4MB -o "$out/blink.bin" "$out/blink.elf" >/dev/null
    )
    # The hex file uses the execution-window address, as the signed package does.
    python3 "$tools/elf_image.py" "$out/blink.bin" "$out/blink.hex" --raw-base 0x42000000 --format hex 2>/dev/null
    pack_blink "$out" "$out/blink.bin" SUF2ESP32S3 "$family" 0x42000000
    finish "$out" esp32s3.{elf,uf2,hex,bin} partition-table.bin blink.{elf,bin,hex,suf2} blink-encrypted.suf2
}

run() {
    case $1 in
        rp2040) board=rp2040; build_cortex rp2040 thumbv6m-none-eabi suf2-boot-rp2 suf2-blink-rp2 \
            SUF2RP2040 0xe48bff56 0x10041000 ;;
        rp2350) board=rp2350; build_cortex rp2350 thumbv8m.main-none-eabihf suf2-boot-rp2 suf2-blink-rp2 \
            SUF2RP2350 0xe48bff59 0x10041000 ;;
        stm32h753) board=stm32h753; build_cortex stm32h753 thumbv7em-none-eabihf suf2-boot-stm32h7 suf2-blink-stm32h7 \
            SUF2STM32H7 0x6db66082 0x08040000 ;;
        blackpill) board=blackpill; build_cortex blackpill thumbv7em-none-eabihf suf2-boot-blackpill suf2-blink-blackpill \
            BLACKPILL 0x6db66083 0x08040000 ;;
        esp32s3) board=esp32s3; build_esp32s3 ;;
    esac
}

if [[ $board == all ]]; then
    for b in rp2040 rp2350 stm32h753 blackpill esp32s3; do run "$b"; done
else
    run "$board"
fi
