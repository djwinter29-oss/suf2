#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
# Flash the experimental Rust SUF2 loader (build/rust-<board>/), or copy a signed app to the loader's drive.
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: tools/firmware/rust-flash.sh [options] [rp2040|rp2350|stm32h753|blackpill|esp32s3]

Writes the Rust loader to the board, then optionally installs an app.
Build first with tools/firmware/rust-build.sh.

Loader methods (--method):
  uf2       copy <board>.uf2 to the BOOTSEL drive (default).
            Hold BOOTSEL while plugging the board in first.
  picotool  load <board>.uf2 with picotool over USB (board in BOOTSEL)
  swd       program <board>.elf with OpenOCD and a CMSIS-DAP probe
            (for example the Raspberry Pi Debug Probe); also for STM32
            boards when no ST-LINK is used. Option bytes are never changed.
  stlink    STM32H753 or Black Pill (default): program the loader ELF into
            internal flash with OpenOCD and an ST-LINK. Option
            bytes and read protection are never changed.
  serial    ESP32-S3 only: flash the Rust bootloader esp32s3.bin at 0x0 and
            partition-table.bin at 0x20000; requires --port. There is no
            recovery app in the Rust build: install the C build's SUF2BOOT
            recovery app too, or the board has nothing to install packages

Options:
  --method M      uf2, picotool, swd, stlink or serial
  --port PORT     explicit ESP32-S3 serial device (for example /dev/ttyUSB0)
  --app FILE      after the loader, copy FILE (.suf2) to the SUF2BOOT drive
  --app-only FILE only copy FILE to SUF2BOOT; do not touch the loader
  --blink         install the board's built blink.suf2 example
  --encrypted     with --blink, install blink-encrypted.suf2 instead
  --timeout SEC   whole decimal seconds to wait for a drive (default 30)
  --dry-run       print what would be done without writing anything
  -h, --help      show this help

Examples:
  tools/firmware/rust-flash.sh rp2040
  tools/firmware/rust-flash.sh rp2350 --method swd --blink
  tools/firmware/rust-flash.sh stm32h753 --blink
  tools/firmware/rust-flash.sh blackpill --blink --dry-run
  tools/firmware/rust-flash.sh --app-only my_app.suf2
  tools/firmware/rust-flash.sh esp32s3 --port /dev/ttyUSB0 --blink --dry-run
EOF
}

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
board=rp2040
method=""
port=""
app=""
app_only=0
blink=0
encrypted=0
timeout=30
dry=0

while [[ $# -gt 0 ]]; do
    case $1 in
        rp2040|rp2350|stm32h753|blackpill|esp32s3) board=$1 ;;
        --method|--port|--app|--app-only|--timeout)
            if [[ $# -lt 2 || -z $2 || $2 == -* ]]; then
                echo "error: $1 requires a value" >&2
                exit 2
            fi
            case $1 in
                --method) method=$2 ;;
                --port) port=$2 ;;
                --app) app=$(realpath "$2") ;;
                --app-only) app=$(realpath "$2"); app_only=1 ;;
                --timeout) timeout=$2 ;;
            esac
            shift ;;
        --blink) blink=1 ;;
        --encrypted) encrypted=1 ;;
        --dry-run) dry=1 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
    shift
done

dir=$repo/build/rust-$board
if [[ -z $method ]]; then
    case $board in
        esp32s3) method=serial ;;
        stm32h753|blackpill) method=stlink ;;
        *) method=uf2 ;;
    esac
fi
if [[ $blink == 1 ]]; then
    app=$dir/blink.suf2
    [[ $encrypted == 1 ]] && app=$dir/blink-encrypted.suf2
fi

die() { echo "error: $*" >&2; exit 1; }

# The wait loop doubles this value for half-second polling.
if [[ ! $timeout =~ ^(0|[1-9][0-9]*)$ ]] ||
    ! printf -v timeout '%d' "$timeout" 2>/dev/null ||
    (( timeout > 9223372036854775807 / 2 )); then
    die "--timeout must be a non-negative decimal integer within the timer range"
fi

run() {
    printf '+'; printf ' %q' "$@"; echo
    [[ $dry == 1 ]] || "$@"
}

# Print the mount point of the first mounted drive whose label is in $@.
find_drive() {
    local label mnt
    for label in "$@"; do
        mnt=$(lsblk -rno LABEL,MOUNTPOINT 2>/dev/null | awk -v l="$label" '$1 == l && $2 != "" { print $2; exit }')
        if [[ -n $mnt ]]; then
            printf '%b\n' "$mnt"   # lsblk escapes spaces as \x20
            return 0
        fi
    done
    return 1
}

wait_drive() {
    local what=$1 mnt; shift
    if [[ $dry == 1 ]]; then
        echo "/media/$USER/$1"
        return 0
    fi
    echo "waiting for the $what drive ($*)..." >&2
    for ((i = 0; i < timeout * 2; i++)); do
        if mnt=$(find_drive "$@"); then
            echo "$mnt"
            return 0
        fi
        sleep 0.5
    done
    die "no $what drive found after ${timeout}s; is it plugged in and mounted?"
}

copy_to() {
    local file=$1 mnt=$2
    run cp "$file" "$mnt/"
    run sync
}

flash_loader() {
    local uf2=$dir/$board.uf2 elf=$dir/$board.elf
    if [[ $board == esp32s3 && $method != serial ]]; then
        die "ESP32-S3 requires --method serial"
    fi
    if [[ ( $board == stm32h753 || $board == blackpill ) && $method != stlink && $method != swd ]]; then
        die "$board requires --method stlink or swd"
    fi
    case $method in
        serial)
            [[ $board == esp32s3 ]] || die "serial is supported for ESP32-S3 only"
            [[ -n $port ]] || die "ESP32-S3 flashing requires an explicit --port"
            [[ -f $dir/esp32s3.bin ]] || die "build ESP32-S3 first"
            # shellcheck source=tools/firmware/lib/esp_idf_env.sh
            source "$repo/tools/firmware/lib/esp_idf_env.sh"
            suf2_esp32_environment "$repo"
            [[ -f $dir/partition-table.bin ]] || die "partition-table.bin not found; build ESP32-S3 first"
            run python -m esptool --chip esp32s3 --port "$port" \
                write_flash 0x0 "$dir/esp32s3.bin" 0x20000 "$dir/partition-table.bin"
            ;;
        uf2)
            [[ -f $uf2 ]] || die "$uf2 not found; run tools/firmware/rust-build.sh $board"
            local labels=(RPI-RP2)
            [[ $board == rp2350 ]] && labels=(RP2350)
            local mnt
            mnt=$(wait_drive BOOTSEL "${labels[@]}")
            echo "copying loader to $mnt"
            copy_to "$uf2" "$mnt"
            ;;
        picotool)
            [[ -f $uf2 ]] || die "$uf2 not found; run tools/firmware/rust-build.sh $board"
            local pt
            pt=$(command -v picotool || true)
            [[ -z $pt && -x $dir/_deps/picotool/picotool ]] && pt=$dir/_deps/picotool/picotool
            [[ -n $pt ]] || die "picotool not found; install it or build the loader first"
            run "$pt" load -v -x "$uf2"
            ;;
        stlink)
            [[ $board == stm32h753 || $board == blackpill ]] || die "stlink is supported for STM32 boards only"
            [[ -f $elf ]] || die "$elf not found; run tools/firmware/rust-build.sh $board"
            [[ $dry == 1 ]] || command -v openocd >/dev/null || die "openocd not found"
            local target=stm32h7x.cfg
            [[ $board == blackpill ]] && target=stm32f4x.cfg
            run openocd -f interface/stlink.cfg -f "target/$target" \
                -c "program $elf verify reset exit"
            ;;
        swd)
            [[ -f $elf ]] || die "$elf not found; run tools/firmware/rust-build.sh $board"
            command -v openocd >/dev/null || die "openocd not found"
            local target=rp2040.cfg speed=5000
            [[ $board == rp2350 ]] && target=rp2350.cfg
            [[ $board == stm32h753 ]] && target=stm32h7x.cfg speed=1000
            [[ $board == blackpill ]] && target=stm32f4x.cfg speed=1000
            run openocd -f interface/cmsis-dap.cfg -f "target/$target" \
                -c "adapter speed $speed" -c "program $elf verify reset exit"
            ;;
        *) die "unknown method: $method" ;;
    esac
}

install_app() {
    [[ -f $app ]] || die "$app not found"
    local mnt
    mnt=$(wait_drive SUF2BOOT SUF2BOOT)
    echo "copying $(basename "$app") to $mnt"
    copy_to "$app" "$mnt"
    echo "the loader verifies and installs it, then reboots; see STATUS.TXT if the drive comes back"
}

[[ $app_only == 1 ]] || flash_loader
[[ -n $app ]] && install_app
echo "done"
