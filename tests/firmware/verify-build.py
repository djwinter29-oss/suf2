#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
"""Validate a tools/firmware/build.sh output folder against the board's flash layout.

Checks that:
- the loader binary fits the loader region;
- every loader UF2 block uses the board's family ID and lands inside the
  loader region (RP2350 builds may carry picotool's single erratum-E10
  absolute block);
- blink.suf2, if present and a native verifier is given, passes portable
  package authentication, coverage and digest checks with the build's product,
  family, image window and signing ID; this does not test installation or boot.
- STM32H753 and Black Pill check that the loader binary fits the loader region
  and that its vector table points into it.
- ESP32-S3 checks native image sizes, provisioning files, fixed partitions,
  shared key tables and preservation of the complete signed application BIN.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

XIP_BASE = 0x10000000
UF2_MAGIC = (0x0A324655, 0x9E5D5157, 0x0AB16F30)
FLAG_FAMILY = 0x00002000
FAMILY = {"rp2040": 0xE48BFF56, "rp2350": 0xE48BFF59}
STM32_FLASH_BASE = 0x08000000
STM32_RAM = ((0x20000000, 0x20020000), (0x24000000, 0x24080000), (0x30000000, 0x30048000),
             (0x38000000, 0x38010000))
ABSOLUTE_FAMILY = 0xE48BFF57


def config(build: Path, board: str) -> dict[str, object]:
    header = build / ("suf2-boot" if board == "esp32s3" else "") / "generated/suf2_board_config.h"
    text = header.read_text()
    values: dict[str, object] = {}
    names = ("SUF2_APP_OFFSET", "SUF2_SLOT_SIZE")
    names += (("SUF2_RECOVERY_OFFSET", "SUF2_RECOVERY_SIZE", "SUF2_META_OFFSET",
               "SUF2_EXECUTION_BASE") if board == "esp32s3" else ("SUF2_LOADER_SIZE", "SUF2_MAX_IMAGE_SIZE"))
    for name in names:
        match = re.search(rf"#define {name} (0x[0-9a-fA-F]+)u", text)
        if not match:
            raise SystemExit(f"{name} missing from {header}")
        values[name] = int(match.group(1), 16)
    match = re.search(r'#define SUF2_PRODUCT_NAME_INIT "([^"]*)"', text)
    if not match:
        raise SystemExit(f"SUF2_PRODUCT_NAME_INIT missing from {header}")
    values["product"] = match.group(1)
    match = re.search(r"#define SUF2_FAMILY_ID (0x[0-9a-fA-F]+)u", text)
    if not match:
        raise SystemExit(f"SUF2_FAMILY_ID missing from {header}")
    values["family"] = int(match.group(1), 16)
    if board == "esp32s3":
        values["base"] = values["SUF2_EXECUTION_BASE"]
    elif board in ("stm32h753", "blackpill"):
        values["base"] = STM32_FLASH_BASE + values["SUF2_APP_OFFSET"]
    else:
        values["base"] = XIP_BASE + values["SUF2_APP_OFFSET"]
    match = re.search(r"#define SUF2_SIGNING_KEY_ID ([0-9]+)u", text)
    if not match:
        raise SystemExit(f"SUF2_SIGNING_KEY_ID missing from {header}")
    values["signing_key_id"] = int(match.group(1))
    return values


def check_loader(build: Path, board: str, loader_size: int) -> None:
    binary = build / f"suf2-boot/{board}.bin"
    if binary.stat().st_size > loader_size:
        raise SystemExit(f"{binary}: {binary.stat().st_size} bytes exceeds the {loader_size:#x} loader region")

    uf2 = build / f"{board}.uf2"
    data = uf2.read_bytes()
    if not data or len(data) % 512:
        raise SystemExit(f"{uf2.name}: not a whole number of 512-byte blocks")
    absolute = 0
    for offset in range(0, len(data), 512):
        m0, m1, flags, address, size, _, _, family = struct.unpack_from("<8I", data, offset)
        if (m0, m1, struct.unpack_from("<I", data, offset + 508)[0]) != UF2_MAGIC or not flags & FLAG_FAMILY:
            raise SystemExit(f"{uf2.name}: bad block at offset {offset}")
        if family == ABSOLUTE_FAMILY and board == "rp2350":
            absolute += 1
            continue
        if family != FAMILY[board]:
            raise SystemExit(f"{uf2.name}: family {family:#x}, expected {FAMILY[board]:#x}")
        if not (XIP_BASE <= address and address + size <= XIP_BASE + loader_size):
            raise SystemExit(f"{uf2.name}: block at {address:#x} is outside the loader region")
    if absolute > 1:
        raise SystemExit(f"{uf2.name}: more than one absolute-family block")
    print(f"loader: {binary.stat().st_size} of {loader_size} bytes, {len(data) // 512} UF2 blocks")


def check_stm32(build: Path, board: str, loader_size: int) -> None:
    binary = build / f"suf2-boot/{board}.bin"
    data = binary.read_bytes()
    if len(data) < 8 or len(data) > loader_size:
        raise SystemExit(f"{binary}: {len(data)} bytes does not fit the {loader_size:#x} loader region")
    if (build / f"{board}.bin").read_bytes() != data:
        raise SystemExit(f"{board}.bin differs from suf2-boot/{board}.bin")
    sp, pc = struct.unpack_from("<II", data)
    if not any(start < sp <= end for start, end in STM32_RAM) or not pc & 1 or \
            not STM32_FLASH_BASE <= pc & ~1 < STM32_FLASH_BASE + len(data):
        raise SystemExit(f"{binary.name}: vector table is not linked for {STM32_FLASH_BASE:#x}")
    print(f"loader: {len(data)} of {loader_size} bytes at {STM32_FLASH_BASE:#x}")


def check_esp32(build: Path, values: dict[str, object]) -> None:
    loader = build / "suf2-boot"
    flash = json.loads((loader / "flasher_args.json").read_text())
    expected = {"0x0": "bootloader/bootloader.bin", "0x20000": "partition_table/partition-table.bin",
                "0x30000": "suf2_boot.bin"}
    if flash["flash_files"] != expected or flash["extra_esptool_args"]["chip"] != "esp32s3":
        raise SystemExit("ESP32-S3 flashing must include only the bootloader, partition table and recovery app")
    merged = (build / "esp32s3.bin").read_bytes()
    position = 0
    for offset, name in sorted(expected.items(), key=lambda entry: int(entry[0], 16)):
        start = int(offset, 16)
        data = (loader / name).read_bytes()
        if merged[position:start] != b"\xff" * (start - position) or merged[start:start + len(data)] != data:
            raise SystemExit(f"esp32s3.bin: incorrect padding or contents for {name}")
        position = start + len(data)
    if len(merged) != position or len(merged) > values["SUF2_META_OFFSET"]:
        raise SystemExit("esp32s3.bin: unexpected length or overlap with retained META/application")
    for file, limit in (("bootloader/bootloader.bin", 0x20000),
                        ("suf2_boot.bin", values["SUF2_RECOVERY_SIZE"])):
        data = (loader / file).read_bytes()
        if len(data) < 24 or data[0] != 0xE9 or struct.unpack_from("<H", data, 12)[0] != 9 or len(data) > limit:
            raise SystemExit(f"{file}: invalid ESP32-S3 image or partition overflow")
        print(f"{file}: {len(data)} of {limit} bytes")
    entries = {}
    table = (loader / "partition_table/partition-table.bin").read_bytes()
    for offset in range(0, len(table), 32):
        magic, kind, subtype, address, size, label, _ = struct.unpack_from("<HBBII16sI", table, offset)
        if magic != 0x50AA:
            break
        entries[label.rstrip(b"\0").decode()] = (kind, subtype, address, size)
    expected_parts = {
        "recovery": (0, 0, values["SUF2_RECOVERY_OFFSET"], values["SUF2_RECOVERY_SIZE"]),
        "suf2_meta": (1, 0x40, values["SUF2_META_OFFSET"], 4096),
        "candidate": (0, 0x20, values["SUF2_APP_OFFSET"], values["SUF2_SLOT_SIZE"]),
    }
    if any(entries.get(name) != entry for name, entry in expected_parts.items()):
        raise SystemExit("ESP32-S3 partition table does not match SUF2 configuration")
    if (loader / "generated/suf2_keys.h").read_bytes() != (build / "blink/generated/suf2_keys.h").read_bytes():
        raise SystemExit("ESP32-S3 projects have different trusted-key tables")
    print("ESP32-S3 flash layout and generated key tables: OK")


def check_app(build: Path, values: dict[str, object], verifier: Path, public_key: Path, board: str) -> None:
    from cryptography.hazmat.primitives import serialization

    package = build / "blink.suf2"
    key = serialization.load_pem_public_key(public_key.read_bytes())
    point = key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    slot = values["SUF2_SLOT_SIZE"] if board == "esp32s3" else values["SUF2_MAX_IMAGE_SIZE"]
    key_id = values["signing_key_id"]
    result = subprocess.run(
        [str(verifier), "--stream", str(package), "--product", values["product"],
         "--family", hex(values["family"]), "--base", hex(values["base"]), "--key", f"{key_id}:{point.hex()}",
         "--max-regions", "1" if board == "esp32s3" else "4", "--max-size", str(slot)],
        capture_output=True, text=True, check=False,
    )
    if result.returncode != 0:
        raise SystemExit(f"verifier exited {result.returncode}: {result.stderr or result.stdout}")
    try:
        report = json.loads(result.stdout)
    except json.JSONDecodeError:
        raise SystemExit(f"verifier failed: {result.stderr or result.stdout}") from None
    if report.get("verify") != "OK":
        raise SystemExit(f"blink.suf2 rejected: {report}")
    # Build examples are plaintext transport over the complete application BIN.
    raw = package.read_bytes()
    image = (build / "blink/blink.bin").read_bytes()
    content = b""
    for off in range(0, len(raw), 512):
        kind, = struct.unpack_from("<I", raw, off + 36)
        used, = struct.unpack_from("<I", raw, off + 32)
        if kind == 8:
            content += raw[off + 76:off + 76 + used]
    if content != image:
        raise SystemExit("blink.suf2 does not contain the complete application blink.bin")
    print(f"blink.suf2: accepted at {values['base']:#x}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--build-dir", type=Path, required=True)
    parser.add_argument("--board", choices=sorted([*FAMILY, "esp32s3", "stm32h753", "blackpill"]), required=True)
    parser.add_argument("--verifier", type=Path, help="suf2_verify_package from the native library build")
    parser.add_argument("--public-key", type=Path, help="PEM public key blink.suf2 was signed with")
    arguments = parser.parse_args()

    values = config(arguments.build_dir, arguments.board)
    if arguments.board == "esp32s3":
        check_esp32(arguments.build_dir, values)
    elif arguments.board in ("stm32h753", "blackpill"):
        check_stm32(arguments.build_dir, arguments.board, values["SUF2_LOADER_SIZE"])
    else:
        check_loader(arguments.build_dir, arguments.board, values["SUF2_LOADER_SIZE"])
    package = arguments.build_dir / "blink.suf2"
    if arguments.verifier and arguments.public_key and not package.is_file():
        raise SystemExit(f"{package}: signed example is missing")
    if package.is_file():
        if not (arguments.verifier and arguments.public_key):
            print("blink.suf2: not checked (needs --verifier and --public-key)", file=sys.stderr)
        else:
            check_app(arguments.build_dir, values, arguments.verifier, arguments.public_key, arguments.board)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
