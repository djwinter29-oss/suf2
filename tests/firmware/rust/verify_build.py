#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
"""Check a tools/firmware/rust-build.sh output folder (build/rust-<board>/).

Checks that the expected loader and application files exist, that blink.suf2 is
accepted by the native C verifier with the board's product, family, base and the
given trusted public key (portable authentication and coverage only; this does
not test installation or boot), that the loader embeds that public key, and, with --no-aes, that the master key does not
appear in the loader. It never runs or flashes anything.
"""

import argparse
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools/release"))
sys.path.insert(0, str(ROOT / "host/python/src"))
import firmware_release as release  # noqa: E402

LOADER_FILES = {
    "rp2040": ("rp2040.elf", "rp2040.uf2"),
    "rp2350": ("rp2350.elf", "rp2350.uf2"),
    "stm32h753": ("stm32h753.elf", "stm32h753.bin"),
    "blackpill": ("blackpill.elf", "blackpill.bin"),
    "esp32s3": ("esp32s3.elf", "esp32s3.bin", "partition-table.bin"),
}
MAX_IMAGE_SIZE = 0x200000


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--board", choices=release.RUST_BOARDS, required=True)
    parser.add_argument("--build-dir", type=Path, required=True)
    parser.add_argument("--verifier", type=Path, required=True, help="suf2_verify_package from the native build")
    parser.add_argument("--public-key", type=Path, required=True)
    parser.add_argument("--product", help="product name the loader was built with")
    parser.add_argument("--no-aes", action="store_true", help="require that no master key is in the loader")
    args = parser.parse_args()

    from cryptography.hazmat.primitives import serialization
    from suf2.keys.master_key import _load_master_key_with_status

    default_product, family, base, _ = release.RUST_BOARDS[args.board]
    product = args.product or default_product
    for name in (*LOADER_FILES[args.board], "blink.elf", "blink.bin", "blink.suf2"):
        if not (args.build_dir / name).is_file():
            raise SystemExit(f"{args.build_dir / name} is missing")

    public = serialization.load_pem_public_key(args.public_key.read_bytes())
    point = public.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    result = subprocess.run(
        [str(args.verifier), "--stream", str(args.build_dir / "blink.suf2"), "--product", product,
         "--family", hex(family), "--base", hex(base), "--key", f"{release.RUST_SIGNING_KEY_ID}:{point.hex()}",
         "--max-regions", "1" if args.board == "esp32s3" else "4", "--max-size", str(MAX_IMAGE_SIZE)],
        capture_output=True, text=True, check=False)
    try:
        report = json.loads(result.stdout)
    except json.JSONDecodeError:
        raise SystemExit(f"verifier exited {result.returncode}: {result.stderr or result.stdout}") from None
    if result.returncode != 0 or report.get("verify") != "OK":
        raise SystemExit(f"blink.suf2 rejected: {report}")
    loader = args.build_dir / LOADER_FILES[args.board][0]
    if point[1:] not in loader.read_bytes():
        raise SystemExit(f"{loader.name} does not embed the trusted public key")
    print(f"{args.board}: blink.suf2 accepted (product {product}, family {family:#x}, base {base:#x})")

    if args.no_aes:
        master, _ = _load_master_key_with_status(ROOT / "secret/master-key.pem")
        for name in LOADER_FILES[args.board]:
            if master in (args.build_dir / name).read_bytes():
                raise SystemExit(f"{name} contains the AES master key")
        print(f"{args.board}: no AES master key in the loader")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
