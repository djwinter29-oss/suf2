#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
"""Require production configure to reject a published development key for the right reason."""

import argparse
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[2]


def check_guard(board, build):
    source = {"esp32s3": "esp32s3/suf2-boot", "stm32h753": "stm32h7",
              "blackpill": "blackpill"}.get(board, "rp2")
    command = ["cmake", "-S", str(ROOT / "firmware/boards" / source), "-B", str(build), "-G", "Ninja",
               "-DSUF2_PRODUCTION=ON", f"-DSUF2_TRUSTED_KEYS=1:{ROOT / 'secret/signing-public.pem'}",
               "-DSUF2_PRODUCT_NAME=MyProduct"]
    if board != "esp32s3":
        command.append(f"-DSUF2_BOARD={board}")
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    output = result.stdout + result.stderr
    print(output, end="")
    if result.returncode == 0:
        raise ValueError("Production configure accepted a development key")
    if not re.search(r"example/test\s+key\s+folder", output):
        raise ValueError("Configure failed without exercising the development-key guard")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--board", choices=("rp2040", "rp2350", "stm32h753", "blackpill", "esp32s3"),
                        required=True)
    parser.add_argument("--build-dir", type=Path, required=True)
    args = parser.parse_args()
    try:
        check_guard(args.board, args.build_dir.resolve())
    except (OSError, ValueError) as error:
        parser.exit(1, f"Error: {error}\n")


if __name__ == "__main__":
    main()
