#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
"""Prepare and sign demo firmware using OpenSSL, the host CLI and build settings.

Only public-key and sign need SUF2_RELEASE_SIGNING_KEY_PEM. No cryptographic
packaging is implemented here; signing is delegated to the Python host CLI.
"""

import argparse
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
BOARDS = ("rp2040", "rp2350", "stm32h753", "blackpill", "esp32s3")
SECRET = "SUF2_RELEASE_SIGNING_KEY_PEM"
# Board settings of the Rust demos (see tools/firmware/rust-build.sh): default product,
# family ID, application base and the blink file that is signed. The ESP32-S3 signs the
# complete BIN at its execution window; the others sign the ELF to keep physical addresses.
RUST_BOARDS = {
    "rp2040": ("SUF2RP2040", 0xE48BFF56, 0x10041000, "blink.elf"),
    "rp2350": ("SUF2RP2350", 0xE48BFF59, 0x10041000, "blink.elf"),
    "stm32h753": ("SUF2STM32H7", 0x6DB66082, 0x08040000, "blink.elf"),
    "blackpill": ("BLACKPILL", 0x6DB66083, 0x08040000, "blink.elf"),
    "esp32s3": ("SUF2ESP32S3", 0xC47E5767, 0x42000000, "blink.bin"),
}
RUST_SIGNING_KEY_ID = 1


def signing_environment():
    environment = dict(os.environ)
    secret = environment.pop(SECRET, "")
    if not secret.strip():
        raise ValueError(f"{SECRET} is required")
    return secret, environment


def public_key(output):
    secret, environment = signing_environment()
    subprocess.run(["openssl", "pkey", "-passin", "pass:", "-pubout", "-out", str(output)],
                   input=secret.encode(), env=environment, check=True)
    development = subprocess.run(
        ["openssl", "pkey", "-pubin", "-in", str(ROOT / "secret/signing-public.pem")],
        env=environment, stdout=subprocess.PIPE, check=True).stdout
    if output.read_bytes() == development:
        raise ValueError("The public development signing key cannot be used for releases")


def package_settings(build, board):
    generated = build / ("suf2-boot" if board == "esp32s3" else "") / "generated"
    if not re.search(r"^#define SUF2_MASTER_KEY_COUNT 0u$",
                     (generated / "suf2_master_keys.h").read_text(), re.MULTILINE):
        raise ValueError("Release firmware must not contain AES master keys")
    return runpy.run_path(str(ROOT / "tests/firmware/verify-build.py"))["config"](build, board)


def rust_settings(board, product):
    default, family, base, image = RUST_BOARDS[board]
    return {"product": product or default, "signing_key_id": RUST_SIGNING_KEY_ID,
            "family": family, "base": base, "image": image}


def sign(build, board, flavor="c", product=None):
    if flavor == "rust":
        settings = rust_settings(board, product)
        image = build / settings["image"]
    else:
        settings = package_settings(build, board)
        image = build / "blink/blink.bin"
    secret, environment = signing_environment()
    environment["PYTHONPATH"] = str(ROOT / "host/python/src")
    with tempfile.TemporaryDirectory(prefix="suf2-signing-", dir=environment.get("RUNNER_TEMP")) as directory:
        key = Path(directory) / "signing.pem"
        with os.fdopen(os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as file:
            file.write(secret.encode())
        subprocess.run(
            [sys.executable, "-m", "suf2", "pack", *(["--creator", "suf2-rs"] if flavor == "rust" else []),
             "--input", str(image), "--output", str(build / "blink.suf2"),
             "--key", str(key), "--product", settings["product"],
             "--key-id", str(settings["signing_key_id"]), "--family", str(settings["family"]),
             "--base", str(settings["base"])],
            env=environment, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    public = commands.add_parser("public-key", help="Derive the release public key without storing the private key")
    public.add_argument("--output", type=Path, required=True)
    signing = commands.add_parser("sign", help="Sign the complete blink BIN using the Python host CLI")
    signing.add_argument("--board", choices=BOARDS, required=True)
    signing.add_argument("--build-dir", type=Path, required=True)
    signing.add_argument("--flavor", choices=("c", "rust"), default="c",
                         help="c: build/<board>; rust: build/rust-<board> from tools/firmware/rust-build.sh")
    signing.add_argument("--product", help="Rust flavor only: the product name the loader was built with")
    args = parser.parse_args()
    try:
        if args.command == "public-key":
            public_key(args.output.resolve())
        else:
            sign(args.build_dir.resolve(), args.board, args.flavor, args.product)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Error: {error}\n")


if __name__ == "__main__":
    main()
