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


def sign(build, board):
    settings = package_settings(build, board)
    secret, environment = signing_environment()
    environment["PYTHONPATH"] = str(ROOT / "host/python/src")
    with tempfile.TemporaryDirectory(prefix="suf2-signing-", dir=environment.get("RUNNER_TEMP")) as directory:
        key = Path(directory) / "signing.pem"
        with key.open("xb") as file:
            key.chmod(0o600)
            file.write(secret.encode())
        subprocess.run(
            [sys.executable, "-m", "suf2", "pack",
             "--input", str(build / "blink/blink.bin"), "--output", str(build / "blink.suf2"),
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
    args = parser.parse_args()
    try:
        if args.command == "public-key":
            public_key(args.output.resolve())
        else:
            sign(args.build_dir.resolve(), args.board)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Error: {error}\n")


if __name__ == "__main__":
    main()
