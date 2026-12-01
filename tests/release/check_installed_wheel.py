#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
"""Run with the installed wheel's Python to smoke-test its version and console CLI."""

import argparse
from importlib.metadata import version
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", help="Required installed suf2 package version")
    args = parser.parse_args()
    installed = version("suf2")
    if args.version is not None and installed != args.version:
        parser.error(f"Expected suf2 {args.version}, found {installed}")
    cli = Path(sys.executable).with_name("suf2.exe" if os.name == "nt" else "suf2")
    environment = dict(os.environ)
    environment.pop("PYTHONPATH", None)
    with tempfile.TemporaryDirectory(prefix="suf2-wheel-check-") as directory:
        work = Path(directory)
        key = ec.generate_private_key(ec.SECP256R1())
        (work / "key.pem").write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        (work / "app.bin").write_bytes(bytes(range(256)) * 4)
        for arguments in (
                ["--help"],
                ["pack", "--input", "app.bin", "--output", "app.suf2", "--key", "key.pem",
                 "--product", "EXAMPLE", "--key-id", "1", "--family", "0xe48bff56", "--base", "0x10011000"]):
            subprocess.run([str(cli), *arguments], cwd=work, env=environment, check=True)
        length = (work / "app.suf2").stat().st_size
        if length == 0 or length % 512:
            parser.error("Installed CLI produced an empty or truncated package")
    print(f"suf2 {installed}: installed console CLI smoke test passed")


if __name__ == "__main__":
    main()
