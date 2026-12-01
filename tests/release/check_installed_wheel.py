#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
"""Run with the installed wheel's Python to smoke-test its version and console CLI."""

import argparse
from email.parser import Parser
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", help="Required installed suf2 package version")
    args = parser.parse_args()
    cli = Path(sys.executable).with_name("suf2.exe" if os.name == "nt" else "suf2")
    environment = dict(os.environ)
    environment.pop("PYTHONPATH", None)
    with tempfile.TemporaryDirectory(prefix="suf2-wheel-check-") as directory:
        work = Path(directory)
        shown = subprocess.run(
            [sys.executable, "-m", "pip", "show", "suf2"], cwd=work, env=environment,
            check=True, text=True, stdout=subprocess.PIPE)
        metadata = Parser().parsestr(shown.stdout)
        installed = metadata["Version"]
        if metadata["Name"] != "suf2" or not installed:
            parser.error("pip show did not report the installed suf2 package and version")
        if args.version is not None and installed != args.version:
            parser.error(f"Expected suf2 {args.version}, found {installed}")
        subprocess.run(
            [sys.executable, "-c",
             "import sys\nimport suf2\n"
             "if suf2.__version__ != sys.argv[1]:\n"
             "    raise SystemExit('Module version does not match pip metadata')\n",
             installed], cwd=work, env=environment, check=True)
        (work / "app.bin").write_bytes(bytes(range(256)) * 4)
        for arguments in (
                ["--help"],
                ["keygen", "--output", "keys", "--signing-only"],
                ["pack", "--input", "app.bin", "--output", "app.suf2", "--key", "keys/signing-private.pem",
                 "--product", "EXAMPLE", "--key-id", "1", "--family", "0xe48bff56", "--base", "0x10011000"]):
            subprocess.run([str(cli), *arguments], cwd=work, env=environment, check=True)
        length = (work / "app.suf2").stat().st_size
        if length == 0 or length % 512:
            parser.error("Installed CLI produced an empty or truncated package")
    print(f"suf2 {installed}: pip metadata, module version and installed console CLI checks passed")


if __name__ == "__main__":
    main()
