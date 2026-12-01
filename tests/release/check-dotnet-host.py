#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
"""Smoke-test a self-contained .NET SUF2 CLI folder before it is released.

Runs the native executable without a .NET install on PATH, checks its
version, and packs a small image with a fresh key to make sure the
signature path works on this platform.

  check-dotnet-host.py FOLDER --version VERSION
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools/release"))
from dotnet_notices import verify_notices

UF2_MAGIC = (0x32465553, 0x9E5D5157)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--version", required=True)
    arguments = parser.parse_args()
    folder = arguments.folder.resolve()
    verify_notices(folder)

    libraries = json.loads((folder / "suf2.deps.json").read_text())["libraries"]
    if f"suf2/{arguments.version}" not in libraries:
        raise SystemExit(f"suf2.deps.json does not record version {arguments.version}")

    executable = folder / ("suf2.exe" if os.name == "nt" else "suf2")
    environment = {key: value for key, value in os.environ.items() if not key.startswith("DOTNET_")}
    environment["DOTNET_ROOT"] = str(folder / "no-shared-runtime")

    def run(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run([str(executable), *args], env=environment, capture_output=True,
                              text=True, timeout=60, check=False)

    help_text = run("--help")
    if help_text.returncode != 0 or "pack" not in help_text.stdout:
        raise SystemExit(f"--help failed: {help_text.stderr or help_text.stdout}")

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        key = ec.generate_private_key(ec.SECP256R1())
        (work / "key.pem").write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        (work / "app.bin").write_bytes(bytes(range(256)) * 4)
        packed = run("pack", "--input", str(work / "app.bin"), "--output", str(work / "app.suf2"),
                     "--key", str(work / "key.pem"), "--product", "EXAMPLE",
                     "--key-id", "1", "--family", "0xe48bff56",
                     "--base", "0x10011000")
        if packed.returncode != 0:
            raise SystemExit(f"pack failed: {packed.stderr or packed.stdout}")
        data = (work / "app.suf2").read_bytes()
        if not data or len(data) % 512 or struct.unpack_from("<2I", data) != UF2_MAGIC:
            raise SystemExit("pack produced a malformed package")
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import utils
        manifest = data[76:236]
        r, s = (int.from_bytes(manifest[offset:offset + 32], "big") for offset in (96, 128))
        key.public_key().verify(utils.encode_dss_signature(r, s),
                                b"SUF2-REGION-MANIFEST\0" + manifest[:96], ec.ECDSA(hashes.SHA256()))
        expected = bytes(range(256)) * 4
        if (manifest[:16] != b"SUF2EXAMPLE\0\0\0\0\0"
                or struct.unpack_from("<II", manifest, 16) != (1, 1)
                or struct.unpack_from("<4I", manifest, 48) != (0, 0xE48BFF56, 0x10011000, len(expected))
                or manifest[64:96] != hashlib.sha256(expected).digest()
                or b"".join(data[offset + 76:offset + 332] for offset in range(512, len(data), 512)) != expected):
            raise SystemExit("pack produced incorrect signed metadata or image bytes")

    print(f"{executable.name} {arguments.version}: help and pack OK ({len(data)} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
