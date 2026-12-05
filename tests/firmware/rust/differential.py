#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
"""Compare the Rust and C receivers on mutated packages.

Usage: differential.py RUST_VERIFIER C_VERIFIER

Both verifiers accept the same options and exit 0 only for a package they
accept. Any package on which they disagree is a failure. This is library
conformance evidence, not board or bootloader validation.
"""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

RUST, C = (str(Path(arg).resolve()) for arg in sys.argv[1:3])
ROOT = Path(__file__).resolve().parents[3]
FIXTURE = json.loads((ROOT / "tests/firmware/vectors/dashboard.json").read_text())
BLOCK = 512


def run(binary, directory, package, vector):
    path = directory / "package.suf2"
    path.write_bytes(package)
    command = [binary, "--stream", str(path),
               "--key", f'{vector["signing_key_id"]}:{FIXTURE["public_key_hex"]}',
               "--master-file", f'{vector["master_key_id"]}:{directory / "master.key"}',
               "--base", hex(vector["regions"][0]["address"])]
    return subprocess.run(command, capture_output=True, check=False).returncode


def structural(package):
    """Reordered, dropped, duplicated, swapped and truncated blocks."""
    blocks = [package[i:i + BLOCK] for i in range(0, len(package), BLOCK)]
    yield b"".join(reversed(blocks))
    yield b"".join(blocks[1:] + blocks[:1])
    yield package + blocks[0]
    yield package[:-BLOCK]
    for i in range(len(blocks)):
        yield b"".join(blocks[:i] + blocks[i + 1:])
        yield b"".join(blocks[:i] + [blocks[i]] + blocks[i:])
        for j in range(i + 1, len(blocks)):
            swapped = list(blocks)
            swapped[i], swapped[j] = swapped[j], swapped[i]
            yield b"".join(swapped)


def mutations(package):
    yield package
    yield from structural(package)
    for block in range(len(package) // BLOCK):
        base = block * BLOCK
        for offset in [*range(80), *range(80, BLOCK, 53)]:
            for bit in (0, 7):
                mutated = bytearray(package)
                mutated[base + offset] ^= 1 << bit
                yield bytes(mutated)


def main():
    compared = accepted = 0
    with tempfile.TemporaryDirectory() as name:
        directory = Path(name)
        (directory / "master.key").write_bytes(bytes.fromhex(FIXTURE["test_master_hex"]))
        for vector in FIXTURE["vectors"]:
            if not vector["regions"] or len(vector["regions"]) > 4:
                continue
            package = bytes.fromhex(vector["package_hex"])
            for mutated in mutations(package):
                if len(mutated) < 2 * BLOCK:  # the C CLI refuses smaller files outright
                    continue
                rust, c = (run(binary, directory, mutated, vector) for binary in (RUST, C))
                if (rust == 0) != (c == 0) or 2 in (rust, c):
                    print(f'{vector["name"]}: rust={rust} c={c}', file=sys.stderr)
                    sys.exit(1)
                compared += 1
                accepted += rust == 0
    print(f"rust and c agree on {compared} packages ({accepted} accepted)")


if __name__ == "__main__":
    main()
