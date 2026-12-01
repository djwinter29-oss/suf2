#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
"""Validate that each SUF2 wheel carries its declared, complete project license."""

import argparse
from email.parser import BytesParser
import hashlib
from pathlib import Path
import shutil
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]


def verify_wheel(path):
    with ZipFile(path) as archive:
        entries = [name for name in archive.namelist() if name.endswith(".dist-info/METADATA")]
        if len(entries) != 1:
            raise ValueError(f"{path}: expected exactly one package metadata file")
        metadata = BytesParser().parsebytes(archive.read(entries[0]))
        if (metadata["Name"] != "suf2" or metadata["License-Expression"] != "BSD-3-Clause"
                or "LICENSE" not in metadata.get_all("License-File", [])):
            raise ValueError(f"{path}: missing SUF2 license metadata")
        entry = entries[0].removesuffix("METADATA") + "licenses/LICENSE"
        if entry not in archive.namelist() or archive.read(entry) != (ROOT / "LICENSE").read_bytes():
            raise ValueError(f"{path}: missing or incorrect project license text")
        return metadata


def stage_released_wheel(wheel, version, output):
    if wheel.name != f"suf2-{version}-py3-none-any.whl":
        raise ValueError("Wheel name does not match the release")
    checksums = {}
    for line in (wheel.parent / "SHA256SUMS-python.txt").read_text().splitlines():
        digest, name = line.split(maxsplit=1)
        if name in checksums:
            raise ValueError(f"Duplicate checksum entry: {name}")
        checksums[name] = digest
    if hashlib.sha256(wheel.read_bytes()).hexdigest() != checksums.get(wheel.name):
        raise ValueError("Wheel checksum mismatch")
    metadata = verify_wheel(wheel)
    if metadata["Version"] != version:
        raise ValueError("Package version does not match the release")
    output.mkdir()
    shutil.copyfile(wheel, output / wheel.name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wheels", nargs="+", type=Path)
    parser.add_argument("--released-version", help="Validate a released wheel and its adjacent SHA256SUMS-python.txt")
    parser.add_argument("--stage", type=Path, help="New directory for the verified released wheel")
    args = parser.parse_args()
    if args.released_version is not None or args.stage is not None:
        if not (args.released_version is not None and args.stage is not None and len(args.wheels) == 1):
            parser.error("--released-version and --stage require exactly one wheel")
        stage_released_wheel(args.wheels[0], args.released_version, args.stage)
    else:
        for wheel in args.wheels:
            verify_wheel(wheel)
    print(f"verified project license in {len(args.wheels)} wheel(s)")


if __name__ == "__main__":
    main()
