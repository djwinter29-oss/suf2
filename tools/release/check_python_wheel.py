#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
"""Check that each SUF2 wheel carries its declared, complete project license."""

import argparse
from email.parser import BytesParser
from pathlib import Path
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]


def verify_wheel(path):
    with ZipFile(path) as archive:
        entries = [name for name in archive.namelist() if name.endswith(".dist-info/METADATA")]
        if len(entries) != 1:
            raise ValueError(f"{path}: expected exactly one package metadata file")
        metadata = BytesParser().parsebytes(archive.read(entries[0]))
        if (metadata["Name"] != "suf2-host" or metadata["License-Expression"] != "BSD-3-Clause"
                or "LICENSE" not in metadata.get_all("License-File", [])):
            raise ValueError(f"{path}: missing SUF2 license metadata")
        entry = entries[0].removesuffix("METADATA") + "licenses/LICENSE"
        if entry not in archive.namelist() or archive.read(entry) != (ROOT / "LICENSE").read_bytes():
            raise ValueError(f"{path}: missing or incorrect project license text")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wheels", nargs="+", type=Path)
    args = parser.parse_args()
    for wheel in args.wheels:
        verify_wheel(wheel)
    print(f"verified project license in {len(args.wheels)} wheel(s)")


if __name__ == "__main__":
    main()
