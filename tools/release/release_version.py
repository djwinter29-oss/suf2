#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
"""Resolve vMAJOR.MINOR.PATCH tags using the version policy shared by release tools."""

import argparse
import re


def validate_version(version: str) -> str:
    if not re.fullmatch(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", version):
        raise ValueError(f"Refusing version {version!r} (expected MAJOR.MINOR.PATCH)")
    return version


def version_from_tag(tag: str) -> str:
    if not tag.startswith("v"):
        raise ValueError(f"Refusing tag {tag!r} (expected a tag like v1.2.3)")
    return validate_version(tag[1:])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag", help="final release tag, for example v1.2.3")
    args = parser.parse_args()
    try:
        version = version_from_tag(args.tag)
    except ValueError as error:
        parser.exit(1, f"Error: {error}\n")
    print(version)


if __name__ == "__main__":
    main()
