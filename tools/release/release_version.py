#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
"""Validate final release tags and explicit NuGet prerelease versions."""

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


def validate_nuget_prerelease(version: str) -> str:
    core, separator, suffix = version.partition("-")
    validate_version(core)
    if not separator or not re.fullmatch(r"(alpha|beta|rc)\.(0|[1-9][0-9]*)", suffix):
        raise ValueError(f"Refusing NuGet version {version!r} (expected MAJOR.MINOR.PATCH-alpha.N, -beta.N or -rc.N)")
    return version


def validate_nuget_version(version: str) -> str:
    """Accept a final MAJOR.MINOR.PATCH release or an explicit prerelease."""
    if "-" in version:
        return validate_nuget_prerelease(version)
    return validate_version(version)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag", help="final release tag, or explicit NuGet prerelease with --nuget-prerelease")
    parser.add_argument("--nuget-version", action="store_true",
                        help="validate a final or explicit prerelease NuGet version instead of a final tag")
    parser.add_argument("--nuget-prerelease", action="store_true",
                        help="validate an explicit alpha.N, beta.N or rc.N NuGet version instead of a final tag")
    args = parser.parse_args()
    try:
        if args.nuget_version:
            version = validate_nuget_version(args.tag)
        elif args.nuget_prerelease:
            version = validate_nuget_prerelease(args.tag)
        else:
            version = version_from_tag(args.tag)
    except ValueError as error:
        parser.exit(1, f"Error: {error}\n")
    print(version)


if __name__ == "__main__":
    main()
