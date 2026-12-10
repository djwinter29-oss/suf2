#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
"""Stage the standalone Rust crate with the version from a final release tag."""

import argparse
import json
from pathlib import Path
import re
import shutil
import tomllib

from release_version import version_from_tag

ROOT = Path(__file__).resolve().parents[2]


def stage_crate(tag: str, output: Path) -> str:
    version = version_from_tag(tag)
    workspace = tomllib.loads((ROOT / "firmware-rs/Cargo.toml").read_text())
    source = ROOT / "firmware-rs/suf2"
    manifest = (source / "Cargo.toml").read_text()
    package = dict(workspace["workspace"]["package"], version=version)
    for key, value in package.items():
        manifest = re.sub(
            rf"^{re.escape(key)}\.workspace = true$",
            lambda _: f"{key} = {json.dumps(value)}",
            manifest,
            flags=re.MULTILINE,
        )
    lint_lines = []
    for group, values in workspace["workspace"]["lints"].items():
        lint_lines.append(f"[lints.{group}]")
        lint_lines.extend(f"{key} = {json.dumps(value)}" for key, value in values.items())
    manifest = manifest.replace("[lints]\nworkspace = true", "\n".join(lint_lines))
    if re.search(r"workspace\s*=\s*true", manifest):
        raise ValueError("Unresolved workspace inheritance in staged Rust manifest")
    staged = tomllib.loads(manifest)
    if staged["package"]["name"] != "suf2" or staged["package"]["version"] != version:
        raise ValueError("Staged Rust crate name or version does not match the release")
    if (source / "LICENSE").read_bytes() != (ROOT / "LICENSE").read_bytes():
        raise ValueError("Rust crate license does not match the repository license")

    readme, dependency_count = re.subn(
        r'^suf2 = "[^"]+"$',
        f'suf2 = "{version}"',
        (source / "README.md").read_text(),
        flags=re.MULTILINE,
    )
    if dependency_count != 1:
        raise ValueError("Rust README must contain exactly one suf2 dependency example")
    readme = readme.replace(
        f'{package["repository"]}/blob/main/',
        f'{package["repository"]}/blob/{tag}/',
    ).replace("https://docs.rs/suf2/latest/", f"https://docs.rs/suf2/{version}/")

    output.mkdir(parents=True, exist_ok=False)
    shutil.copytree(source / "src", output / "src")
    shutil.copyfile(source / "LICENSE", output / "LICENSE")
    (output / "README.md").write_text(readme, encoding="utf-8")
    (output / "Cargo.toml").write_text(manifest, encoding="utf-8")
    return version


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        version = stage_crate(args.tag, args.output)
    except (ValueError, OSError) as error:
        parser.exit(1, f"Error: {error}\n")
    print(f"Staged suf2 {version} at {args.output}")


if __name__ == "__main__":
    main()
