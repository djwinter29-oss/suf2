#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
"""Stage and verify the public dashboard site.

Only the listed static files are published. Tests, package metadata, host
CLIs and user keys never leave the repository. The intentionally public
development signing and master keys are the only permitted key fixtures in the
site.

  dashboard_site.py build  --output DIR --version VERSION
  dashboard_site.py verify --output DIR --version VERSION
"""

from __future__ import annotations

import argparse
import html
from pathlib import Path
import re
import shutil
import sys
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "host/direct/web"
PUBLIC = (
    "index.html",
    "favicon.svg",
    "css/styles.css",
    "js/ui/app.js",
    "js/ui/demo-key.js",
    "js/core/input.js",
    "js/core/packer.js",
)
GENERATED = ("version.txt",)
VERSION_MARKER = '<span class="app-version">v0.0.0-debug</span>'
PEM_KEY = re.compile(
    r"-----BEGIN (?:[A-Z ]*PRIVATE KEY|SUF2 AES-256 (?:MASTER )?KEY)-----\s*\n[A-Za-z0-9+/]{40,}"
)
REFERENCE = re.compile(r'(?:src|href)="(\.{1,2}/[^"]+)"|from "(\.{1,2}/[^"]+)"')


def rendered_index(version: str) -> str:
    text = (SOURCE / "index.html").read_text(encoding="utf-8")
    if text.count(VERSION_MARKER) != 1:
        raise SystemExit("index.html must contain one development version marker")
    return text.replace(VERSION_MARKER, f'<span class="app-version">v{html.escape(version)}</span>')


def build(output: Path, version: str) -> None:
    if output.exists():
        shutil.rmtree(output)
    output.mkdir(parents=True)
    for name in PUBLIC:
        destination = output / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        if name == "index.html":
            destination.write_text(rendered_index(version), encoding="utf-8")
        else:
            shutil.copyfile(SOURCE / name, destination)
    (output / "version.txt").write_text(f"{version}\n", encoding="utf-8")
    print(f"staged {len(PUBLIC) + len(GENERATED)} files in {output}")


def verify(output: Path, version: str) -> None:
    files = sorted(str(path.relative_to(output)) for path in output.rglob("*") if path.is_file())
    expected = sorted(PUBLIC + GENERATED)
    if files != expected:
        raise SystemExit(f"unexpected site contents: {files}, expected {expected}")
    for name in PUBLIC:
        expected_content = (rendered_index(version).encode("utf-8") if name == "index.html"
                            else (SOURCE / name).read_bytes())
        if (output / name).read_bytes() != expected_content:
            raise SystemExit(f"{name} differs from host/direct/web/{name}")
    for name in files:
        text = (output / name).read_text(encoding="utf-8")
        if name == "js/ui/demo-key.js":
            fixture = (ROOT / "secret/signing-private.pem").read_text(encoding="utf-8").strip()
            master_fixture = (ROOT / "secret/master-key.pem").read_text(encoding="utf-8").strip()
            expected_demo = ("// Intentionally public development fixture. Never use this key for a product.\n"
                             f"export const DEMO_PRIVATE_KEY_PEM = `{fixture}\n`;\n"
                             f"export const DEMO_MASTER_KEY_PEM = `{master_fixture}\n`;\n")
            if text != expected_demo:
                raise SystemExit("demo-key.js must contain only the published development signing and master-key fixtures")
        elif PEM_KEY.search(text):
            raise SystemExit(f"{name} contains a PEM secret key")
        for match in REFERENCE.finditer(text):
            reference = match.group(1) or match.group(2)
            target = ((output / name).parent / urlsplit(reference).path).resolve()
            if not target.is_relative_to(output.resolve()) or not target.is_file():
                raise SystemExit(f"{name} refers to missing or non-public {reference}")
    if (output / "version.txt").read_text(encoding="utf-8").strip() != version:
        raise SystemExit("version.txt does not match the release version")
    print(f"verified {len(files)} files, version {version}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=("build", "verify"))
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--version", required=True)
    arguments = parser.parse_args()
    (build if arguments.command == "build" else verify)(arguments.output, arguments.version)
    return 0


if __name__ == "__main__":
    sys.exit(main())
