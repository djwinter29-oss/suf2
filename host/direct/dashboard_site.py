#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
"""Stage and verify the public dashboard site.

Only the listed static files are published. Tests, package metadata, host
CLIs and user keys never leave the repository. The intentionally public
development signing and master keys are the only permitted key fixtures in the
site.

  dashboard_site.py build  --output DIR --version SEMVER
  dashboard_site.py verify --output DIR --version SEMVER
  dashboard_site.py serve  [--port PORT]
"""

from __future__ import annotations

import argparse
import errno
from functools import partial
import html
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "host/direct/web"
PUBLIC_FILES = (
    "LICENSE",
    "core/format/limits.js",
    "core/format/suf2.js",
    "core/format/uf2.js",
    "core/input/address.js",
    "core/input/bin.js",
    "core/input/detect.js",
    "core/input/elf.js",
    "core/input/index.js",
    "core/input/intel-hex.js",
    "core/input/loader.js",
    "core/input/regions.js",
    "core/input/shared.js",
    "core/input/uf2.js",
    "core/keys/index.js",
    "core/keys/master-key.js",
    "core/keys/signing-key.js",
    "core/output/binary.js",
    "core/output/encoder.js",
    "core/output/index.js",
    "core/output/manifest.js",
    "core/output/metadata.js",
    "core/output/package.js",
    "index.html",
    "ui/app.js",
    "ui/dashboard-app.js",
    "ui/demo-key.js",
    "ui/favicon.svg",
    "ui/firmware-preview.js",
    "ui/key-entry.js",
    "ui/styles.css",
)
GENERATED = ("version.txt",)
_PRERELEASE_IDENTIFIER = r"(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
VERSION = re.compile(
    r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
    rf"(?:-{_PRERELEASE_IDENTIFIER}(?:\.{_PRERELEASE_IDENTIFIER})*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)
TAG_DESCRIPTION = re.compile(r"v(\d+)\.(\d+)\.(\d+)-(\d+)-g([0-9a-f]+)")
VERSION_MARKER = '<small class="app-version">App v0.0.0-debug</small>'
PEM_KEY = re.compile(
    r"-----BEGIN (?:[A-Z ]*PRIVATE KEY|SUF2 AES-256 (?:MASTER )?KEY)-----\s*\n[A-Za-z0-9+/]{40,}"
)
REFERENCE = re.compile(r'(?:src|href)="(\.{1,2}/[^"]+)"|from "(\.{1,2}/[^"]+)"')


def public_source(name: str) -> Path:
    source = ROOT / name if name == "LICENSE" else SOURCE / name
    candidates = [source] if name == "LICENSE" else [SOURCE]
    if name != "LICENSE":
        current = SOURCE
        for part in Path(name).parts:
            current /= part
            candidates.append(current)
    if any(path.is_symlink() for path in candidates):
        raise ValueError(f"Public site source must not be a symlink: {source}")
    if not source.is_file():
        raise ValueError(f"Public site source is missing or not a file: {source}")
    return source


def rendered_index(version: str) -> str:
    text = (SOURCE / "index.html").read_text(encoding="utf-8")
    if text.count(VERSION_MARKER) != 1:
        raise SystemExit("index.html must contain one development version marker")
    full_version = html.escape(version, quote=True)
    display_version = html.escape(version.partition("+")[0])
    marker = (
        f'<small class="app-version" title="Build identity: {full_version}" '
        f'aria-label="Application version {full_version}">App v{display_version}</small>'
    )
    return text.replace(VERSION_MARKER, marker)


def git(root: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(root), *args],
        check=True,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ).stdout.strip()


def identity(root: Path = ROOT) -> tuple[str, str, bool]:
    """Derive a display version from the latest stable tag and current Git state."""
    try:
        commit = git(root, "rev-parse", "HEAD")
    except (FileNotFoundError, subprocess.CalledProcessError) as error:
        print(f"Git identity unavailable; using debug version: {error}", file=sys.stderr)
        return "0.0.0-debug", "unknown", False

    dirty = bool(git(root, "status", "--porcelain", "--untracked-files=normal"))
    try:
        description = git(
            root,
            "describe",
            "--tags",
            "--long",
            "--match",
            "v[0-9]*.[0-9]*.[0-9]*",
            "--exclude",
            "v*-*",
            "--exclude",
            "v*+*",
        )
    except subprocess.CalledProcessError:
        version = f"0.0.0-dev.{git(root, 'rev-list', '--count', 'HEAD')}"
    else:
        match = TAG_DESCRIPTION.fullmatch(description)
        if match is None:
            raise RuntimeError(f"Unsupported version tag in Git description: {description}")
        major, minor, patch, height = map(int, match.groups()[:4])
        version = f"{major}.{minor}.{patch}" if height == 0 else f"{major}.{minor}.{patch + 1}-dev.{height}"

    return f"{version}+g{commit[:12]}" + (".dirty" if dirty else ""), commit, dirty


def validate_version(version: str) -> None:
    if VERSION.fullmatch(version) is None:
        raise ValueError(f"Invalid dashboard version: {version}")


def build(output: Path, version: str) -> None:
    validate_version(version)
    if output.is_symlink() or (output.exists() and (not output.is_dir() or any(output.iterdir()))):
        raise ValueError(f"Output must be a new or empty directory, not a symlink: {output}")
    sources = {name: public_source(name) for name in PUBLIC_FILES}
    created_files: list[Path] = []
    created_directories: list[Path] = []
    try:
        _create_parent_directories(output.parent, created_directories)
        if not output.exists():
            output.mkdir()
            created_directories.append(output)
        for name in PUBLIC_FILES:
            destination = output / name
            parent = output
            for part in Path(name).parent.parts:
                parent /= part
                if not parent.exists():
                    parent.mkdir()
                    created_directories.append(parent)
            source = sources[name]
            content = (rendered_index(version).encode("utf-8") if name == "index.html"
                       else source.read_bytes())
            with destination.open("xb") as target:
                created_files.append(destination)
                target.write(content)
        version_file = output / "version.txt"
        with version_file.open("x", encoding="utf-8") as target:
            created_files.append(version_file)
            target.write(f"{version}\n")
    except BaseException as cause:
        _cleanup_partial_build(created_files, created_directories, cause)
        raise
    print(f"staged {len(PUBLIC_FILES) + len(GENERATED)} files in {output}")


def _create_parent_directories(path: Path, created: list[Path]) -> None:
    missing = []
    current = path
    while not current.exists():
        missing.append(current)
        if current.parent == current:
            break
        current = current.parent
    for directory in reversed(missing):
        try:
            directory.mkdir()
        except FileExistsError:
            if not directory.is_dir():
                raise
        else:
            created.append(directory)


def _cleanup_partial_build(files: list[Path], directories: list[Path],
                           cause: BaseException) -> None:
    failures = []
    for path in reversed(files):
        try:
            path.unlink(missing_ok=True)
        except OSError as error:
            failures.append(f"cannot remove partial file '{path}': {error}")
    for path in reversed(directories):
        try:
            path.rmdir()
        except OSError as error:
            if error.errno not in (errno.ENOTEMPTY, errno.EEXIST):
                failures.append(f"cannot remove partial directory '{path}': {error}")
    if failures:
        raise OSError(f"{cause}; dashboard cleanup failed: {'; '.join(failures)}") from cause


def verify(output: Path, version: str) -> None:
    validate_version(version)
    paths = list(output.rglob("*"))
    if output.is_symlink() or any(path.is_symlink() for path in paths):
        raise SystemExit("site contains symbolic links")
    files = sorted(str(path.relative_to(output)) for path in paths if path.is_file())
    expected = sorted(PUBLIC_FILES + GENERATED)
    if files != expected:
        raise SystemExit(f"unexpected site contents: {files}, expected {expected}")
    try:
        sources = {name: public_source(name) for name in PUBLIC_FILES}
    except ValueError as error:
        raise SystemExit(str(error)) from error
    for name in PUBLIC_FILES:
        source = sources[name]
        expected_content = (rendered_index(version).encode("utf-8") if name == "index.html"
                            else source.read_bytes())
        if (output / name).read_bytes() != expected_content:
            raise SystemExit(f"{name} differs from {source}")
    for name in files:
        text = (output / name).read_text(encoding="utf-8")
        if name == "ui/demo-key.js":
            fixture = (ROOT / "secret/signing-private.pem").read_text(encoding="utf-8").strip()
            master_fixture = (ROOT / "secret/master-key.pem").read_text(encoding="utf-8").strip()
            expected_demo = ("// SPDX-License-Identifier: BSD-3-Clause\n"
                             "// Copyright (c) 2026 Ji Dong\n"
                             "// Intentionally public development fixture. Never use this key for a product.\n"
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
    if (output / "version.txt").read_text(encoding="utf-8") != f"{version}\n":
        raise SystemExit("version.txt does not match the release version")
    print(f"verified {len(files)} files, version {version}")


def serve(port: int) -> None:
    version, _, _ = identity()
    with TemporaryDirectory(prefix="suf2-dashboard-") as directory:
        output = Path(directory) / "site"
        build(output, version)
        server = ThreadingHTTPServer(
            ("127.0.0.1", port),
            partial(SimpleHTTPRequestHandler, directory=str(output)),
        )
        print(f"SUF2 Dashboard {version} at http://127.0.0.1:{server.server_port}/", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    build_parser = commands.add_parser("build", help="stage the dashboard with an explicit version")
    build_parser.add_argument("--output", type=Path, required=True)
    build_parser.add_argument("--version", required=True)
    verify_parser = commands.add_parser("verify", help="verify a staged dashboard version")
    verify_parser.add_argument("--output", type=Path, required=True)
    verify_parser.add_argument("--version", required=True)
    serve_parser = commands.add_parser("serve", help="serve a temporary Git-versioned dashboard")
    serve_parser.add_argument("--port", type=int, default=8000)
    arguments = parser.parse_args()
    if arguments.command == "build":
        try:
            build(arguments.output, arguments.version)
        except (OSError, ValueError) as error:
            parser.error(str(error))
    elif arguments.command == "verify":
        try:
            verify(arguments.output, arguments.version)
        except (OSError, ValueError) as error:
            parser.error(str(error))
    else:
        if not 1 <= arguments.port <= 65535:
            parser.error("port must be from 1 to 65535")
        serve(arguments.port)
    return 0


if __name__ == "__main__":
    sys.exit(main())
