#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
"""Archive staged .NET apps or the dashboard, verify them and write checksums."""

import argparse
import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]


def validate_version(version):
    subprocess.run(["bash", str(ROOT / "tools/release/resolve-release-version.sh"),
                    "v" + version], check=True, stdout=subprocess.DEVNULL)


def write_checksum(archive, output):
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    with output.open("x", encoding="utf-8") as file:
        file.write(f"{digest}  {archive.name}\n")


def package_dotnet(source, output, version, rid):
    validate_version(version)
    if not re.fullmatch(r"(linux|win|osx)-(x64|arm64)", rid):
        raise ValueError(f"Unsupported runtime identifier: {rid}")
    output.mkdir(parents=True, exist_ok=True)
    name = output / f"suf2-dotnet-v{version}-{rid}"
    archive_format = "zip" if rid.startswith("win-") else "gztar"
    suffix = ".zip" if archive_format == "zip" else ".tar.gz"
    if Path(str(name) + suffix).exists():
        raise ValueError(f"Refusing to replace an existing archive: {name}{suffix}")
    archive = Path(shutil.make_archive(str(name), archive_format, root_dir=source))
    with tempfile.TemporaryDirectory(prefix="suf2-dotnet-check-") as directory:
        shutil.unpack_archive(archive, directory)
        executable = Path(directory) / "suf2"
        if executable.exists():
            executable.chmod(0o755)
        subprocess.run([sys.executable, str(ROOT / "tests/release/check-dotnet-host.py"),
                        directory, "--version", version], check=True, timeout=120)
    write_checksum(archive, output / f"SHA256SUMS-dotnet-{rid}.txt")
    return archive


def package_dashboard(output, version):
    validate_version(version)
    output.mkdir(parents=True, exist_ok=True)
    archive = output / f"suf2-dashboard-v{version}.zip"
    if archive.exists():
        raise ValueError(f"Refusing to replace an existing archive: {archive}")
    site_tool = ROOT / "host/direct/dashboard_site.py"
    with tempfile.TemporaryDirectory(prefix="suf2-dashboard-") as directory:
        site = Path(directory) / f"suf2-dashboard-v{version}"
        for action in ("build", "verify"):
            subprocess.run([sys.executable, str(site_tool), action, "--output", str(site),
                            "--version", version], cwd=ROOT, check=True)
        shutil.make_archive(str(archive.with_suffix("")), "zip",
                            root_dir=site.parent, base_dir=site.name)
    write_checksum(archive, output / "SHA256SUMS-dashboard.txt")
    return archive


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    dotnet = commands.add_parser("dotnet", help="Archive and smoke-test a staged self-contained app")
    dotnet.add_argument("--source", type=Path, default=ROOT / "build/dotnet-release")
    dotnet.add_argument("--rid", required=True)
    dashboard = commands.add_parser("dashboard", help="Stage, verify and archive the dashboard")
    for command in (dotnet, dashboard):
        command.add_argument("--version", required=True)
        command.add_argument("--output-dir", type=Path, default=ROOT / "dist")
    args = parser.parse_args()
    try:
        if args.command == "dotnet":
            archive = package_dotnet(args.source.resolve(), args.output_dir.resolve(),
                                     args.version, args.rid)
        else:
            archive = package_dashboard(args.output_dir.resolve(), args.version)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Error: {error}\n")
    print(f"Created verified archive: {archive}")


if __name__ == "__main__":
    main()
