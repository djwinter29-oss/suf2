#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
"""Verify a Core nupkg and run a clean consumer using only its local package feed."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/release"))
from release_version import validate_nuget_prerelease

PACKAGE_ID = "Suf2.Core"
REPOSITORY = "https://github.com/djwinter29-oss/suf2"


def validate_package(path: Path, version: str, commit: str | None = None) -> None:
    validate_nuget_prerelease(version)
    if path.name != f"{PACKAGE_ID}.{version}.nupkg":
        raise ValueError("Unexpected NuGet package filename")
    required = {
        "_rels/.rels", "[Content_Types].xml", f"{PACKAGE_ID}.nuspec",
        "lib/net10.0/Suf2.Core.dll", "lib/net10.0/Suf2.Core.xml", "README.md", "LICENSE",
    }
    with ZipFile(path) as archive:
        names = archive.namelist()
        if len(names) != len(set(names)) or not required.issubset(names):
            raise ValueError("NuGet package has duplicate entries or missing required files")
        for name in set(names) - required:
            prefix = "package/services/metadata/core-properties/"
            if not (name.startswith(prefix) and "/" not in name[len(prefix):] and name.endswith(".psmdcp")):
                raise ValueError(f"Unexpected NuGet package content: {name}")
        metadata = ET.fromstring(archive.read(f"{PACKAGE_ID}.nuspec")).find("{*}metadata")
        if metadata is None:
            raise ValueError("NuGet package metadata is missing")
        expected = {"id": PACKAGE_ID, "version": version, "readme": "README.md"}
        for field, value in expected.items():
            if metadata.findtext(f"{{*}}{field}") != value:
                raise ValueError(f"Unexpected NuGet {field}")
        license_node = metadata.find("{*}license")
        if license_node is None or license_node.get("type") != "expression" or license_node.text != "BSD-3-Clause":
            raise ValueError("NuGet package must declare BSD-3-Clause")
        repository = metadata.find("{*}repository")
        if repository is None or repository.get("url") != REPOSITORY or repository.get("type") != "git":
            raise ValueError("NuGet repository metadata does not match this project")
        if commit is not None and repository.get("commit") != commit:
            raise ValueError("NuGet package does not identify the expected source commit")
        if metadata.findall(".//{*}dependency"):
            raise ValueError("Core must not acquire NuGet runtime dependencies")
        for name, source in (
            ("LICENSE", ROOT / "LICENSE"),
            ("README.md", ROOT / "host/dotnet/src/Suf2.Core/README.md"),
        ):
            if archive.read(name) != source.read_bytes():
                raise ValueError(f"Packaged {name} differs from its owning source")


def check_consumer(path: Path, version: str) -> None:
    with tempfile.TemporaryDirectory(prefix="suf2-nuget-check-") as directory:
        work = Path(directory)
        feed = work / "feed"
        feed.mkdir()
        shutil.copy2(path, feed / path.name)
        consumer = work / "consumer"
        consumer.mkdir()
        for name in ("NuGetConsumer.csproj", "Program.cs"):
            shutil.copy2(Path(__file__).with_name("nuget-consumer") / name, consumer / name)
        configuration = ET.Element("configuration")
        sources = ET.SubElement(configuration, "packageSources")
        ET.SubElement(sources, "clear")
        ET.SubElement(sources, "add", key="verified-local-package", value=str(feed))
        config = work / "NuGet.Config"
        ET.ElementTree(configuration).write(config, encoding="utf-8", xml_declaration=True)
        environment = dict(os.environ, NUGET_PACKAGES=str(work / "packages"))
        project = str(consumer / "NuGetConsumer.csproj")
        version_property = f"-p:Suf2PackageVersion={version}"
        subprocess.run(
            ["dotnet", "restore", project, version_property, "--configfile", str(config)],
            cwd=work, env=environment, check=True)
        subprocess.run(
            ["dotnet", "run", "--project", project, "-c", "Release", "--no-restore", version_property, "--", version],
            cwd=work, env=environment, check=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", type=Path)
    parser.add_argument("--version", required=True)
    parser.add_argument("--commit", help="Required source commit in the package metadata")
    arguments = parser.parse_args()
    path = arguments.package.resolve()
    validate_package(path, arguments.version, arguments.commit)
    check_consumer(path, arguments.version)
    print(f"{PACKAGE_ID} {arguments.version}: package contents and isolated consumer passed")


if __name__ == "__main__":
    main()
