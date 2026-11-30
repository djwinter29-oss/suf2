#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
"""Include license texts for published .NET dependencies using the restored NuGet cache."""

import argparse
import json
from pathlib import Path
import subprocess
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[2]
LICENSES = ROOT / "host/dotnet/licenses"
# Reviewed upstream revisions for packages whose NuGet archives omit license texts.
FALLBACKS = {
    "cf8e564674700348947e93ab19105f27afe859a9": "avalonia.txt",
    "3df9183123403dfb0d079f876bed03f8c8c78353": "avalonia.txt",
    "76785efcafd91b5902fd19dd11145f6dd655b7b4": "microcom.txt",
    "b4a7fed0b878f74cb54f7cca84d2889af4e596ba": "tmds-dbus.txt",
}


def dependencies(folder):
    libraries = json.loads((folder / "suf2.deps.json").read_text(encoding="utf-8"))["libraries"]
    result = {}
    for name, metadata in libraries.items():
        if metadata["type"] == "project":
            continue
        if metadata["type"] not in ("package", "runtimepack"):
            raise ValueError(f"Unrecognized dependency type for {name}: {metadata['type']}")
        result[name] = metadata
    return result


def verify_notices(folder):
    if (folder / "LICENSE").read_bytes() != (ROOT / "LICENSE").read_bytes():
        raise ValueError("Published LICENSE does not match the SUF2 license")
    notices = (folder / "THIRD-PARTY-NOTICES.txt").read_text(encoding="utf-8")
    for name in dependencies(folder):
        if f"\n===== SUF2 dependency: {name} =====\n" not in notices:
            raise ValueError(f"Missing dependency notices: {name}")


def stage_notices(folder, cache):
    sections = ["SUF2 .NET third-party notices\n"]
    for name, metadata in sorted(dependencies(folder).items()):
        package = (cache / metadata.get("path", name.removeprefix("runtimepack.").lower())).resolve()
        if not package.is_relative_to(cache.resolve()):
            raise ValueError(f"Dependency path is outside the NuGet cache: {name}")
        files = sorted(path for path in package.rglob("*") if path.is_file() and
                       path.name.upper().startswith(
                           ("LICENSE", "LICENCE", "COPYING", "NOTICE", "THIRD-PARTY", "THIRD_PARTY")))
        texts = []
        if not any(path.name.upper().startswith(("LICENSE", "LICENCE", "COPYING")) for path in files):
            specs = list(package.glob("*.nuspec"))
            if len(specs) != 1:
                raise ValueError(f"Missing license text or package metadata: {name}")
            document = ET.parse(specs[0])
            license_tag = document.find(".//{*}license")
            repository = document.find(".//{*}repository")
            commit = repository.get("commit") if repository is not None else None
            if (license_tag is None or license_tag.get("type") != "expression"
                    or license_tag.text != "MIT" or commit not in FALLBACKS):
                raise ValueError(f"License text needs review for {name}; do not publish without it")
            copyright_text = document.findtext(".//{*}copyright", default="")
            texts.append(f"{copyright_text}\nUpstream commit: {commit}\n"
                         + (LICENSES / FALLBACKS[commit]).read_text(encoding="utf-8"))
        for path in files:
            text = path.read_text(encoding="utf-8-sig")
            if not text.strip():
                raise ValueError(f"Empty dependency notice: {path}")
            texts.append(f"--- {path.relative_to(package).as_posix()} ---\n{text}")
        sections.append(f"\n===== SUF2 dependency: {name} =====\n" + "\n".join(texts))
    with (folder / "THIRD-PARTY-NOTICES.txt").open("x", encoding="utf-8") as output:
        output.write("\n".join(sections))
    verify_notices(folder)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    args = parser.parse_args()
    result = subprocess.run(
        ["dotnet", "nuget", "locals", "global-packages", "--list", "--force-english-output"],
        text=True, stdout=subprocess.PIPE, check=True)
    locations = [line.partition(": ")[2] for line in result.stdout.splitlines()
                 if line.startswith("global-packages: ")]
    if len(locations) != 1:
        parser.error("Cannot locate the restored NuGet global-packages directory")
    try:
        stage_notices(args.folder, Path(locations[0]))
    except (OSError, ValueError, ET.ParseError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
