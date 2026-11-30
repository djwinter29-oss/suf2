#!/usr/bin/env python3
"""Report target layouts, compiler frames and incomplete direct-call stack estimates.

This does not measure MCU high-water marks or establish a whole-system bound.
"""
import argparse
from functools import lru_cache
import json
from pathlib import Path
import re
import shlex
import subprocess


def run(*command):
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout


def category(source):
    if "/firmware/suf2/src/" in source:
        return "core"
    if "/src/port/" in source or "/lib/mbedtls/" in source or "/micro-ecc/" in source:
        return "backend"
    return None


def image(path, build):
    parts = path.relative_to(build).parts
    return "bootloader" if parts and parts[0] == "bootloader" else "default"


def collect(build):
    cache = {}
    for line in (build / "CMakeCache.txt").read_text().splitlines():
        match = re.match(r"([^:#]+):[^=]*=(.*)", line)
        if match:
            cache[match[1]] = match[2]
    database = build / "compile_commands.json"
    if not database.is_file():
        raise ValueError("Reconfigure with CMAKE_EXPORT_COMPILE_COMMANDS=ON to exclude stale compiler reports")
    commands = json.loads(database.read_text())
    boot_database = build / "bootloader/compile_commands.json"
    if boot_database.is_file():
        commands.extend(json.loads(boot_database.read_text()))
    objects = set()
    compilation = []
    for command in commands:
        arguments = command.get("arguments") or shlex.split(command["command"])
        output = command.get("output") or arguments[arguments.index("-o") + 1]
        objects.add((Path(command["directory"]) / output).resolve())
        if category(command["file"]) == "core":
            flags = list(arguments)
            for argument in arguments:
                if argument.startswith("@"):
                    response = Path(command["directory"]) / argument[1:]
                    flags.extend(shlex.split(response.read_text()))
            compilation.append({
                "source": command["file"], "image": image(Path(command["directory"]), build),
                "optimization": [flag for flag in flags if flag.startswith("-O")],
                "suf2_definitions": [flag for flag in flags if flag.startswith("-DSUF2_")]
            })

    def current_report(path):
        return any(path.with_suffix(suffix).resolve() in objects for suffix in (".o", ".obj"))

    compiler = cache.get("CMAKE_C_COMPILER")
    if not compiler:
        description = json.loads((build / "project_description.json").read_text())
        compiler = description["c_compiler"]
    frames = []
    for path in sorted(build.rglob("*.su")):
        if not current_report(path):
            continue
        for line in path.read_text().splitlines():
            source, size, kind = line.split("\t")
            group = category(source)
            if group:
                frames.append({
                    "function": source.rsplit(":", 1)[-1], "bytes": int(size),
                    "kind": kind, "category": group, "image": image(path, build),
                    "report": str(path.relative_to(build))
                })
    if not frames:
        raise ValueError("No SUF2 stack reports; rebuild with SUF2_REPORT_STACK_USAGE=ON")
    layouts = []
    for path in sorted(build.rglob("resource_sizes.c.*")):
        if path.suffix not in (".o", ".obj"):
            continue
        if path.resolve() not in objects:
            continue
        sizes = {}
        for line in run(cache["CMAKE_NM"], "-S", str(path)).splitlines():
            fields = line.split()
            if len(fields) == 4 and fields[3].startswith("suf2_resource_"):
                sizes[fields[3].removeprefix("suf2_resource_")] = int(fields[1], 16)
        layouts.append({"object": str(path.relative_to(build)), "bytes": sizes})
    if not layouts:
        raise ValueError("No target layout object; rebuild the resource_sizes target")
    graphs = {}
    for path in sorted(build.rglob("*.ci")):
        if not current_report(path):
            continue
        lines = path.read_text().splitlines()
        if not lines or not category(lines[0]):
            continue
        nodes, edges = graphs.setdefault(image(path, build), ({}, {}))
        for line in lines[1:]:
            node = re.match(r'node: \{ title: "([^"]+)" label: ".*?\\n(\d+) bytes \(([^)]+)\)"', line)
            edge = re.match(r'edge: \{ sourcename: "([^"]+)" targetname: "([^"]+)"', line)
            if node:
                nodes[node[1]] = {"bytes": int(node[2]), "kind": node[3]}
            if edge:
                edges.setdefault(edge[1], set()).add(edge[2])
    estimates = []
    for stage, (nodes, edges) in graphs.items():
        active = set()

        @lru_cache(None)
        def walk(name):
            if name in active:
                return 0, [], {f"recursive: {name}"}, set()
            if name not in nodes:
                return 0, [], {name}, set()
            active.add(name)
            children = [walk(child) for child in sorted(edges.get(name, ()))]
            active.remove(name)
            best = max(children, key=lambda child: child[0], default=(0, [], set(), set()))
            missing = set().union(*(child[2] for child in children))
            dynamic = set().union(*(child[3] for child in children))
            if nodes[name]["kind"] != "static":
                dynamic.add(name)
            return nodes[name]["bytes"] + best[0], [name, *best[1]], missing, dynamic

        for root in ("suf2_session_process", "suf2_manifest_verify", "suf2_region_update",
                     "suf2_region_finish", "suf2_disk_read", "suf2_p256_verify", "suf2_hkdf_sha256"):
            if root not in nodes:
                continue
            size, path, missing, dynamic = walk(root)
            estimates.append({
                "image": stage, "root": root, "reported_direct_chain_bytes": size, "path": path,
                "unresolved_calls": sorted(missing), "nonstatic_frames": sorted(dynamic),
                "whole_system_bound": False
            })
    elf_sections = []
    size_tool = str(Path(cache["CMAKE_NM"]).with_name(Path(cache["CMAKE_NM"]).name.removesuffix("nm") + "size"))
    executables = list(build.glob("*.elf"))
    if (build / "bootloader/bootloader.elf").is_file():
        executables.append(build / "bootloader/bootloader.elf")
    for elf in sorted(executables):
        sections = {}
        for line in run(size_tool, "-A", str(elf)).splitlines():
            match = re.match(r"(\.\S+)\s+(\d+)\s+\d+", line)
            if match:
                sections[match[1]] = int(match[2])
        elf_sections.append({
            "file": str(elf.relative_to(build)), "sections": sections,
            "data_plus_bss_bytes": sum(size for name, size in sections.items()
                                       if re.fullmatch(r"\.(?:.*\.)?(?:data|bss)", name))
        })
    imports = set()
    archives = []
    for archive in build.rglob("libsuf2_core.a"):
        archives.append(str(archive.relative_to(build)))
        for line in run(cache["CMAKE_NM"], "-u", str(archive)).splitlines():
            name = line.split()[-1] if line.split() else ""
            if name in ("malloc", "calloc", "realloc", "free"):
                imports.add(name)
    if imports:
        raise ValueError(f"Portable core imports heap operations: {sorted(imports)}")
    return {
        "compiler": run(compiler, "--version").splitlines()[0],
        "target": run(compiler, "-dumpmachine").strip(),
        "build_type": cache.get("CMAKE_BUILD_TYPE"), "compilation": compilation, "target_layouts": layouts,
        "frames": sorted(frames, key=lambda frame: frame["bytes"], reverse=True),
        "partial_direct_chain_estimates": estimates, "elf_sections": elf_sections,
        "core_heap_imports": sorted(imports),
        "core_archives_checked": archives,
        "core_heap_check": "passed" if archives else "not available: core compiled into an integration component",
        "limitations": "Compiled frames and known direct-call chains only: unresolved/indirect/ROM/libc calls, interrupts, re-entry, task stacks, allocator overhead and actual MCU high-water marks are not bounded."
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build_directory", type=Path)
    args = parser.parse_args()
    print(json.dumps(collect(args.build_directory.resolve()), indent=2))
