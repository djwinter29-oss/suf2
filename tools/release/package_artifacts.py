#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
"""Package .NET apps, the dashboard or verified firmware and write release checksums."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

import firmware_release as firmware
from release_version import validate_version

ROOT = Path(__file__).resolve().parents[2]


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


def package_firmware(build, board, version, public, output):
    validate_version(version)
    settings = firmware.package_settings(build, board)
    if board == "esp32s3":
        loader, guide = "esp32s3.bin", "esp32s3"
        libraries = ("mbedtls", "esp-idf", "tinyusb")
        provisioning = ("Use ROM serial download to provision esp32s3.bin at offset 0x0.\n"
                        "Never flash a bootloader from the blink application project.")
    elif board == "stm32h753":
        loader, guide = "stm32h753.bin", "stm32h7"
        libraries = ("mbedtls", "tinyusb", "CMSIS_5", "cmsis_device_h7")
        provisioning = (
            "Use ST-LINK/SWD to provision stm32h753.bin at 0x08000000. The debug port "
            "remains open and option-byte protections are not configured.\n"
            "Copying an update through SUF2BOOT has not yet been tested on hardware.")
    elif board == "blackpill":
        loader, guide = "blackpill.bin", "blackpill"
        libraries = ("mbedtls", "tinyusb", "CMSIS_5", "cmsis_device_f4")
        provisioning = (
            "Use ST-LINK/SWD to provision blackpill.bin at 0x08000000. BOOT0 remains "
            "available for ROM recovery; no hardware security settings are changed.\n"
            "This experimental board port has not been validated on hardware.")
    else:
        loader, guide = f"{board}.uf2", "rp2"
        libraries = ("mbedtls", "pico-sdk")
        provisioning = f"Use ROM BOOTSEL to provision {loader} on the matching board."
    output.mkdir(parents=True, exist_ok=True)
    archive = output / f"suf2-firmware-v{version}-{board}.zip"
    if archive.exists():
        raise ValueError(f"Refusing to replace an existing archive: {archive}")
    with tempfile.TemporaryDirectory(prefix=f"suf2-firmware-{board}-") as directory:
        stage = Path(directory)
        for source in (build / loader, build / "blink.suf2", ROOT / "LICENSE"):
            shutil.copy2(source, stage / source.name)
        shutil.copy2(public, stage / "signing-public.pem")
        (stage / "DEMO.txt").write_text(
            f"SUF2 {version}: {board} signing-only workflow demo\n\n"
            "Not production-ready or independently security-reviewed. See the board guide "
            "for hardware-validation status.\n"
            f"Product: {settings['product']}; signing-key ID: {settings['signing_key_id']}; "
            "AES decryption: disabled.\n"
            "This loader trusts the included release public key, not the public development key.\n"
            "The dashboard's default signing key cannot produce updates for this loader.\n"
            "To sign your own updates, rebuild with your own trusted public key.\n\n"
            "Follow the board requirements, initial provisioning and recovery guide:\n"
            f"https://github.com/djwinter29-oss/suf2/blob/v{version}/firmware/boards/{guide}/README.md\n"
            f"{provisioning}\n"
            "Then enter update mode and copy blink.suf2 to SUF2BOOT.\n"
            "Hardware flashing is manual; no irreversible hardware-security provisioning is performed.\n"
            "Never use demo firmware as a product trust configuration.\n", encoding="utf-8")
        copy_library_notices(libraries, stage)
        shutil.make_archive(str(archive.with_suffix("")), "zip", root_dir=stage)
    write_checksum(archive, output / f"SHA256SUMS-firmware-{board}.txt")
    return archive


RUST_TARGETS = {
    "rp2040": ("firmware-rs/boards", "thumbv6m-none-eabi"),
    "rp2350": ("firmware-rs/boards", "thumbv8m.main-none-eabihf"),
    "stm32h753": ("firmware-rs/boards", "thumbv7em-none-eabihf"),
    "blackpill": ("firmware-rs/boards", "thumbv7em-none-eabihf"),
    "esp32s3": ("firmware-rs/boards/esp32s3", "xtensa-esp32s3-none-elf"),
}
LICENSE_PREFIXES = ("LICENSE", "LICENCE", "COPYING", "NOTICE", "COPYRIGHT")


def rust_crates(board):
    """Return the crates built into a Rust board's binaries, from the locked dependency graph."""
    workspace, target = RUST_TARGETS[board]
    metadata = json.loads(subprocess.run(
        ["cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform", target,
         "--manifest-path", str(ROOT / workspace / "Cargo.toml")],
        check=True, capture_output=True, text=True).stdout)
    members = set(metadata["workspace_members"])
    reachable = {node["id"] for node in metadata["resolve"]["nodes"]}
    return sorted((package["name"], package["version"], package.get("license") or package.get("license_file"),
                   package.get("repository") or "", Path(package["manifest_path"]).parent)
                  for package in metadata["packages"]
                  if package["id"] in reachable and package["id"] not in members and package.get("source"))


def copy_rust_notices(board, stage):
    """List every crate with its declared license, and copy the license files its package ships.

    Many crates keep their license files only in the upstream repository, so the list is the
    complete record and the copied files are those available in the downloaded package.
    """
    crates = rust_crates(board)
    missing = [f"{name} {version}" for name, version, license_, _, _ in crates if not license_]
    if missing:
        raise ValueError("Rust crates without a declared license: " + ", ".join(missing))
    folder = stage / "licenses/rust"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "CRATES.txt").write_text(
        "Rust crates built into this loader, with the license each declares (SPDX expression)\n"
        "and its source repository. License files shipped in the crate packages are in\n"
        "the per-crate folders next to this file.\n\n"
        + "".join(f"{name} {version}: {license_} {repository}\n"
                  for name, version, license_, repository, _ in crates), encoding="utf-8")
    for name, version, _, _, source in crates:
        for path in source.iterdir():
            if path.is_file() and path.name.upper().startswith(LICENSE_PREFIXES):
                destination = folder / f"{name}-{version}" / path.name
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(path, destination)


def copy_library_notices(libraries, stage):
    for library in libraries:
        folder = ROOT / "firmware/lib" / library
        if not any(folder.glob("LICENSE*")):
            raise ValueError(f"Missing dependency license: {library}")
        for path in folder.rglob("*"):
            name = path.name.upper()
            if path.is_file() and not path.is_symlink() and (
                    name.startswith(LICENSE_PREFIXES)
                    or any(part.lower() in ("licenses", "licences") for part in path.relative_to(folder).parts)):
                destination = stage / "licenses" / library / path.relative_to(folder)
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(path, destination)


def package_rust_firmware(build, board, version, public, output, product):
    """Archive a Rust demo loader and its release-signed blink; the Rust flavor has its own archive name."""
    validate_version(version)
    settings = firmware.rust_settings(board, product)
    if board == "esp32s3":
        loader = ("esp32s3.bin", "partition-table.bin")
        provisioning = (
            "This is only the second-stage bootloader and partition table; the USB recovery app is "
            "the C one. First provision the matching C archive of the same release (merged esp32s3.bin "
            "at 0x0 over ROM serial download), then write esp32s3.bin at 0x0 and partition-table.bin at "
            "0x20000 the same way.")
        libraries = ("esp-idf",)
    elif board in ("stm32h753", "blackpill"):
        loader = (f"{board}.bin",)
        provisioning = (f"Use SWD to provision {board}.bin at 0x08000000. The debug port remains open and "
                        "option-byte protections are not configured.")
        libraries = ()
    else:
        loader = (f"{board}.uf2",)
        provisioning = f"Use ROM BOOTSEL to provision {loader[0]} on the matching board."
        libraries = ()
    tested = {"blackpill": "This Rust loader has had a limited manual update test on one Black Pill.",
              "esp32s3": "This Rust boot selection has had a limited manual test on one board together "
                         "with the C recovery app; there is no Rust recovery app."}
    provisioning += "\n" + tested.get(board, "This Rust loader has not been validated on hardware.")
    output.mkdir(parents=True, exist_ok=True)
    archive = output / f"suf2-firmware-rust-v{version}-{board}.zip"
    if archive.exists():
        raise ValueError(f"Refusing to replace an existing archive: {archive}")
    with tempfile.TemporaryDirectory(prefix=f"suf2-firmware-rust-{board}-") as directory:
        stage = Path(directory)
        for source in (*(build / name for name in loader), build / "blink.suf2", ROOT / "LICENSE"):
            shutil.copy2(source, stage / source.name)
        shutil.copy2(public, stage / "signing-public.pem")
        (stage / "DEMO.txt").write_text(
            f"SUF2 {version}: experimental Rust {board} signing-only workflow demo\n\n"
            "Not production-ready, independently security-reviewed or fully hardware-validated. "
            "This is the Rust counterpart of the C demo of the same release.\n"
            f"Product: {settings['product']}; signing-key ID: {settings['signing_key_id']}; "
            "AES decryption: disabled.\n"
            "This loader trusts the included release public key, not the public development key.\n"
            "To sign your own updates, rebuild with your own trusted public key.\n\n"
            "Board guide:\n"
            f"https://github.com/djwinter29-oss/suf2/blob/v{version}/firmware-rs/boards/README.md\n"
            f"{provisioning}\n"
            "Then enter update mode and copy blink.suf2 to SUF2BOOT.\n"
            "Hardware flashing is manual; no irreversible hardware-security provisioning is performed.\n"
            "Never use demo firmware as a product trust configuration.\n", encoding="utf-8")
        copy_library_notices(libraries, stage)
        copy_rust_notices(board, stage)
        shutil.make_archive(str(archive.with_suffix("")), "zip", root_dir=stage)
    write_checksum(archive, output / f"SHA256SUMS-firmware-rust-{board}.txt")
    return archive


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    dotnet = commands.add_parser("dotnet", help="Archive and smoke-test a staged self-contained app")
    dotnet.add_argument("--source", type=Path, default=ROOT / "build/dotnet-release")
    dotnet.add_argument("--rid", required=True)
    dashboard = commands.add_parser("dashboard", help="Stage, verify and archive the dashboard")
    firmware_command = commands.add_parser("firmware", help="Archive an already verified loader and signed blink")
    firmware_command.add_argument("--board", choices=firmware.BOARDS, required=True)
    firmware_command.add_argument("--build-dir", type=Path, required=True)
    firmware_command.add_argument("--public-key", type=Path, required=True)
    firmware_command.add_argument("--flavor", choices=("c", "rust"), default="c")
    firmware_command.add_argument("--product", help="Rust flavor only: product name the loader was built with")
    for command in (dotnet, dashboard, firmware_command):
        command.add_argument("--version", required=True)
        command.add_argument("--output-dir", type=Path, default=ROOT / "dist")
    args = parser.parse_args()
    try:
        if args.command == "dotnet":
            archive = package_dotnet(args.source.resolve(), args.output_dir.resolve(),
                                     args.version, args.rid)
        elif args.command == "dashboard":
            archive = package_dashboard(args.output_dir.resolve(), args.version)
        elif args.flavor == "rust":
            archive = package_rust_firmware(args.build_dir.resolve(), args.board, args.version,
                                            args.public_key.resolve(), args.output_dir.resolve(), args.product)
        else:
            archive = package_firmware(args.build_dir.resolve(), args.board, args.version,
                                       args.public_key.resolve(), args.output_dir.resolve())
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Error: {error}\n")
    print(f"Created release archive: {archive}")


if __name__ == "__main__":
    main()
