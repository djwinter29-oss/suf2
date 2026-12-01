#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
"""Package .NET apps, the dashboard or verified firmware and write release checksums."""

import argparse
import hashlib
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
        for library in libraries:
            folder = ROOT / "firmware/lib" / library
            if not any(folder.glob("LICENSE*")):
                raise ValueError(f"Missing dependency license: {library}")
            for path in folder.rglob("*"):
                name = path.name.upper()
                if path.is_file() and not path.is_symlink() and (
                        name.startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE", "COPYRIGHT"))
                        or any(part.lower() in ("licenses", "licences") for part in path.relative_to(folder).parts)):
                    destination = stage / "licenses" / library / path.relative_to(folder)
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(path, destination)
        shutil.make_archive(str(archive.with_suffix("")), "zip", root_dir=stage)
    write_checksum(archive, output / f"SHA256SUMS-firmware-{board}.txt")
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
        else:
            archive = package_firmware(args.build_dir.resolve(), args.board, args.version,
                                       args.public_key.resolve(), args.output_dir.resolve())
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Error: {error}\n")
    print(f"Created release archive: {archive}")


if __name__ == "__main__":
    main()
