#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
"""Prepare signing-only demo releases using OpenSSL, the host CLI and build settings.

Only public-key and sign need SUF2_RELEASE_SIGNING_KEY_PEM. No cryptographic
packaging is implemented here; signing is delegated to the Python host CLI.
"""

import argparse
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import tempfile

from package_artifacts import validate_version, write_checksum

ROOT = Path(__file__).resolve().parents[2]
BOARDS = ("rp2040", "rp2350", "esp32s3")
SECRET = "SUF2_RELEASE_SIGNING_KEY_PEM"


def signing_environment():
    environment = dict(os.environ)
    secret = environment.pop(SECRET, "")
    if not secret.strip():
        raise ValueError(f"{SECRET} is required")
    return secret, environment


def public_key(output):
    secret, environment = signing_environment()
    subprocess.run(["openssl", "pkey", "-passin", "pass:", "-pubout", "-out", str(output)],
                   input=secret.encode(), env=environment, check=True)
    development = subprocess.run(
        ["openssl", "pkey", "-pubin", "-in", str(ROOT / "secret/signing-public.pem")],
        env=environment, stdout=subprocess.PIPE, check=True).stdout
    if output.read_bytes() == development:
        raise ValueError("The public development signing key cannot be used for releases")


def package_settings(build, board):
    generated = build / ("suf2-boot" if board == "esp32s3" else "") / "generated"
    if not re.search(r"^#define SUF2_MASTER_KEY_COUNT 0u$",
                     (generated / "suf2_master_keys.h").read_text(), re.MULTILINE):
        raise ValueError("Release firmware must not contain AES master keys")
    return runpy.run_path(str(ROOT / "tests/firmware/verify-build.py"))["config"](build, board)


def sign(build, board):
    settings = package_settings(build, board)
    secret, environment = signing_environment()
    environment["PYTHONPATH"] = str(ROOT / "host/python/src")
    with tempfile.TemporaryDirectory(prefix="suf2-signing-", dir=environment.get("RUNNER_TEMP")) as directory:
        key = Path(directory) / "signing.pem"
        with key.open("xb") as file:
            key.chmod(0o600)
            file.write(secret.encode())
        subprocess.run(
            [sys.executable, "-m", "suf2", "pack",
             "--input", str(build / "blink/blink.bin"), "--output", str(build / "blink.suf2"),
             "--key", str(key), "--product", settings["product"],
             "--key-id", str(settings["signing_key_id"]), "--family", str(settings["family"]),
             "--base", str(settings["base"])],
            env=environment, check=True)


def archive_firmware(build, board, version, public, output):
    validate_version(version)
    settings = package_settings(build, board)
    if board == "esp32s3":
        loader, guide = "esp32s3.bin", "esp32s3"
        libraries = ("mbedtls", "esp-idf", "tinyusb")
        provisioning = ("Use ROM serial download to provision esp32s3.bin at offset 0x0.\n"
                        "Never flash a bootloader from the blink application project.")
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
            "Not production-ready, independently security-reviewed or hardware-validated.\n"
            f"Product: {settings['product']}; signing-key ID: {settings['signing_key_id']}; "
            "AES decryption: disabled.\n"
            "This loader trusts the included release public key, not the public development key.\n"
            "The dashboard's default signing key cannot produce updates for this loader.\n"
            "To sign your own updates, rebuild with your own trusted public key.\n\n"
            "Follow the board requirements, initial provisioning and recovery guide:\n"
            f"https://github.com/djwinter29-oss/suf2/blob/v{version}/firmware/boards/{guide}/README.md\n"
            f"{provisioning}\n"
            "Then enter update mode and copy blink.suf2 to SUF2BOOT.\n"
            "Hardware flashing is manual; no OTP/eFuse provisioning is performed.\n"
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
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    public = commands.add_parser("public-key", help="Derive the release public key without storing the private key")
    public.add_argument("--output", type=Path, required=True)
    signing = commands.add_parser("sign", help="Sign the complete blink BIN using the Python host CLI")
    archive = commands.add_parser("archive", help="Archive the already verified loader and signed blink")
    for command in (signing, archive):
        command.add_argument("--board", choices=BOARDS, required=True)
        command.add_argument("--build-dir", type=Path, required=True)
    archive.add_argument("--version", required=True)
    archive.add_argument("--public-key", type=Path, required=True)
    archive.add_argument("--output-dir", type=Path, default=ROOT / "dist")
    args = parser.parse_args()
    try:
        if args.command == "public-key":
            public_key(args.output.resolve())
        elif args.command == "sign":
            sign(args.build_dir.resolve(), args.board)
        else:
            result = archive_firmware(args.build_dir.resolve(), args.board, args.version,
                                      args.public_key.resolve(), args.output_dir.resolve())
            print(f"Created firmware archive: {result}")
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Error: {error}\n")


if __name__ == "__main__":
    main()
