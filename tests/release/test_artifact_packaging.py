# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/release"))
import firmware_release as firmware
import package_artifacts as artifacts


class ArtifactPackaging(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)

    def test_dotnet_archives_are_smoked_after_unpacking_and_have_matching_checksums(self):
        source = self.directory / "publish"
        source.mkdir()
        (source / "suf2").write_bytes(b"fixture executable")
        for rid, suffix in (("linux-x64", ".tar.gz"), ("win-x64", ".zip")):
            with self.subTest(rid=rid):
                output = self.directory / rid

                def smoke(command, **kwargs):
                    unpacked = Path(command[2])
                    self.assertEqual((unpacked / "suf2").read_bytes(), b"fixture executable")
                    self.assertEqual(command[-2:], ["--version", "1.2.3"])

                with patch.object(artifacts, "validate_version"), \
                        patch.object(artifacts.subprocess, "run", side_effect=smoke):
                    archive = artifacts.package_dotnet(source, output, "1.2.3", rid)
                self.assertEqual(archive.name, f"suf2-dotnet-v1.2.3-{rid}{suffix}")
                self.assertEqual((output / f"SHA256SUMS-dotnet-{rid}.txt").read_text(),
                                 f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}\n")

    def test_failed_dotnet_smoke_check_does_not_create_a_success_checksum(self):
        source = self.directory / "publish"
        source.mkdir()
        (source / "suf2").write_bytes(b"fixture")
        output = self.directory / "dist"
        with patch.object(artifacts, "validate_version"), \
                patch.object(artifacts.subprocess, "run", side_effect=subprocess.CalledProcessError(1, ["check"])):
            with self.assertRaises(subprocess.CalledProcessError):
                artifacts.package_dotnet(source, output, "1.2.3", "linux-x64")
        self.assertFalse((output / "SHA256SUMS-dotnet-linux-x64.txt").exists())

    def test_dashboard_archive_preserves_its_versioned_root_directory(self):
        archive = artifacts.package_dashboard(self.directory, "1.2.3")
        with ZipFile(archive) as package:
            names = package.namelist()
            self.assertIn("suf2-dashboard-v1.2.3/index.html", names)
            self.assertIn("suf2-dashboard-v1.2.3/LICENSE", names)
            self.assertTrue(all(name.startswith("suf2-dashboard-v1.2.3/") for name in names))
        with self.assertRaisesRegex(ValueError, "existing archive"):
            artifacts.package_dashboard(self.directory, "1.2.3")

    def test_signing_delegates_to_host_cli_without_exporting_or_retaining_the_secret(self):
        key_paths = []
        settings = {"product": "SUF2RELDEMO", "signing_key_id": 1, "family": 123, "base": 0x42000000}

        def pack(command, **kwargs):
            self.assertEqual(command[1:4], ["-m", "suf2", "pack"])
            key = Path(command[command.index("--key") + 1])
            key_paths.append(key)
            self.assertEqual(key.read_text(), "test signing material")
            self.assertEqual(key.stat().st_mode & 0o777, 0o600)
            self.assertNotIn(firmware.SECRET, kwargs["env"])
            self.assertEqual(command[command.index("--base") + 1], str(0x42000000))
            if len(key_paths) == 2:
                raise subprocess.CalledProcessError(1, command)

        environment = {firmware.SECRET: "test signing material", "RUNNER_TEMP": str(self.directory)}
        with patch.dict(os.environ, environment), \
                patch.object(firmware, "package_settings", return_value=settings), \
                patch.object(firmware.subprocess, "run", side_effect=pack):
            firmware.sign(self.directory, "esp32s3")
            with self.assertRaises(subprocess.CalledProcessError):
                firmware.sign(self.directory, "esp32s3")
        self.assertEqual(len(key_paths), 2)
        self.assertTrue(all(not path.exists() for path in key_paths))
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_firmware_settings_reject_aes_provisioning_before_signing(self):
        generated = self.directory / "generated"
        generated.mkdir()
        (generated / "suf2_master_keys.h").write_text("#define SUF2_MASTER_KEY_COUNT 1u\n")
        with self.assertRaisesRegex(ValueError, "must not contain AES"):
            firmware.package_settings(self.directory, "rp2040")
        with patch.dict(os.environ, {firmware.SECRET: ""}):
            with self.assertRaisesRegex(ValueError, "is required"):
                firmware.signing_environment()

    def test_firmware_archives_include_only_public_release_files_and_dependency_notices(self):
        repo = self.directory / "repo"
        repo.mkdir()
        (repo / "LICENSE").write_text("project license")
        for library in ("mbedtls", "pico-sdk", "esp-idf", "tinyusb", "CMSIS_5",
                        "cmsis_device_h7", "cmsis_device_f4"):
            folder = repo / "firmware/lib" / library
            (folder / "nested").mkdir(parents=True)
            license_name = {"CMSIS_5": "LICENSE.txt", "cmsis_device_h7": "LICENSE.md",
                            "cmsis_device_f4": "LICENSE.md"}.get(library, "LICENSE")
            (folder / license_name).write_text(library + " license")
            (folder / "nested/NOTICE.txt").write_text(library + " notice")
        public = self.directory / "public.pem"
        public.write_text("public fixture")
        settings = {"product": "SUF2RELDEMO", "signing_key_id": 1}
        for board in firmware.BOARDS:
            with self.subTest(board=board):
                build = self.directory / board
                build.mkdir()
                loader = {
                    "esp32s3": "esp32s3.bin",
                    "stm32h753": "stm32h753.bin",
                    "blackpill": "blackpill.bin",
                }.get(board, board + ".uf2")
                (build / loader).write_bytes(b"loader fixture")
                (build / "blink.suf2").write_bytes(b"signed package fixture")
                (build / "signing-private.pem").write_text("must not be copied")
                output = self.directory / "dist"
                with patch.object(artifacts, "ROOT", repo), patch.object(artifacts, "validate_version"), \
                        patch.object(firmware, "package_settings", return_value=settings):
                    archive = artifacts.package_firmware(build, board, "1.2.3", public, output)
                    with self.assertRaisesRegex(ValueError, "existing archive"):
                        artifacts.package_firmware(build, board, "1.2.3", public, output)
                with ZipFile(archive) as package:
                    names = package.namelist()
                    self.assertIn(loader, names)
                    self.assertIn("blink.suf2", names)
                    self.assertIn("signing-public.pem", names)
                    self.assertIn("licenses/mbedtls/nested/NOTICE.txt", names)
                    if board == "stm32h753":
                        self.assertIn("licenses/CMSIS_5/nested/NOTICE.txt", names)
                        self.assertIn("licenses/cmsis_device_h7/nested/NOTICE.txt", names)
                        self.assertIn("licenses/CMSIS_5/LICENSE.txt", names)
                        self.assertIn("licenses/cmsis_device_h7/LICENSE.md", names)
                    if board == "blackpill":
                        self.assertIn("licenses/CMSIS_5/nested/NOTICE.txt", names)
                        self.assertIn("licenses/cmsis_device_f4/nested/NOTICE.txt", names)
                        self.assertIn("licenses/CMSIS_5/LICENSE.txt", names)
                        self.assertIn("licenses/cmsis_device_f4/LICENSE.md", names)
                    self.assertNotIn("signing-private.pem", names)
                    self.assertIn(b"AES decryption: disabled", package.read("DEMO.txt"))
                    demo = package.read("DEMO.txt")
                    if board == "stm32h753":
                        self.assertIn(b"ST-LINK/SWD", demo)
                        self.assertIn(b"0x08000000", demo)
                        self.assertIn(b"has not yet been tested on hardware", demo)
                    if board == "blackpill":
                        self.assertIn(b"ST-LINK/SWD", demo)
                        self.assertIn(b"0x08000000", demo)
                        self.assertIn(b"not been validated on hardware", demo)
                self.assertEqual((output / f"SHA256SUMS-firmware-{board}.txt").read_text(),
                                 f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}\n")


if __name__ == "__main__":
    unittest.main()
