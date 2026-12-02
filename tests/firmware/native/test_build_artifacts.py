#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
"""Merged-loader artifact checks; no demo boot or storage code executes."""
import importlib.util
import io
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch
import subprocess

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location("verify_build", ROOT / "tests/firmware/verify-build.py")
verify_build = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify_build)
spec = importlib.util.spec_from_file_location("production_guard", ROOT / "tests/firmware/check_production_guard.py")
production_guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(production_guard)


class ProductionGuardChecks(unittest.TestCase):
    def test_only_the_expected_key_rejection_counts_as_a_passing_guard(self):
        for status, output, accepted in (
                (1, "example/test key\n folder is not allowed", True),
                (1, "No CMAKE_C_COMPILER could be found", False),
                (0, "configured successfully", False)):
            with self.subTest(status=status, output=output):
                result = subprocess.CompletedProcess([], status, stdout=output, stderr="")
                with patch.object(production_guard.subprocess, "run", return_value=result), \
                        patch("sys.stdout", new_callable=io.StringIO):
                    if accepted:
                        production_guard.check_guard("rp2040", ROOT / "build/guard-fixture")
                    else:
                        with self.assertRaises(ValueError):
                            production_guard.check_guard("rp2040", ROOT / "build/guard-fixture")


class MergedLoaderArtifacts(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.build = Path(temporary.name)
        self.values = {
            "SUF2_RECOVERY_OFFSET": 0x30000, "SUF2_RECOVERY_SIZE": 0x100000,
            "SUF2_META_OFFSET": 0x130000, "SUF2_APP_OFFSET": 0x140000, "SUF2_SLOT_SIZE": 0x100000,
        }
        flash_files = {
            "0x0": "bootloader/bootloader.bin",
            "0x20000": "partition_table/partition-table.bin",
            "0x30000": "suf2_boot.bin",
        }
        loader = self.build / "suf2-boot"
        loader.mkdir()
        (loader / "flasher_args.json").write_text(json.dumps({
            "flash_files": flash_files, "extra_esptool_args": {"chip": "esp32s3"},
        }))
        image = bytearray(32)
        image[0] = 0xE9
        struct.pack_into("<H", image, 12, 9)
        table = b"".join(struct.pack("<HBBII16sI", 0x50AA, kind, subtype, offset, size, label, 0)
                         for kind, subtype, offset, size, label in (
                             (0, 0, 0x30000, 0x100000, b"recovery"),
                             (1, 0x40, 0x130000, 4096, b"suf2_meta"),
                             (0, 0x20, 0x140000, 0x100000, b"candidate"),
                         ))
        self.merged = bytearray(b"\xff" * (0x30000 + len(image)))
        for offset, name in flash_files.items():
            path = loader / name
            path.parent.mkdir(parents=True, exist_ok=True)
            data = table if name.endswith("partition-table.bin") else image
            path.write_bytes(data)
            start = int(offset, 16)
            self.merged[start:start + len(data)] = data
        for project in ("suf2-boot", "blink"):
            directory = self.build / project / "generated"
            directory.mkdir(parents=True)
            (directory / "suf2_keys.h").write_text("public key fixture\n")

    def check(self):
        (self.build / "esp32s3.bin").write_bytes(self.merged)
        verify_build.check_esp32(self.build, self.values)

    def test_exact_merge_is_accepted(self):
        self.check()

    def test_changed_component_is_rejected(self):
        self.merged[20] ^= 1
        with self.assertRaisesRegex(SystemExit, "contents"):
            self.check()

    def test_non_erased_padding_is_rejected(self):
        self.merged[0x10000] = 0
        with self.assertRaisesRegex(SystemExit, "padding"):
            self.check()

    def test_extra_trailing_bytes_are_rejected(self):
        self.merged.append(0xFF)
        with self.assertRaisesRegex(SystemExit, "length"):
            self.check()


if __name__ == "__main__":
    unittest.main()
