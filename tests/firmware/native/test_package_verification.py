#!/usr/bin/env python3
"""Check package bytes with the portable APIs, never demo boot or storage code."""
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

VERIFIER = Path(sys.argv.pop(1)).resolve()
FIXTURE = json.loads((Path(__file__).parents[1] / "vectors/dashboard.json").read_text())
MAX_REGIONS = int(os.environ.get("SUF2_TEST_MAX_REGIONS", "4"))


class PackageVerification(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.master = self.directory / "master.key"
        self.master.write_bytes(bytes.fromhex(FIXTURE["test_master_hex"]))

    def run_package(self, package, *, master=True, extra=()):
        path = self.directory / "package.suf2"
        path.write_bytes(package)
        command = [str(VERIFIER), "--stream", str(path), "--key",
                   f'{FIXTURE["signing_key_id"]}:{FIXTURE["public_key_hex"]}']
        if master:
            command += ["--master-file", f'{FIXTURE["master_key_id"]}:{self.master}']
        return subprocess.run(command + list(extra), capture_output=True, text=True, check=False)

    def assert_rejected(self, result):
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertTrue(result.stderr)
        self.assertEqual(result.stdout, "")

    def test_frozen_packages_verify_every_region_without_boot_or_install_results(self):
        for vector in FIXTURE["vectors"]:
            with self.subTest(vector=vector["name"]):
                result = self.run_package(bytes.fromhex(vector["package_hex"]))
                if len(vector["regions"]) > MAX_REGIONS:
                    self.assert_rejected(result)
                    continue
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout), {
                    "verify": "OK", "regions": len(vector["regions"]),
                    "image_bytes": sum(len(bytes.fromhex(r["plaintext_hex"])) for r in vector["regions"])
                })

    def test_reverse_arrival_uses_global_indices_not_address_sorting(self):
        for vector in FIXTURE["vectors"]:
            if len(vector["regions"]) > MAX_REGIONS:
                continue
            package = bytes.fromhex(vector["package_hex"])
            blocks = [package[i:i + 512] for i in range(0, len(package), 512)]
            result = self.run_package(b"".join(reversed(blocks)))
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_signature_plaintext_and_encrypted_tag_mutations_are_rejected(self):
        signed = bytearray.fromhex(FIXTURE["vectors"][0]["package_hex"])
        encrypted = bytearray.fromhex(FIXTURE["vectors"][1]["package_hex"])
        for package, offset in ((signed, 76 + 96), (signed, 512 + 76),
                                (encrypted, 512 + 60), (encrypted, 512 + 76)):
            with self.subTest(offset=offset, bytes=len(package)):
                changed = bytearray(package)
                changed[offset] ^= 1
                self.assert_rejected(self.run_package(changed))

    def test_missing_duplicate_and_truncated_blocks_cannot_report_success(self):
        package = bytes.fromhex(FIXTURE["vectors"][0]["package_hex"])
        for changed in (b"", package[:-1], package[:512], package[:512] * 2):
            self.assert_rejected(self.run_package(changed))

    def test_image_index_order_is_not_repaired_by_sorting_addresses(self):
        package = bytearray.fromhex(FIXTURE["vectors"][1]["package_hex"])
        # This mutation need not get past GCM; the signed-only vector below does.
        vector = FIXTURE["vectors"][2]
        package = bytearray.fromhex(vector["package_hex"])
        self.assert_rejected(self.run_package(package, master=False))
        signed = bytearray.fromhex(FIXTURE["vectors"][0]["package_hex"])
        struct.pack_into("<I", signed, 512 + 12, 0x10020001)
        self.assert_rejected(self.run_package(signed))

    def test_requested_product_family_and_image_window_are_enforced(self):
        package = bytes.fromhex(FIXTURE["vectors"][0]["package_hex"])
        for extra in (("--product", "other"), ("--family", "1"),
                      ("--base", "0x10020001"), ("--max-size", "16")):
            with self.subTest(extra=extra):
                self.assert_rejected(self.run_package(package, extra=extra))

    def test_encryption_requires_the_selected_master_and_exact_key_file(self):
        package = bytes.fromhex(FIXTURE["vectors"][1]["package_hex"])
        self.assert_rejected(self.run_package(package, master=False))
        for length in (31, 33):
            self.master.write_bytes(bytes(length))
            self.assert_rejected(self.run_package(package))
        signed = bytes.fromhex(FIXTURE["vectors"][0]["package_hex"])
        result = self.run_package(signed, master=False)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
