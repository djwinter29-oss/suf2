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

    def run_package(self, package, *, master=True, extra=(),
                    signing_id=FIXTURE["signing_key_id"], master_id=FIXTURE["master_key_id"]):
        path = self.directory / "package.suf2"
        path.write_bytes(package)
        command = [str(VERIFIER), "--stream", str(path), "--key",
                   f'{signing_id}:{FIXTURE["public_key_hex"]}']
        if master:
            command += ["--master-file", f'{master_id}:{self.master}']
        return subprocess.run(command + list(extra), capture_output=True, text=True, check=False)

    def run_vector(self, vector, package=None):
        return self.run_package(
            bytes.fromhex(vector["package_hex"]) if package is None else package,
            signing_id=vector["signing_key_id"], master_id=vector["master_key_id"])

    def assert_rejected(self, result):
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertTrue(result.stderr)
        self.assertEqual(result.stdout, "")

    def test_frozen_packages_verify_every_region_without_boot_or_install_results(self):
        for vector in FIXTURE["vectors"]:
            with self.subTest(vector=vector["name"]):
                result = self.run_vector(vector)
                if len(vector["regions"]) > MAX_REGIONS:
                    self.assert_rejected(result)
                    continue
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout), {
                    "verify": "OK", "regions": len(vector["regions"]),
                    "image_bytes": sum(len(bytes.fromhex(r["plaintext_hex"])) for r in vector["regions"])
                })

    def test_supported_region_count_boundaries_verify_frozen_packages(self):
        supported = [v for v in FIXTURE["vectors"] if len(v["regions"]) <= MAX_REGIONS]
        if not supported:
            self.skipTest("build supports none of the frozen region-count fixtures")
        for vector in (next(v for v in supported if len(v["regions"]) == 1),
                       max(supported, key=lambda v: len(v["regions"]))):
            with self.subTest(vector=vector["name"]):
                result = self.run_vector(vector)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout)["regions"], len(vector["regions"]))

    def test_changed_plaintext_in_each_image_block_is_rejected_by_package_verification(self):
        supported = [v for v in FIXTURE["vectors"] if len(v["regions"]) <= MAX_REGIONS]
        if not supported:
            self.skipTest("build supports none of the frozen region-count fixtures")
        vector = max(supported, key=lambda v: len(v["regions"]))
        original = bytes.fromhex(vector["package_hex"])
        baseline = self.run_vector(vector, original)
        self.assertEqual(baseline.returncode, 0, baseline.stderr)
        for block_index in range(1, len(original) // 512):
            with self.subTest(block_index=block_index):
                package = bytearray(original)
                package[block_index * 512 + 76] ^= 1
                self.assert_rejected(self.run_vector(vector, package))

    def test_package_block_count_boundaries_and_indices_are_enforced(self):
        vector = next(v for v in FIXTURE["vectors"] if v["name"] == "signed-short")
        original = bytes.fromhex(vector["package_hex"])
        result = self.run_vector(vector, original)
        self.assertEqual(result.returncode, 0, result.stderr)

        for count in (0, 1, 3, 0xFFFFFFFF):
            with self.subTest(num_blocks=count):
                package = bytearray(original)
                for offset in range(0, len(package), 512):
                    struct.pack_into("<I", package, offset + 24, count)
                self.assert_rejected(self.run_vector(vector, package))

        for block_index in (2, 0xFFFFFFFF):
            with self.subTest(block_index=block_index):
                package = bytearray(original)
                struct.pack_into("<I", package, 512 + 20, block_index)
                self.assert_rejected(self.run_vector(vector, package))

    def test_reverse_arrival_uses_global_indices_not_address_sorting(self):
        for vector in FIXTURE["vectors"]:
            if len(vector["regions"]) > MAX_REGIONS:
                continue
            package = bytes.fromhex(vector["package_hex"])
            blocks = [package[i:i + 512] for i in range(0, len(package), 512)]
            result = self.run_vector(vector, b"".join(reversed(blocks)))
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_fragment_gaps_and_overlaps_reject_selectively_encrypted_packages(self):
        vector = next(v for v in FIXTURE["vectors"] if v["name"] == "selective-fragmented")
        for mutation in ("shortened", "displaced", "overlap"):
            with self.subTest(mutation=mutation):
                package = bytearray.fromhex(vector["package_hex"])
                if mutation == "shortened":
                    struct.pack_into("<I", package, 512 + 32, 15)
                    package[512 + 76 + 15:512 + 508] = bytes(432 - 15)
                else:
                    address = 2 if mutation == "displaced" else 4
                    struct.pack_into("<I", package, 512 + 12, address)
                self.assert_rejected(self.run_vector(vector, package))

    def test_full_capacity_image_last_byte_is_authenticated_or_hashed(self):
        for name in ("signed-full-image", "encrypted-full-image"):
            vector = next(v for v in FIXTURE["vectors"] if v["name"] == name)
            package = bytearray.fromhex(vector["package_hex"])
            package[512 + 507] ^= 1
            with self.subTest(vector=name):
                self.assert_rejected(self.run_vector(vector, package))

    def test_alternate_key_ids_require_exact_authorized_mappings(self):
        for name in ("alternate-key-ids", "maximum-key-ids"):
            vector = next(v for v in FIXTURE["vectors"] if v["name"] == name)
            package = bytes.fromhex(vector["package_hex"])
            with self.subTest(vector=name, missing="signing"):
                self.assert_rejected(self.run_package(package, master_id=vector["master_key_id"]))
            with self.subTest(vector=name, missing="master"):
                self.assert_rejected(self.run_package(package, signing_id=vector["signing_key_id"]))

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
        original = bytes.fromhex(FIXTURE["vectors"][0]["package_hex"])
        manifest = bytearray(original[:512])
        struct.pack_into("<I", manifest, 24, 3)

        def image_block(offset, length, index):
            block = bytearray(original[512:])
            struct.pack_into("<I", block, 12, 0x10020000 + offset)
            struct.pack_into("<I", block, 16, (44 + length + 3) // 4 * 4)
            struct.pack_into("<III", block, 20, index, 3, 0x12345678)
            struct.pack_into("<I", block, 32, length)
            block[76:508] = bytes(432)
            block[76:76 + length] = original[512 + 76 + offset:512 + 76 + offset + length]
            return block

        first, second = image_block(0, 7, 1), image_block(7, 10, 2)
        result = self.run_package(manifest + first + second, master=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        struct.pack_into("<I", first, 20, 2)
        struct.pack_into("<I", second, 20, 1)
        self.assert_rejected(self.run_package(manifest + first + second, master=False))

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
