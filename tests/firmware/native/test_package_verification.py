#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
"""Check package bytes with the portable APIs, never demo boot or storage code."""
import base64
import json
import os
from itertools import permutations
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
                    signing_id=FIXTURE["signing_key_id"], master_id=FIXTURE["master_key_id"],
                    public_key=FIXTURE["public_key_hex"]):
        path = self.directory / "package.suf2"
        path.write_bytes(package)
        command = [str(VERIFIER), "--stream", str(path), "--key",
                   f'{signing_id}:{public_key}']
        if master:
            command += ["--master-file", f'{master_id}:{self.master}']
        return subprocess.run(command + list(extra), capture_output=True, text=True, check=False)

    def run_vector(self, vector, package=None):
        return self.run_package(
            bytes.fromhex(vector["package_hex"]) if package is None else package,
            signing_id=vector["signing_key_id"], master_id=vector["master_key_id"],
            extra=("--base", hex(vector["regions"][0]["address"])))

    def assert_rejected(self, result):
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertTrue(result.stderr)
        self.assertEqual(result.stdout, "")

    def test_python_cli_current_profile_packages_verify_with_portable_library(self):
        from cryptography.hazmat.primitives import serialization

        root = Path(__file__).resolve().parents[3]
        public = serialization.load_pem_public_key((root / "secret/signing-public.pem").read_bytes())
        public_hex = public.public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint).hex()
        bundle = self.directory / "master.pem"
        body = base64.b64encode(b"SUF2KMR1\1" + self.master.read_bytes()).decode("ascii")
        bundle.write_text("-----BEGIN SUF2 AES-256 MASTER KEY-----\n" + body
                          + "\n-----END SUF2 AES-256 MASTER KEY-----\n")
        environment = dict(os.environ, PYTHONPATH=str(root / "host/python/src"))

        def hex_record(address, kind, content=b""):
            record = bytes([len(content)]) + address.to_bytes(2, "big") + bytes([kind]) + content
            return ":" + (record + bytes([-sum(record) % 256])).hex() + "\n"

        for regions in (1, 2, 8):
            signing_id = 0xFFFFFFFF if regions == 2 else 1
            image = self.directory / "image.hex"
            image.write_text("".join(hex_record(0x1000 + index * 0x100, 0, b"abcd")
                                     for index in range(regions)) + hex_record(0, 1))
            for mode in ("none", "firmware", "all"):
                with self.subTest(regions=regions, mode=mode):
                    output = self.directory / f"python-{regions}-{mode}.suf2"
                    command = [sys.executable, "-m", "suf2", "pack",
                               "--input", str(image), "--output", str(output),
                               "--key", str(root / "secret/signing-private.pem"),
                               "--product", "suf2 demo", "--key-id", str(signing_id),
                               "--family", "0x12345678", "--base", "0x1000",
                               "--security-version", "42", "--creator", "python-native",
                               "--encrypt", mode]
                    if mode != "none":
                        command += ["--master-key", str(bundle), "--master-key-id", "1"]
                    packed = subprocess.run(command, env=environment, capture_output=True, text=True)
                    self.assertEqual(packed.returncode, 0, packed.stderr)
                    package = output.read_bytes()
                    policy = ("--product", "suf2 demo", "--base", "0x1000")
                    result = self.run_package(package, signing_id=signing_id, master_id=1,
                                              public_key=public_hex, extra=policy)
                    if regions > MAX_REGIONS:
                        self.assert_rejected(result)
                        continue
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(json.loads(result.stdout),
                                     {"verify": "OK", "regions": regions, "image_bytes": regions * 4})
                    mutations = [
                        offset + 76 for offset in range(0, len(package), 512)
                        if not struct.unpack_from("<I", package, offset + 36)[0] & 2
                    ]
                    if mode != "none":
                        mutations.append(next(
                            offset + 60 for offset in range(0, len(package), 512)
                            if struct.unpack_from("<I", package, offset + 36)[0] & 1))
                    for offset in mutations:
                        with self.subTest(mutation_offset=offset):
                            changed = bytearray(package)
                            changed[offset] ^= 1
                            self.assert_rejected(self.run_package(
                                changed, signing_id=signing_id, master_id=1,
                                public_key=public_hex, extra=policy))

    def test_frozen_packages_verify_every_region_without_boot_or_install_results(self):
        for vector in FIXTURE["vectors"]:
            with self.subTest(vector=vector["name"]):
                result = self.run_vector(vector)
                expected = vector.get("expected_result", "accept")
                if expected == "reject" or len(vector["regions"]) > MAX_REGIONS:
                    self.assert_rejected(result)
                    continue
                self.assertEqual(expected, "accept")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout), {
                    "verify": "OK", "regions": len(vector["regions"]),
                    "image_bytes": sum(len(bytes.fromhex(r["plaintext_hex"])) for r in vector["regions"])
                })

    def test_fragmented_interleaved_vector_uses_global_block_indices(self):
        vector = next(v for v in FIXTURE["vectors"]
                      if v["name"] == "fragmented-interleaved-image-zero")
        package = bytes.fromhex(vector["package_hex"])
        self.assertEqual(len(package), 4 * 512)
        self.assertEqual(len(bytes.fromhex(vector["manifest_hex"])), 160)

        expected = (
            (0, 0x08000000, 256, 9),
            (1, 80, 80, 11),
            (2, 0x08000100, 44, 9),
            (3, 0, 80, 11),
        )
        salts = []
        for index, (block_index, target, useful, flags) in enumerate(expected):
            block = package[index * 512:(index + 1) * 512]
            self.assertEqual(struct.unpack_from("<I", block, 20)[0], block_index)
            self.assertEqual(struct.unpack_from("<I", block, 24)[0], 4)
            self.assertEqual(struct.unpack_from("<I", block, 12)[0], target)
            self.assertEqual(struct.unpack_from("<I", block, 32)[0], useful)
            self.assertEqual(struct.unpack_from("<I", block, 36)[0], flags)
            self.assertEqual(struct.unpack_from("<I", block, 40)[0], vector["master_key_id"])
            salts.append(block[44:60])
        self.assertTrue(all(salt == salts[0] for salt in salts))
        self.assertEqual(self.run_vector(vector).returncode, 0)

    def test_v49_interleaved_vectors_accept_every_arrival_order(self):
        for name in ("fragmented-interleaved-image-zero-signed",
                     "fragmented-interleaved-image-zero"):
            vector = next(v for v in FIXTURE["vectors"] if v["name"] == name)
            package = bytes.fromhex(vector["package_hex"])
            blocks = [package[i:i + 512] for i in range(0, len(package), 512)]
            for order in permutations(range(4)):
                with self.subTest(vector=name, order=order):
                    result = self.run_vector(vector, b"".join(blocks[i] for i in order))
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(json.loads(result.stdout), {
                        "verify": "OK", "regions": 1, "image_bytes": 300
                    })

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
            if vector.get("expected_result", "accept") == "reject":
                self.assert_rejected(result)
                continue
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
