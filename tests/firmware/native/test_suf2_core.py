# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong

## @file test_suf2_core.py
#  @brief End-to-end behavior tests for the SUF2 firmware core.

"""Behaviour tests for the SUF2 firmware core, driven through suf2_harness.

Packages come from tools/firmware/suf2_region_pack.py. Individual tests then
corrupt fields in the 512-byte blocks to exercise the receiver's rules. Every
test that installs runs under both board strategies: "flash" (RP2: program as
blocks arrive) and "ram" (ESP32-S3: buffer, verify, then install).
"""

import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
import hashlib

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools" / "firmware"))
import suf2_region_pack as pack  # noqa: E402

HARNESS = sys.argv.pop(1) if len(sys.argv) > 1 else os.environ.get("SUF2_HARNESS", "")
BASE = 0x10020000
FAMILY = 0x12345678
PRODUCT = "suf2 test"
KEY_ID = 7
MASTER_ID = 9
MASTER = bytes(range(32))
N = pack.ORDER


def public_point(key):
    return key.public_key().public_bytes(serialization.Encoding.X962,
                                         serialization.PublicFormat.UncompressedPoint)


def split(package):
    return [package[i:i + 512] for i in range(0, len(package), 512)]


def patch(block, offset, value):
    return block[:offset] + value + block[offset + len(value):]


def u32(value):
    return struct.pack("<I", value)


class Harness(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = ec.generate_private_key(ec.SECP256R1())
        cls.pem = cls.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                        serialization.NoEncryption())
        cls.image = bytes((i * 31 + 7) & 0xFF for i in range(1000))
        cls.tmp = tempfile.TemporaryDirectory()
        cls.master_file = os.path.join(cls.tmp.name, "master.bin")
        with open(cls.master_file, "wb") as f:
            f.write(MASTER)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def build(self, regions=None, **kw):
        kw.setdefault("product", PRODUCT)
        kw.setdefault("key_id", KEY_ID)
        kw.setdefault("family", FAMILY)
        if kw.get("encrypt", "none") != "none":
            kw.setdefault("master_key", MASTER)
            kw.setdefault("master_key_id", MASTER_ID)
        regions = regions or [(BASE, self.image)]
        return split(pack.build_package(regions, self.pem, **kw)[0])

    def run_stream(self, sectors, strategy="flash", extra=(), master=True, key_id=KEY_ID, key=None):
        path = os.path.join(self.tmp.name, "stream.bin")
        with open(path, "wb") as f:
            f.write(b"".join(sectors))
        args = [HARNESS, "--stream", path, "--product", PRODUCT, "--family", hex(FAMILY), "--base", hex(BASE),
                "--key", f"{key_id}:{public_point(key or self.key).hex()}", "--strategy", strategy]
        if master:
            args += ["--master-file", f"{MASTER_ID}:{self.master_file}"]
        out = subprocess.run(args + list(extra), check=True, capture_output=True, text=True).stdout
        return json.loads(out)

    def each_strategy(self, check):
        for strategy in ("flash", "ram"):
            with self.subTest(strategy=strategy):
                check(strategy)

    def assert_ok(self, result):
        self.assertEqual((result["state"], result["verify"], result["install"], result["boot"], result["meta"]),
                         ("COMPLETE", "OK", "OK", "OK", "COMMITTED"), result)

    def assert_failed(self, result, cause):
        self.assertEqual((result["state"], result["error"]), ("FAILED", cause), result)
        self.assertEqual(result["install"], "-", result)

    # ---- Acceptance ------------------------------------------------------

    def test_transfer_reuses_manifest_authentication_but_boot_authenticates_again(self):
        for strategy in ("flash", "ram"):
            for encryption in ("none", "firmware", "all"):
                with self.subTest(strategy=strategy, encryption=encryption):
                    result = self.run_stream(self.build(encrypt=encryption), strategy)
                    self.assert_ok(result)
                    self.assertEqual(result["public_key_lookups"], 2, result)

    def test_silent_program_corruption_cannot_commit_an_install(self):
        for strategy in ("flash", "ram"):
            with self.subTest(strategy=strategy):
                result = self.run_stream(self.build(), strategy, extra=["--corrupt-program"])
                self.assertEqual(result["meta"], "EMPTY", result)
                if strategy == "ram":
                    self.assertEqual((result["verify"], result["install"]), ("OK", "PLAINTEXT_DIGEST"), result)
                else:
                    self.assert_failed(result, "PLAINTEXT_DIGEST")
                self.assertEqual(result["public_key_lookups"], 1, result)

    def test_in_order_and_reverse_order(self):
        def check(strategy):
            blocks = self.build()
            self.assert_ok(self.run_stream(blocks, strategy))
            r = self.run_stream(list(reversed(blocks)), strategy)
            self.assert_ok(r)
            self.assertEqual(r["results"], "SSSSS")
        self.each_strategy(check)

    def test_sizes_at_chunk_boundaries(self):
        def check(strategy):
            for size in (1, 255, 256, 257, 512, 4097):
                image = bytes((i * 7) & 0xFF for i in range(size))
                with self.subTest(size=size):
                    self.assert_ok(self.run_stream(self.build([(BASE, image)]), strategy))
        self.each_strategy(check)

    def test_multiple_regions_and_gap_left_untouched(self):
        regions = [(BASE, self.image), (BASE + 0x3000, bytes(range(200))), (BASE + 0x8000, b"\xAA" * 4096)]
        def check(strategy):
            r = self.run_stream(self.build(regions), strategy, extra=["--installed-out", os.path.join(self.tmp.name, "i.bin")])
            self.assert_ok(r)
            installed = Path(self.tmp.name, "i.bin").read_bytes()
            for start, data in regions:
                self.assertEqual(installed[start - BASE:start - BASE + len(data)], data)
        self.each_strategy(check)

    def test_identical_duplicates_and_foreign_traffic_are_harmless(self):
        blocks = self.build()
        standard_uf2 = patch(blocks[1], 0, u32(0x0A324655))
        other_family = patch(blocks[1], 28, u32(0xDEADBEEF))
        noise = b"\x00" * 512
        stream = [noise, standard_uf2, other_family, blocks[1], blocks[1]] + blocks[:1] + blocks[2:]
        r = self.run_stream(stream, "flash")
        self.assert_ok(r)
        self.assertEqual(r["results"], "IIISDSSSS")

    def test_complete_session_ignores_later_blocks_without_authenticating(self):
        blocks = self.build()
        junk = patch(blocks[1], 8, u32(0x1234))
        r = self.run_stream(blocks + [junk, self.build(encrypt="all")[0]], "ram")
        self.assert_ok(r)
        self.assertEqual(r["results"], "SSSSSII")

    def test_second_trusted_key_id(self):
        r = self.run_stream(self.build(key_id=2), key_id=2)
        self.assert_ok(r)

    def test_dashboard_packer_output_is_accepted(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node is not installed")
        script = f"""
import {{ packSigned }} from {json.dumps((ROOT / 'host/direct/web/js/core/packer.js').as_uri())};
import fs from 'node:fs';
const image = new Uint8Array({list(self.image)!r});
const r = await packSigned({{ regions: [{{ address: {BASE}, bytes: image }}], productName: {PRODUCT!r},
  signingKeyId: {KEY_ID}, familyId: {FAMILY}, privateKeyPem: {self.pem.decode()!r},
  encryptionMode: 'all', masterKeyPem: fs.readFileSync({str(ROOT / 'secret/master-key.pem')!r}, 'utf8'),
  masterKeyId: 1 }});
fs.writeFileSync(process.argv[1], r.bytes);
"""
        out = os.path.join(self.tmp.name, "dash.suf2")
        subprocess.run([node, "--input-type=module", "-e", script, out], check=True)
        master = ROOT / "secret/master-key.pem"
        sys.path.insert(0, str(ROOT / "tools" / "firmware"))
        from suf2_master_keys_header import load_key
        key_file = os.path.join(self.tmp.name, "dash-master.bin")
        Path(key_file).write_bytes(load_key(master)[0])
        args = [HARNESS, "--stream", out, "--product", PRODUCT, "--family", hex(FAMILY), "--base", hex(BASE),
                "--key", f"{KEY_ID}:{public_point(self.key).hex()}", "--master-file", f"1:{key_file}"]
        for strategy in ("flash", "ram"):
            with self.subTest(strategy=strategy):
                result = json.loads(subprocess.run(args + ["--strategy", strategy], check=True,
                                                   capture_output=True, text=True).stdout)
                self.assert_ok(result)

    def test_frozen_dashboard_known_answers_preserve_every_region(self):
        fixture = json.loads((Path(__file__).parents[1] / "vectors/dashboard.json").read_text())
        master = Path(self.tmp.name) / "vector-master.bin"
        master.write_bytes(bytes.fromhex(fixture["test_master_hex"]))
        max_regions = int(os.environ.get("SUF2_TEST_MAX_REGIONS", "4"))
        for vector in fixture["vectors"]:
            for strategy in ("flash", "ram"):
                with self.subTest(vector=vector["name"], strategy=strategy):
                    package = Path(self.tmp.name) / "vector.suf2"
                    package.write_bytes(bytes.fromhex(vector["package_hex"]))
                    installed = Path(self.tmp.name) / "vector-installed.bin"
                    args = [HARNESS, "--stream", str(package), "--strategy", strategy,
                            "--key", f"{fixture['signing_key_id']}:{fixture['public_key_hex']}",
                            "--master-file", f"{fixture['master_key_id']}:{master}",
                            "--installed-out", str(installed)]
                    result = json.loads(subprocess.run(args, check=True, capture_output=True, text=True).stdout)
                    if len(vector["regions"]) > max_regions:
                        self.assert_failed(result, "BLOCK_BOUNDS")
                        continue
                    self.assert_ok(result)
                    data = installed.read_bytes()
                    for region in vector["regions"]:
                        expected = bytes.fromhex(region["plaintext_hex"])
                        offset = region["address"] - BASE
                        self.assertEqual(data[offset:offset + len(expected)], expected)

    # ---- Block and session rules ---------------------------------------------

    def test_block_header_rules(self):
        blocks = self.build()
        bad = {
            "outer flags": patch(blocks[1], 8, u32(0x2000)),
            "payload size": patch(blocks[1], 16, u32(100)),
            "useful zero": patch(blocks[1], 32, u32(0)),
            "useful too large": patch(blocks[1], 32, u32(433)),
            "transport flags": patch(blocks[1], 36, u32(12)),
            "plaintext with key id": patch(blocks[1], 40, u32(1)),
            "plaintext with salt": patch(blocks[1], 44, b"\x01"),
            "plaintext with tag": patch(blocks[1], 60, b"\x01"),
            "encrypted without key id": patch(blocks[1], 36, u32(9)),
            "nonzero padding": patch(blocks[1], 500, b"\x01"),
            "block number": patch(blocks[1], 20, u32(99)),
            "num blocks one": patch(blocks[1], 24, u32(1)),
        }
        for name, block in bad.items():
            with self.subTest(name=name):
                r = self.run_stream([block] + blocks[:1] + blocks[2:])
                self.assertEqual(r["state"], "FAILED", r)
                self.assertEqual(r["install"], "-", r)
                self.assertEqual(r["meta"], "EMPTY", r)

    def test_changed_num_blocks_fails_the_session(self):
        blocks = self.build()
        self.assert_failed(self.run_stream([blocks[0], patch(blocks[1], 24, u32(6))]), "PACKAGE_MISMATCH")

    def test_conflicting_duplicate_fails_and_later_blocks_are_dropped(self):
        blocks = self.build()
        changed = patch(blocks[1], 76, b"\xFF")
        r = self.run_stream([blocks[0], blocks[1], changed] + blocks[2:])
        self.assert_failed(r, "CONFLICTING_DUPLICATE")
        self.assertEqual(r["results"], "SSRRRR")
        self.assertIn("SESSION_FAILED", r["reports"])

    def test_nonoverlapping_manifest_fragments_are_required(self):
        image = bytes(1000)
        regions = [(BASE + 0x2000 * i, image[:64]) for i in range(4)]
        blocks = self.build(regions)
        # M is 280; a fragment moved to offset 200 would extend past it.
        r = self.run_stream([patch(blocks[0], 12, u32(200))] + blocks[1:])
        self.assertEqual(r["state"], "FAILED", r)

    def test_bitmap_limit_rejects_oversized_packages(self):
        blocks = self.build([(BASE, bytes(256 * 20))])
        r = self.run_stream(blocks, extra=["--bitmap-bytes", "2"])
        self.assert_failed(r, "BLOCK_BOUNDS")

    # ---- Coverage and structure --------------------------------------------

    def test_image_order_must_follow_block_number(self):
        blocks = self.build()
        swapped = list(blocks)
        swapped[1] = patch(blocks[1], 20, u32(2))
        swapped[2] = patch(blocks[2], 20, u32(1))
        for strategy in ("flash", "ram"):
            with self.subTest(strategy=strategy):
                r = self.run_stream(swapped, strategy)
                self.assertEqual((r["state"], r["error"], r["verify"]), ("FAILED", "COVERAGE", "COVERAGE"), r)
                self.assertEqual(r["meta"], "EMPTY", r)

    def test_overlapping_or_misaddressed_chunk_fails_coverage(self):
        blocks = self.build()
        stream = [blocks[0], blocks[1], patch(blocks[2], 12, u32(BASE + 128))] + blocks[3:]
        r = self.run_stream(stream, "ram")
        self.assertEqual((r["verify"], r["meta"]), ("COVERAGE", "EMPTY"), r)
        # Flash cannot program over written bytes, so the streaming receiver fails earlier.
        r = self.run_stream(stream, "flash")
        self.assertEqual((r["state"], r["meta"]), ("FAILED", "EMPTY"), r)

    def test_missing_trailing_data_is_never_accepted(self):
        blocks = self.build()
        r = self.run_stream(blocks[:-1])
        self.assertEqual((r["state"], r["install"], r["meta"]), ("COLLECTING", "-", "EMPTY"), r)

    # ---- Policy --------------------------------------------------------------

    def test_policy_rejections(self):
        r = self.run_stream(self.build(product="other"))
        self.assertEqual((r["verify"], r["state"]), ("POLICY_PRODUCT", "FAILED"), r)
        r = self.run_stream(self.build([(BASE + 0x100, self.image)]))
        self.assertEqual(r["verify"], "POLICY_ADDRESS", r)
        r = self.run_stream(self.build([(BASE - 0x1000, self.image)]))
        self.assertEqual(r["state"], "FAILED", r)
        self.assertEqual(r["error"], "POLICY_ADDRESS", r)
        r = self.run_stream(self.build([(BASE, self.image)]), extra=["--max-regions", "1", "--alignment", "4096"])
        self.assert_ok(r)
        two = [(BASE, self.image), (BASE + 0x3000, self.image)]
        r = self.run_stream(self.build(two), extra=["--max-regions", "1"])
        self.assertEqual((r["state"], r["error"]), ("FAILED", "BLOCK_BOUNDS"), r)
        r = self.run_stream(self.build([(BASE, bytes(0x10001))]), extra=["--max-size", "65536"])
        self.assertEqual(r["state"], "FAILED", r)

    def test_unknown_key_and_wrong_key(self):
        r = self.run_stream(self.build(key_id=8))
        self.assertEqual((r["verify"], r["meta"]), ("UNKNOWN_KEY", "EMPTY"), r)
        other = ec.generate_private_key(ec.SECP256R1())
        r = self.run_stream(self.build(), key=other)
        self.assertEqual(r["verify"], "SIGNATURE", r)

    def test_crypto_backend_rejects_malformed_authorized_public_keys(self):
        blocks = self.build()
        for name, point in (("encoding", b"\x02" + bytes(64)),
                            ("off-curve", b"\x04" + bytes(64))):
            for strategy in ("flash", "ram"):
                with self.subTest(point=name, strategy=strategy):
                    r = self.run_stream(blocks, strategy, key_id=KEY_ID + 1,
                                        extra=["--key", f"{KEY_ID}:{point.hex()}"])
                    self.assertEqual((r["state"], r["verify"], r["meta"]),
                                     ("FAILED", "CRYPTO_BACKEND", "EMPTY"), r)

    def test_signature_range_and_malleability(self):
        blocks = self.build()
        manifest = bytearray(blocks[0][76:76 + 160])
        s_value = int.from_bytes(manifest[-32:], "big")
        high_s = (N - s_value).to_bytes(32, "big")
        cases = {
            "high S": manifest[:-32] + high_s,
            "zero S": manifest[:-32] + bytes(32),
            "zero R": bytes(manifest[:-64]) + bytes(32) + manifest[-32:],
            "R equals n": bytes(manifest[:-64]) + N.to_bytes(32, "big") + manifest[-32:],
        }
        for name, changed in cases.items():
            with self.subTest(name=name):
                block = patch(blocks[0], 76, bytes(changed))
                r = self.run_stream([block] + blocks[1:])
                self.assertEqual(r["verify"], "SIGNATURE", r)

    def test_signed_manifest_covers_every_field(self):
        blocks = self.build()
        for offset in (4, 16, 24, 32, 48, 52, 56, 60, 64):
            with self.subTest(offset=offset):
                block = patch(blocks[0], 76 + offset, bytes([blocks[0][76 + offset] ^ 1]))
                r = self.run_stream([block] + blocks[1:])
                self.assertNotEqual(r["install"], "OK", r)
                self.assertEqual(r["meta"], "EMPTY", r)

    def test_message_and_prehashed_signatures_cover_the_same_manifest_once(self):
        fixture = json.loads((Path(__file__).parents[1] / "vectors/dashboard.json").read_text())
        vector = fixture["vectors"][0]
        manifest = bytes.fromhex(vector["manifest_hex"])
        unsigned = manifest[:-64]
        key = serialization.load_pem_private_key((ROOT / "secret/signing-private.pem").read_bytes(), None)
        self.assertEqual(public_point(key).hex(), fixture["public_key_hex"])
        digest = hashlib.sha256(b"SUF2-REGION-MANIFEST\0" + unsigned).digest()
        cases = (
            ("prehashed", digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())), "OK"),
            ("double hash", digest, ec.ECDSA(hashes.SHA256()), "SIGNATURE"),
            ("region digest only", bytes.fromhex(vector["regions"][0]["sha256"]),
             ec.ECDSA(hashes.SHA256()), "SIGNATURE"),
        )
        for strategy in ("flash", "ram"):
            self.assert_ok(self.run_stream(split(bytes.fromhex(vector["package_hex"])), strategy,
                                           key_id=1, key=key, master=False))
            for name, message, algorithm, expected in cases:
                with self.subTest(strategy=strategy, signing=name):
                    r, s = utils.decode_dss_signature(key.sign(message, algorithm))
                    s = min(s, N - s)
                    signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
                    blocks = split(bytes.fromhex(vector["package_hex"]))
                    blocks[0] = patch(blocks[0], 76 + len(unsigned), signature)
                    result = self.run_stream(blocks, strategy, key_id=1, key=key, master=False)
                    self.assertEqual(result["verify"], expected, result)
                    if expected == "OK":
                        self.assert_ok(result)
                    else:
                        self.assertEqual((result["install"], result["meta"]), ("-", "EMPTY"), result)

    def test_plaintext_digest_mismatch_blocks_installation(self):
        blocks = self.build()
        r = self.run_stream(blocks[:1] + [patch(blocks[1], 76, b"\x00")] + blocks[2:])
        self.assertEqual((r["state"], r["verify"], r["meta"]), ("FAILED", "PLAINTEXT_DIGEST", "EMPTY"), r)

    # ---- Encryption ----------------------------------------------------------

    def test_encrypted_modes_install_and_boot_without_master_keys(self):
        def check(strategy):
            for mode in ("firmware", "all"):
                with self.subTest(mode=mode):
                    self.assert_ok(self.run_stream(self.build(encrypt=mode), strategy))
        self.each_strategy(check)

    def test_encrypted_block_boundaries(self):
        for size in (1, 431, 432, 433, 4097):
            image = bytes((i * 11) & 0xFF for i in range(size))
            with self.subTest(size=size):
                self.assert_ok(self.run_stream(self.build([(BASE, image)], encrypt="all")))

    def test_encrypted_without_master_key_or_with_wrong_id(self):
        blocks = self.build(encrypt="all")
        self.assert_failed(self.run_stream(blocks, master=False), "NO_DECRYPTION_KEY")
        wrong = self.build(encrypt="all", master_key_id=10)
        self.assert_failed(self.run_stream(wrong), "UNKNOWN_KEY")

    def test_wrong_master_key_value_fails_authentication(self):
        blocks = self.build(encrypt="all", master_key=bytes(32 * [1]))
        self.assert_failed(self.run_stream(blocks), "GCM_TAG")

    def test_authentication_covers_every_bound_field(self):
        blocks = self.build(encrypt="all")
        for name, offset in (("tag", 60), ("ciphertext", 76), ("target", 12)):
            with self.subTest(name=name):
                changed = patch(blocks[1], offset, bytes([blocks[1][offset] ^ 1]))
                r = self.run_stream(blocks[:1] + [changed] + blocks[2:])
                self.assertEqual(r["state"], "FAILED", r)
                self.assertEqual(r["meta"], "EMPTY", r)
                self.assertIn(r["error"], ("GCM_TAG", "POLICY_ADDRESS"), r)

    def test_package_salt_and_key_id_are_fixed_by_the_first_encrypted_block(self):
        blocks = self.build(encrypt="all")
        r = self.run_stream([blocks[0], patch(blocks[1], 44, b"\x55")])
        self.assert_failed(r, "PACKAGE_MISMATCH")
        r = self.run_stream([blocks[0], patch(blocks[1], 40, u32(MASTER_ID + 1))])
        self.assert_failed(r, "PACKAGE_MISMATCH")

    def test_require_encryption_rejects_plaintext_image_blocks_early(self):
        r = self.run_stream(self.build(), extra=["--require-encryption"])
        self.assert_failed(r, "POLICY_ENCRYPTION_REQUIRED")
        r = self.run_stream(self.build(encrypt="firmware"), extra=["--require-encryption"])
        self.assert_ok(r)

    def test_reencrypted_duplicate_conflicts_even_with_same_plaintext(self):
        first = self.build(encrypt="all")
        second = self.build(encrypt="all")
        r = self.run_stream([first[0], second[0]])
        self.assert_failed(r, "PACKAGE_MISMATCH")

    # ---- Storage -------------------------------------------------------------

    def test_streaming_makes_the_old_image_ineligible_at_once(self):
        r = self.run_stream(self.build()[:2], "flash")
        self.assertEqual((r["state"], r["meta"]), ("COLLECTING", "EMPTY"), r)
        self.assertGreater(r["reception_mutations"], 0, r)

    def test_ram_strategy_does_not_touch_flash_until_verified(self):
        blocks = self.build()
        r = self.run_stream(blocks[:-1], "ram")
        self.assertEqual(r["reception_mutations"], 0, r)
        r = self.run_stream(blocks[:1] + [patch(blocks[1], 76, b"\x00")] + blocks[2:], "ram")
        self.assertEqual((r["verify"], r["reception_mutations"], r["mutations"]), ("PLAINTEXT_DIGEST", 0, 0), r)

    def test_interrupted_commit_leaves_pending_and_recovers(self):
        r = self.run_stream(self.build(), "flash", extra=["--fail-after", "2"])
        self.assertEqual((r["install"], r["meta"], r["retry"]), ("STORAGE", "PENDING", "OK"), r)
        self.assertEqual(r["boot"], "OK", r)

    def test_interrupted_ram_install_never_commits(self):
        for point in range(6):
            with self.subTest(point=point):
                r = self.run_stream(self.build(), "ram", extra=["--fail-after", str(point)])
                self.assertEqual(r["install"], "STORAGE", r)
                self.assertNotEqual(r["meta"], "COMMITTED", r)

    def test_boot_detects_modified_installed_image(self):
        for strategy in ("flash", "ram"):
            with self.subTest(strategy=strategy):
                r = self.run_stream(self.build(), strategy, extra=["--tamper-installed", "999"])
                self.assertEqual((r["install"], r["boot"]), ("OK", "PLAINTEXT_DIGEST"), r)


class KeyProvisioning(unittest.TestCase):
    tools = ROOT / "tools" / "firmware"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.folder = Path(self.tmp.name)

    def master_header(self, specs, *args):
        return subprocess.run([sys.executable, str(self.tools / "suf2_master_keys_header.py"),
                               "--output", str(self.folder / "keys.h"), *args, *specs],
                              capture_output=True, text=True)

    def signing_header(self, specs):
        return subprocess.run([sys.executable, str(self.tools / "suf2_keys_header.py"),
                               "--output", str(self.folder / "signing.h"), *specs],
                              capture_output=True, text=True)

    def write_key(self, path, key, test_only, prefix=b"SUF2KMR1"):
        import base64
        payload = prefix + bytes([int(test_only)]) + key
        path.write_text("-----BEGIN SUF2 AES-256 MASTER KEY-----\n" + base64.b64encode(payload).decode()
                        + "\n-----END SUF2 AES-256 MASTER KEY-----\n")

    def test_master_header_uses_numeric_ids_and_private_permissions(self):
        key = self.folder / "k.pem"
        self.write_key(key, os.urandom(32), False)
        self.assertEqual(self.master_header([f"5:{key}"]).returncode, 0)
        text = (self.folder / "keys.h").read_text()
        self.assertIn("{5u,", text)
        self.assertEqual((self.folder / "keys.h").stat().st_mode & 0o777, 0o600)
        for bad in (str(key), f"0:{key}", f"4294967296:{key}"):
            self.assertNotEqual(self.master_header([bad]).returncode, 0, bad)

    def test_master_header_rejects_invalid_duplicate_and_production_test_keys(self):
        secret = os.urandom(32)
        key = self.folder / "k.pem"
        self.write_key(key, secret, True)
        self.assertNotEqual(self.master_header([f"1:{key}"], "--production").returncode, 0)
        self.write_key(key, secret, False)
        self.assertEqual(self.master_header([f"1:{key}"], "--production").returncode, 0)
        self.assertNotEqual(self.master_header([f"1:{key}"], "--production", "--forbid-dir",
                                               str(self.folder)).returncode, 0)
        other = self.folder / "o.pem"
        self.write_key(other, os.urandom(32), False)
        self.assertNotEqual(self.master_header([f"1:{key}", f"1:{other}"]).returncode, 0)
        self.assertNotEqual(self.master_header([f"1:{key}", f"2:{key}"]).returncode, 0)
        for payload in ((bytes(32), False, b"SUF2KMR1"), (secret, False, b"SUF2KMR0"), (secret[:-1], False, b"SUF2KMR1")):
            self.write_key(key, payload[0], payload[1], payload[2])
            self.assertNotEqual(self.master_header([f"1:{key}"]).returncode, 0)

    def test_signing_header_uses_numeric_ids(self):
        public = ROOT / "secret" / "signing-public.pem"
        self.assertEqual(self.signing_header([f"3:{public}"]).returncode, 0)
        self.assertIn("{ 3u,", (self.folder / "signing.h").read_text())
        for bad in (str(public), f"0:{public}", f"1:{public}:x"):
            self.assertNotEqual(self.signing_header([bad]).returncode, 0, bad)
        self.assertNotEqual(self.signing_header([f"1:{public}", f"1:{public}"]).returncode, 0)


if __name__ == "__main__":
    if not HARNESS:
        sys.exit("usage: test_suf2_core.py PATH_TO_suf2_harness")
    unittest.main()
