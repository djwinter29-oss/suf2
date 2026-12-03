# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
import hashlib
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from fixtures import signing_pem

from suf2.output import pack, pack_to
from suf2.output.manifest import P256_ORDER


class PackerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = ec.generate_private_key(ec.SECP256R1())
        cls.pem = signing_pem(cls.key)

    def decode(self, package, master_key=None):
        self.assertEqual(len(package) % 512, 0)
        manifest = bytearray()
        image = []
        for number in range(len(package) // 512):
            block = package[number * 512:(number + 1) * 512]
            magic, second, outer, address, payload, index, count, family = struct.unpack_from("<8I", block)
            self.assertEqual((magic, second, outer), (0x32465553, 0x9E5D5157, 0x2001))
            self.assertEqual((index, count), (number, len(package) // 512))
            useful, flags, key_id = struct.unpack_from("<3I", block, 32)
            self.assertIn(flags, (8, 9, 10, 11))
            self.assertTrue(1 <= useful <= 432)
            self.assertEqual(payload, (44 + useful + 3) // 4 * 4)
            self.assertEqual(block[76 + useful:508], bytes(432 - useful))
            self.assertEqual(struct.unpack_from("<I", block, 508)[0], 0x0AB16F30)
            content = block[76:76 + useful]
            if flags & 1:
                self.assertNotEqual(key_id, 0)
                salt = block[44:60]
                key = HKDF(hashes.SHA256(), 32, salt, b"SUF2-PACKAGE-AEAD-v1").derive(master_key)
                aad = b"SUF2-PACKAGE-BLOCK-AEAD\0" + struct.pack(
                    "<7I", family, flags, key_id, count, number, address, useful) + salt
                content = AESGCM(key).decrypt(struct.pack("<I", number) + bytes(8),
                                             content + block[60:76], aad)
            else:
                self.assertEqual(block[40:76], bytes(36))
            if flags & 2:
                self.assertEqual(address, len(manifest))
                manifest.extend(content)
            else:
                image.append((address, content))
        return bytes(manifest), image

    def verify_signature(self, manifest):
        r = int.from_bytes(manifest[-64:-32], "big")
        s = int.from_bytes(manifest[-32:], "big")
        self.assertTrue(1 <= r < P256_ORDER and 1 <= s <= P256_ORDER // 2)
        self.key.public_key().verify(utils.encode_dss_signature(r, s),
                                     b"SUF2-REGION-MANIFEST\0" + manifest[:-64],
                                     ec.ECDSA(hashes.SHA256()))

    def test_current_manifest_signs_metadata_family_and_exact_region(self):
        image = bytes(range(256)) + b"short"
        with patch("suf2.output.encoder.os.urandom",
                   side_effect=AssertionError("plaintext needs no salt")):
            package = pack([(0x10010000, image)], "Product Name", self.pem,
                           key_id=0xFFFFFFFF, family=0xE48BFF56, security_version=0xFFFFFFFF,
                           timestamp=0xFFFFFFFFFFFFFFFF, creator="123456789012345")
        self.assertEqual(len(package), 1536)
        manifest, chunks = self.decode(package)
        self.assertEqual(manifest[:16], b"SUF2Product Name")
        self.assertEqual(struct.unpack_from("<IIQ", manifest, 16),
                         (0xFFFFFFFF, 1, 0xFFFFFFFFFFFFFFFF))
        self.assertEqual(manifest[32:48], b"123456789012345\0")
        self.assertEqual(struct.unpack_from("<4I", manifest, 48),
                         (0xFFFFFFFF, 0xE48BFF56, 0x10010000, len(image)))
        self.assertEqual(manifest[64:96], hashlib.sha256(image).digest())
        self.assertEqual(chunks, [(0x10010000, image[:256]), (0x10010100, b"short")])
        self.verify_signature(manifest)
        for offset in (4, 16, 24, 32, 48, 52, 56, 60, 64):
            changed = bytearray(manifest)
            changed[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(InvalidSignature):
                self.verify_signature(changed)

    def test_pack_to_streams_and_publishes_a_valid_package_without_overwrite(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "firmware.suf2"
            regions = [(0x10010000, b"firmware")]
            pack_to(path, regions, "Product", self.pem, key_id=1, family=7)
            manifest, chunks = self.decode(path.read_bytes())
            self.verify_signature(manifest)
            self.assertEqual(chunks, regions)
            original = path.read_bytes()
            with self.assertRaises(FileExistsError):
                pack_to(path, regions, "Product", self.pem, key_id=1, family=7)
            self.assertEqual(path.read_bytes(), original)

    def test_sparse_regions_and_fragmented_manifest_preserve_all_addresses(self):
        regions = [(0x1000 + index * 0x1000, bytes([index]) * 257) for index in range(8)]
        package = pack(regions, "", self.pem, key_id=1, family=0)
        manifest, chunks = self.decode(package)
        self.assertEqual(len(manifest), 440)
        self.assertEqual(struct.unpack_from("<I", package, 512 + 12)[0], 432)
        self.assertEqual(manifest[4:16], bytes(12))
        self.assertEqual(manifest[24:48], bytes(24))
        for index, (address, content) in enumerate(regions):
            start = 56 + 40 * index
            self.assertEqual(struct.unpack_from("<II", manifest, start), (address, len(content)))
            self.assertEqual(manifest[start + 8:start + 40], hashlib.sha256(content).digest())
            self.assertEqual(chunks[index * 2:index * 2 + 2],
                             [(address, content[:256]), (address + 256, content[256:])])
        self.verify_signature(manifest)

    def test_encryption_modes_and_fresh_runs_use_global_indices_and_one_salt(self):
        master = bytes(range(32))
        regions = [(0xFFFFFFFF, b"x")]
        for mode, flags in (("firmware", (10, 9)), ("all", (11, 9))):
            with self.subTest(mode=mode), patch("suf2.output.encoder.os.urandom",
                                              side_effect=[bytes(16), b"\1" * 16]) as random:
                packages = [pack(regions, "test", self.pem, key_id=1, family=7, encrypt=mode,
                                 master_key=master, master_key_id=0xFFFFFFFF) for _ in range(2)]
                self.assertEqual(random.call_args_list, [unittest.mock.call(16)] * 2)
                for package in packages:
                    manifest, chunks = self.decode(package, master)
                    self.verify_signature(manifest)
                    self.assertEqual(chunks, regions)
                    self.assertEqual(tuple(struct.unpack_from("<I", package, offset + 36)[0]
                                           for offset in (0, 512)), flags)
                    self.assertEqual(struct.unpack_from("<I", package, 512 + 40)[0], 0xFFFFFFFF)
                self.assertEqual(packages[0][512 + 44:512 + 60], bytes(16))
                self.assertEqual(packages[1][512 + 44:512 + 60], b"\1" * 16)
                self.assertNotEqual(packages[0][512 + 60:512 + 77], packages[1][512 + 60:512 + 77])

    def test_rejects_noncanonical_metadata_and_encryption_options(self):
        for options in ({"product": "a" * 13}, {"product": "a\0"}, {"product": "\u00e9"},
                        {"creator": "a" * 16}, {"creator": "\n"}, {"key_id": 0},
                        {"key_id": 1 << 32}, {"family": -1}, {"family": 1 << 32},
                        {"security_version": 1 << 32}, {"timestamp": 1 << 64},
                        {"encrypt": "invalid"}, {"encrypt": "all"},
                        {"master_key": bytes(range(32))},
                        {"encrypt": "all", "master_key": bytes(32), "master_key_id": 1},
                        {"encrypt": "all", "master_key": bytes(range(32)), "master_key_id": 0}):
            arguments = {"product": "test", "key_id": 1, "family": 7, **options}
            with self.subTest(options=tuple(options)), self.assertRaises(ValueError):
                pack([(0, b"x")], pem=self.pem, **arguments)

    def test_rejects_wrong_curve_and_invalid_parameters(self):
        other = signing_pem(curve=ec.SECP384R1)
        for regions, pem in (
            ([(0, b"x")], other),
            ([], self.pem),
            ([(0xFFFFFFFF, b"xx")], self.pem),
            ([(0, b"x"), (0, b"x")], self.pem),
            ([(0, b"x")], b"bad"),
        ):
            with self.assertRaises(ValueError):
                pack(regions, "test", pem, key_id=1, family=0)


if __name__ == "__main__":
    unittest.main()
