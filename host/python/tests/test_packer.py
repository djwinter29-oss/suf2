import hashlib
import struct
import unittest
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from suf2.input.elf import elf
from suf2.input.intel_hex import intel_hex
from suf2.output import encode_suf2
from suf2.input.image import assemble
from suf2.output.manifest import ORDER
from suf2.output.packer import pack


def record(address, kind, payload=b""):
    value = bytes([len(payload)]) + address.to_bytes(2, "big") + bytes([kind]) + payload
    return ":" + (value + bytes([-sum(value) % 256])).hex()


def elf_fixture(payload=b"firmware", address=0x10010000, wide=False, segments=None):
    segments = [(address, payload)] if segments is None else segments
    size, phsize = (64, 56) if wide else (52, 32)
    header = bytearray(size)
    header[:7] = b"\x7fELF" + bytes([2 if wide else 1, 1, 1])
    struct.pack_into("<HHI", header, 16, 2, 40, 1)
    if wide:
        struct.pack_into("<Q", header, 32, size)
        struct.pack_into("<HHH", header, 52, size, phsize, len(segments))
    else:
        struct.pack_into("<I", header, 28, size)
        struct.pack_into("<HHH", header, 40, size, phsize, len(segments))
    headers, contents = bytearray(), bytearray()
    offset = size + phsize * len(segments)
    for physical, content in segments:
        if wide:
            headers += struct.pack("<II6Q", 1, 5, offset, physical + 0x10000, physical,
                                   len(content), len(content) + 8, 4)
        else:
            headers += struct.pack("<8I", 1, offset, physical + 0x10000, physical,
                                   len(content), len(content) + 8, 5, 4)
        contents += content
        offset += len(content)
    return bytes(header + headers + contents)


class ImageTests(unittest.TestCase):
    def test_hex_extended_address_and_checksum(self):
        text = "\n".join([record(0, 4, b"\x10\x01"), record(0, 0, b"abc"), record(0, 1)])
        self.assertEqual(assemble(intel_hex(text.encode()), 0x10010000), [(0x10010000, b"abc")])
        with self.assertRaisesRegex(ValueError, "checksum"):
            intel_hex((text[:-2] + "01").encode())

    def test_hex_requires_eof_and_rejects_trailing_records(self):
        with self.assertRaisesRegex(ValueError, "missing"):
            intel_hex(record(0, 0, b"x").encode())
        with self.assertRaisesRegex(ValueError, "follows"):
            intel_hex((record(0, 1) + "\n" + record(0, 0, b"x")).encode())

    def test_hex_linear_records_carry_across_64k_without_changing_the_base(self):
        for prefix, base in (("", 0xFFFF), (record(0, 4, b"\x08\x00") + "\n", 0x0800FFFF)):
            text = prefix + record(0xFFFF, 0, b"ab") + "\n" + record(0, 1)
            self.assertEqual(assemble(intel_hex(text.encode()), base), [(base, b"ab")])
        text = "\n".join([
            record(0, 4, b"\x08\x00"), record(0xFFFF, 0, b"ab"),
            record(0, 0, b"c"), record(0, 1)
        ])
        self.assertEqual(intel_hex(text.encode()), [(0x0800FFFF, b"ab"), (0x08000000, b"c")])

    def test_hex_coalesces_adjacent_records_and_bounds_fragmentation(self):
        count = 16_385
        contiguous = "\n".join(
            [record(address, 0, bytes([address & 255])) for address in range(count)]
            + [record(0, 1)]
        ).encode()
        segments = intel_hex(contiguous)
        self.assertEqual(segments, [(0, bytes(address & 255 for address in range(count)))])

        fragmented = "\n".join(
            [record(index * 2, 0, bytes([index & 255])) for index in range(count)]
            + [record(0, 1)]
        ).encode()
        with self.assertRaisesRegex(ValueError, "16,384 separate data ranges"):
            intel_hex(fragmented)

    def test_hex_allows_distinct_entry_point_records_and_rejects_duplicates(self):
        text = "\n".join([
            record(0, 3, bytes(4)), record(0, 5, bytes(4)),
            record(0, 0, b"x"), record(0, 1)
        ])
        self.assertEqual(intel_hex(text.encode()), [(0, b"x")])
        for kind in (3, 5):
            duplicate = "\n".join([
                record(0, kind, bytes(4)), record(0, kind, bytes(4)), record(0, 1)
            ])
            with self.subTest(kind=kind), self.assertRaisesRegex(
                ValueError, f"Duplicate Intel HEX type {kind}"
            ):
                intel_hex(duplicate.encode())

    def test_hex_segment_records_wrap_offsets_and_address_modes_can_switch(self):
        text = "\n".join([record(0, 2, b"\x01\x00"), record(0xFFFF, 0, b"ab"), record(0, 1)])
        segments = intel_hex(text.encode())
        self.assertEqual(segments, [(0x10FFF, b"a"), (0x1000, b"b")])
        self.assertEqual(assemble(segments, 0x1000), [(0x1000, b"b"), (0x10FFF, b"a")])
        self.assertEqual(assemble(segments, 0x1000, 0x11000, 0xEE),
                         [(0x1000, b"b" + b"\xee" * 65534 + b"a")])
        mixed = "\n".join([
            record(0, 2, b"\x01\x00"), record(0xFFFF, 0, b"ab"),
            record(0, 4, b"\x08\x00"), record(0xFFFF, 0, b"cd"),
            record(0, 2, b"\x02\x00"), record(0xFFFF, 0, b"ef"), record(0, 1)
        ])
        self.assertEqual(intel_hex(mixed.encode()), [
            (0x10FFF, b"a"), (0x1000, b"b"), (0x0800FFFF, b"cd"), (0x11FFF, b"e"), (0x2000, b"f")
        ])
        with self.assertRaisesRegex(ValueError, "Overlapping"):
            assemble(segments + [(0x1000, b"b")], 0x1000, 0x11000, 0)

    def test_hex_rejects_32bit_overflow_and_unknown_record(self):
        overflow = record(0, 4, b"\xff\xff") + "\n" + record(0xFFFF, 0, b"ab")
        for text in (overflow, record(0, 6)):
            with self.assertRaises(ValueError):
                intel_hex((text + "\n" + record(0, 1)).encode())

    def test_elf_32_and_64_excludes_bss(self):
        for wide in (False, True):
            self.assertEqual(assemble(elf(elf_fixture(wide=wide)), 0x10010000),
                             [(0x10010000, b"firmware")])

    def test_sparse_elf_keeps_physical_addresses_without_including_bss_gaps(self):
        segments = [(0x1000, b"ab"), (0x1004, b"cd")]
        for wide in (False, True):
            with self.subTest(wide=wide):
                self.assertEqual(assemble(elf(elf_fixture(wide=wide, segments=segments)), 0x1000),
                                 segments)

    def test_elf_rejects_truncation_and_nonexecutable(self):
        with self.assertRaisesRegex(ValueError, "segment"):
            elf(elf_fixture()[:-1])
        value = bytearray(elf_fixture())
        struct.pack_into("<H", value, 16, 3)
        with self.assertRaisesRegex(ValueError, "executable"):
            elf(value)

    def test_sparse_is_preserved_and_filling_requires_explicit_range_and_byte(self):
        segments = [(0x1000, b"ab"), (0x1004, b"c")]
        self.assertEqual(assemble(segments, 0x1000), segments)
        self.assertEqual(assemble(segments, 0x1000, 0x1006, 255),
                         [(0x1000, b"ab\xff\xffc\xff")])
        with self.assertRaisesRegex(ValueError, "both"):
            assemble(segments, 0x1000, 0x1006)

    def test_adjacent_segments_merge_without_allocating_sparse_address_span(self):
        self.assertEqual(assemble([(0xFFFFFFFF, b"z"), (1, b"b"), (0, b"a")], 0),
                         [(0, b"ab"), (0xFFFFFFFF, b"z")])
        with self.assertRaisesRegex(ValueError, "16 MiB"):
            assemble([(0, b"a"), (0xFFFFFFFF, b"z")], 0, 0x100000000, 255)
        with self.assertRaisesRegex(ValueError, "16 MiB"):
            assemble([(0, bytes(16 * 1024 * 1024 + 1))], 0)

    def test_overlap_out_of_range_and_wrong_base(self):
        for segments, base, end in (
            ([(5, b"ab"), (6, b"c")], 5, None),
            ([(0xFFFFFFFF, b"ab")], 0xFFFFFFFF, None),
            ([(5, b"a")], 4, None),
            ([(5, b"abc")], 5, 7),
        ):
            with self.assertRaises(ValueError):
                assemble(segments, base, end, 0 if end else None)

    def test_normalize_enforces_region_limit(self):
        regions = [(index * 2, b"x") for index in range(1_025)]
        with self.assertRaisesRegex(ValueError, "1,024-region limit"):
            assemble(regions, 0)


class PackageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = ec.generate_private_key(ec.SECP256R1())
        cls.pem = cls.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption())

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
        self.assertTrue(1 <= r < ORDER and 1 <= s <= ORDER // 2)
        self.key.public_key().verify(utils.encode_dss_signature(r, s),
                                     b"SUF2-REGION-MANIFEST\0" + manifest[:-64],
                                     ec.ECDSA(hashes.SHA256()))

    def test_output_encoder_rejects_invalid_encryption_combinations(self):
        master = bytes(range(32))
        invalid = (
            ("all", None, 1),
            ("none", master, 1),
            ("none", None, 1),
            ("all", master, 0),
            ("all", bytes(32), 1),
            ("unknown", master, 1),
        )
        for encrypt, master_key, master_key_id in invalid:
            with self.subTest(encrypt=encrypt, master_key_id=master_key_id), \
                    self.assertRaises(ValueError):
                encode_suf2(
                    b"manifest", [(0x1000, b"firmware")], family=1,
                    encrypt=encrypt, master_key=master_key, master_key_id=master_key_id,
                )

    def test_current_manifest_signs_metadata_family_and_exact_region(self):
        image = bytes(range(256)) + b"short"
        with patch("suf2.output.suf2.os.urandom",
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
            with self.subTest(mode=mode), patch("suf2.output.suf2.os.urandom",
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
        other = ec.generate_private_key(ec.SECP384R1()).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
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
