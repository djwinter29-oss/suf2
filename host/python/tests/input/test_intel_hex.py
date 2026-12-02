# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
import unittest

from fixtures import record

from suf2.input.intel_hex import read_intel_hex as intel_hex
from suf2.input.regions import assemble


class IntelHexTests(unittest.TestCase):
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
        self.assertEqual(intel_hex(text.encode()), [(0x08000000, b"c"), (0x0800FFFF, b"ab")])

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
        with self.assertRaisesRegex(ValueError, "1,024 separate data ranges"):
            intel_hex(fragmented)

    def test_hex_compacts_out_of_order_adjacent_records_at_range_limit(self):
        addresses = list(range(0, 16_386, 2)) + list(range(1, 16_386, 2))
        text = "\n".join(
            [record(address, 0, bytes([address & 255])) for address in addresses]
            + [record(0, 1)]
        ).encode()

        self.assertEqual(intel_hex(text), [(0, bytes(address & 255 for address in range(16_386)))])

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
        self.assertEqual(segments, [(0x1000, b"b"), (0x10FFF, b"a")])
        self.assertEqual(assemble(segments, 0x1000), [(0x1000, b"b"), (0x10FFF, b"a")])
        self.assertEqual(assemble(segments, 0x1000, 0x11000, 0xEE),
                         [(0x1000, b"b" + b"\xee" * 65534 + b"a")])
        mixed = "\n".join([
            record(0, 2, b"\x01\x00"), record(0xFFFF, 0, b"ab"),
            record(0, 4, b"\x08\x00"), record(0xFFFF, 0, b"cd"),
            record(0, 2, b"\x02\x00"), record(0xFFFF, 0, b"ef"), record(0, 1)
        ])
        self.assertEqual(intel_hex(mixed.encode()), [
            (0x1000, b"b"), (0x2000, b"f"), (0x10FFF, b"a"),
            (0x11FFF, b"e"), (0x0800FFFF, b"cd")
        ])
        with self.assertRaisesRegex(ValueError, "Overlapping"):
            assemble(segments + [(0x1000, b"b")], 0x1000, 0x11000, 0)

    def test_hex_rejects_32bit_overflow_and_unknown_record(self):
        overflow = record(0, 4, b"\xff\xff") + "\n" + record(0xFFFF, 0, b"ab")
        for text in (overflow, record(0, 6)):
            with self.assertRaises(ValueError):
                intel_hex((text + "\n" + record(0, 1)).encode())



if __name__ == "__main__":
    unittest.main()
