# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
import unittest

from suf2.errors import SUF2Error
from suf2.input.regions import Region, assemble, check_regions, normalize


class RegionTests(unittest.TestCase):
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

    def test_unmerged_immutable_regions_are_not_copied(self):
        payload = bytes(1024)
        self.assertIs(normalize([(0x2000, b"x"), (0x1000, payload)])[0][1], payload)

    def test_check_regions_requires_ordered_non_adjacent_byte_regions(self):
        check_regions([Region(0, b"a"), Region(2, b"b")])
        for regions in ([Region(2, b"a"), Region(0, b"b")], [Region(0, b"a"), Region(1, b"b")],
                        [Region(0, bytearray(b"a"))], []):
            with self.subTest(regions=regions), self.assertRaises(ValueError):
                check_regions(regions)

    def test_overlap_out_of_range_and_wrong_base(self):
        for segments, base, end in (
            ([(5, b"ab"), (6, b"c")], 5, None),
            ([(0xFFFFFFFF, b"ab")], 0xFFFFFFFF, None),
            ([(5, b"a")], 4, None),
            ([(5, b"abc")], 5, 7),
        ):
            with self.assertRaises(ValueError):
                assemble(segments, base, end, 0 if end else None)

    def test_direct_range_arguments_reject_booleans(self):
        cases = (
            ([(1, b"x")], True),
            ([(0, b"x")], 0, True, 1),
            ([(0, b"x")], 0, 2, True),
        )
        for arguments in cases:
            with self.subTest(arguments=arguments), self.assertRaises(ValueError):
                assemble(*arguments)

    def test_normalize_rejects_non_bytes_payloads_with_suf2_error(self):
        for payload in ("text", bytearray(b"a"), None):
            with self.subTest(payload=payload), self.assertRaisesRegex(SUF2Error, "byte strings"):
                normalize([(0, payload)])

    def test_normalize_enforces_region_limit(self):
        regions = [(index * 2, b"x") for index in range(1_025)]
        with self.assertRaisesRegex(ValueError, "1,024-region limit"):
            assemble(regions, 0)

if __name__ == "__main__":
    unittest.main()
