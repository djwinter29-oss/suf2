# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
import unittest

from fixtures import uf2_block, uf2_fixture

from suf2.input import read
from suf2.input.regions import assemble


class Uf2Tests(unittest.TestCase):
    def test_reads_addressed_blocks_regardless_of_file_order(self):
        data = uf2_block(0x1004, b"cdef", 1, 2) + uf2_block(0x1000, b"abcd", 0, 2)
        self.assertEqual(assemble(read(".UF2", data, 0), 0x1000), [(0x1000, b"abcdcdef")])

    def test_family_flag_is_optional_but_metadata_must_be_consistent(self):
        self.assertEqual(read(".uf2", uf2_fixture([(0, b"abcd")], flags=0, family=4), 0),
                         [(0, b"abcd")])
        data = uf2_block(0, b"abcd", 0, 2) + uf2_block(4, b"efgh", 1, 2, family=1)
        with self.assertRaisesRegex(ValueError, "inconsistent flags"):
            read(".uf2", data, 0)

    def test_rejects_malformed_blocks(self):
        good = uf2_fixture([(0, b"abcd"), (4, b"efgh")])
        cases = {
            "complete 512": good[:-1],
            "invalid magic": b"\0" + good[1:],
            "unsupported flags": uf2_fixture([(0, b"abcd")], flags=0x1),
            "unsupported flags ": uf2_fixture([(0, b"abcd")], flags=0x2000 | 0x4000),
            "block count": uf2_block(0, b"abcd", 0, 2),
            "duplicate block": uf2_block(0, b"abcd", 0, 2) + uf2_block(4, b"abcd", 0, 2),
            "4 to 476": uf2_fixture([(0, b"abc")]),
            "aligned": uf2_fixture([(2, b"abcd")]),
            "overflow": uf2_fixture([(0xFFFFFFFC, b"abcdefgh")]),
            "padding": good[:40] + b"\1" + good[41:],
            "not firmware input": uf2_fixture([(0, b"abcd")], family=0x1E0424ED),
        }
        for message, data in cases.items():
            with self.subTest(message), self.assertRaisesRegex(ValueError, message.strip()):
                read(".uf2", data, 0)

    def test_defects_are_reported_in_a_fixed_order(self):
        padded = bytearray(uf2_block(0, b"abcd", 0, 5))
        padded[40] = 1
        cases = {
            "padding": bytes(padded),
            "inconsistent flags": uf2_block(0, b"abcd", 0, 2) + uf2_block(4, b"efgh", 1, 5, family=1),
            "block count": uf2_block(0, b"abcd", 0, 2) + uf2_block(4, b"efgh", 1, 3),
        }
        for message, data in cases.items():
            with self.subTest(message), self.assertRaisesRegex(ValueError, message):
                read(".uf2", data, 0)

    def test_overlapping_blocks_are_rejected_by_normalization(self):
        with self.assertRaisesRegex(ValueError, "Overlapping"):
            assemble(read(".uf2", uf2_fixture([(0, b"abcdefgh"), (4, b"wxyz")]), 0), 0)


if __name__ == "__main__":
    unittest.main()
