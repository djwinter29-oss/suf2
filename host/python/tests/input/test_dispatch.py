# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
import unittest
from unittest.mock import patch

from suf2.input import dispatch
from suf2.input.dispatch import read


class DispatchTests(unittest.TestCase):
    def test_bin_uses_the_base_address_and_ignores_case(self):
        self.assertEqual(read(".BIN", b"abcd", 0x1000), [(0x1000, b"abcd")])

    def test_empty_bin_has_no_segments(self):
        self.assertEqual(read(".bin", b"", 0x1000), [])

    def test_bin_rejects_invalid_base(self):
        for base in (-1, 0x1_0000_0000, True):
            with self.subTest(base=base), self.assertRaisesRegex(ValueError, "Execution base"):
                read(".bin", b"x", base)

    def test_bin_rejects_address_overflow_and_accepts_last_byte(self):
        self.assertEqual(read(".bin", b"x", 0xFFFFFFFF), [(0xFFFFFFFF, b"x")])
        with self.assertRaisesRegex(ValueError, "address range exceeds 32 bits"):
            read(".bin", b"xx", 0xFFFFFFFF)

    def test_unknown_extension_is_rejected(self):
        for extension in (".txt", "", ".bin.bak"):
            with self.subTest(extension), self.assertRaisesRegex(ValueError, "must be a .bin"):
                read(extension, b"x", 0)

    def test_read_enforces_the_format_input_size_limit(self):
        formats = {
            extension: input_format._replace(limit=3)
            for extension, input_format in dispatch._INPUT_FORMATS.items()
        }
        with patch("suf2.input.dispatch._INPUT_FORMATS", formats):
            for extension, input_format in formats.items():
                with self.subTest(extension=extension), self.assertRaisesRegex(
                        ValueError, input_format.limit_error):
                    read(extension, b"four", 0)


if __name__ == "__main__":
    unittest.main()
