# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
import unittest
from unittest.mock import patch

from suf2.input.detect import read


class DetectTests(unittest.TestCase):
    def test_bin_uses_the_base_address_and_ignores_case(self):
        self.assertEqual(read(".BIN", b"abcd", 0x1000), [(0x1000, b"abcd")])

    def test_empty_bin_has_no_segments(self):
        self.assertEqual(read(".bin", b"", 0x1000), [])

    def test_unknown_extension_is_rejected(self):
        for extension in (".txt", "", ".bin.bak"):
            with self.subTest(extension), self.assertRaisesRegex(ValueError, "must be a .bin"):
                read(extension, b"x", 0)

    def test_read_enforces_the_format_input_size_limit(self):
        limits = {
            ".bin": (3, "Input file exceeds the 16 MiB limit."),
            ".hex": (3, "Intel HEX input file exceeds 64 MiB."),
            ".elf": (3, "ELF input file exceeds 64 MiB."),
            ".uf2": (3, "UF2 input exceeds the 32 MiB limit."),
        }
        with patch("suf2.input.detect._INPUT_LIMITS", limits):
            for extension, (_, error) in limits.items():
                with self.subTest(extension=extension), self.assertRaisesRegex(ValueError, error):
                    read(extension, b"four", 0)


if __name__ == "__main__":
    unittest.main()
