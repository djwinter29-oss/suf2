# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
import unittest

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


if __name__ == "__main__":
    unittest.main()
