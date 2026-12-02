# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
import unittest

from suf2.validation import text_field, uint


class ValidationTests(unittest.TestCase):
    def test_uint_bounds_type_and_nonzero(self):
        self.assertEqual(uint(0xFFFFFFFF, 32, "x"), 0xFFFFFFFF)
        for value, nonzero in ((1 << 32, False), (-1, False), (0, True), (True, False), ("1", False)):
            with self.subTest(value=value), self.assertRaises(ValueError):
                uint(value, 32, "x", nonzero=nonzero)

    def test_text_field_pads_and_rejects_non_printable_or_long_text(self):
        self.assertEqual(text_field("ab", 4, "x"), b"ab\0\0")
        for value, terminated in (("abcde", False), ("abcd", True), ("a\n", False), ("é", False)):
            with self.subTest(value=value), self.assertRaises(ValueError):
                text_field(value, 4, "x", terminated=terminated)


if __name__ == "__main__":
    unittest.main()
