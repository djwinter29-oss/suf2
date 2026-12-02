# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
from pathlib import Path
import tempfile
import unittest

from suf2.input.loader import load
from suf2.limits import MAX_IMAGE_SIZE, MAX_UF2_FILE_SIZE


class LoaderTests(unittest.TestCase):
    def test_input_file_limits_depend_on_format(self):
        with tempfile.TemporaryDirectory() as folder:
            for name, size in (("big.bin", MAX_IMAGE_SIZE + 1), ("big.uf2", MAX_UF2_FILE_SIZE + 1)):
                path = Path(folder) / name
                path.write_bytes(bytes(size))
                with self.subTest(name), self.assertRaisesRegex(ValueError, "exceeds the"):
                    load(path, 0)

    def test_unknown_extension_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "image.txt"
            path.write_bytes(b"x")
            with self.assertRaisesRegex(ValueError, "must be a .bin"):
                load(path, 0)


if __name__ == "__main__":
    unittest.main()
