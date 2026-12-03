# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from suf2.keys.cleanup import remove_incomplete


class RemoveIncompleteTests(unittest.TestCase):
    def test_removes_files_and_ignores_missing_ones(self):
        with tempfile.TemporaryDirectory() as folder:
            present = Path(folder) / "a"
            present.write_bytes(b"x")
            remove_incomplete([present, Path(folder) / "missing"])
            self.assertFalse(present.exists())

    def test_reports_every_leftover_and_keeps_the_original_cause(self):
        cause = OSError(28, "No space left on device")
        with patch.object(Path, "unlink", side_effect=PermissionError("denied")):
            with self.assertRaises(OSError) as raised:
                remove_incomplete([Path("a"), Path("b")], cause)
        error = raised.exception
        self.assertEqual(error.errno, 28)
        self.assertIs(error.__cause__, cause)
        self.assertTrue(error.strerror.startswith("No space left on device; "))
        self.assertIn("incomplete file 'a'", error.strerror)
        self.assertIn("incomplete file 'b'", error.strerror)


if __name__ == "__main__":
    unittest.main()
