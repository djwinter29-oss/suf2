# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
import errno
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from suf2.output.publish import publish_exclusive


class PublishTests(unittest.TestCase):
    def test_creates_file_without_leaving_temporary_files(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "out.suf2"
            publish_exclusive(target, b"package")
            self.assertEqual(target.read_bytes(), b"package")
            self.assertEqual([path.name for path in Path(folder).iterdir()], ["out.suf2"])

    def test_never_replaces_an_existing_file(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "out.suf2"
            target.write_bytes(b"old")
            with self.assertRaises(FileExistsError):
                publish_exclusive(target, b"new")
            self.assertEqual(target.read_bytes(), b"old")
            self.assertEqual([path.name for path in Path(folder).iterdir()], ["out.suf2"])

    def test_falls_back_when_the_file_system_has_no_hard_links(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "out.suf2"
            with patch("suf2.output.publish.os.link", side_effect=OSError(errno.EPERM, "no links")):
                publish_exclusive(target, b"package")
            self.assertEqual(target.read_bytes(), b"package")
            self.assertEqual([path.name for path in Path(folder).iterdir()], ["out.suf2"])

    @unittest.skipUnless(os.name == "posix", "POSIX permission bits")
    def test_uses_the_process_umask_for_permissions(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "out.suf2"
            previous = os.umask(0o027)
            try:
                publish_exclusive(target, b"package")
            finally:
                os.umask(previous)
            self.assertEqual(target.stat().st_mode & 0o777, 0o640)

    @unittest.skipUnless(os.name == "posix", "directory sync is POSIX-only")
    def test_syncs_the_directory_after_publishing(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "out.suf2"
            with patch("suf2.output.publish.os.fsync", wraps=os.fsync) as fsync:
                publish_exclusive(target, b"package")
            self.assertEqual(fsync.call_count, 2)


if __name__ == "__main__":
    unittest.main()
