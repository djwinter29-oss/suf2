# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
import errno
import os
import tempfile
import unittest
from pathlib import Path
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

    def test_refuses_publication_when_hard_links_are_unavailable(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "out.suf2"
            with patch("suf2.output.publish.os.link", side_effect=OSError(errno.EPERM, "no links")):
                with self.assertRaisesRegex(OSError, "hard links are required"):
                    publish_exclusive(target, b"package")
            self.assertFalse(target.exists())
            self.assertEqual(list(Path(folder).iterdir()), [])

    @unittest.skipUnless(os.name == "posix", "POSIX permission bits")
    def test_uses_private_permissions_without_changing_the_process_umask(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "out.suf2"
            with patch("suf2.output.publish.os.umask",
                       side_effect=AssertionError("publisher must not change process umask")):
                publish_exclusive(target, b"package")
            self.assertEqual(target.stat().st_mode & 0o777, 0o600)

    @unittest.skipUnless(os.name == "posix", "directory sync is POSIX-only")
    def test_syncs_the_directory_after_publishing(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "out.suf2"
            with patch("suf2.output.publish.os.fsync", wraps=os.fsync) as fsync:
                publish_exclusive(target, b"package")
            self.assertEqual(fsync.call_count, 2)

    @unittest.skipUnless(os.name == "posix", "directory sync is POSIX-only")
    def test_reports_when_directory_sync_fails_after_publication(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "out.suf2"
            with patch("suf2.output.publish.os.fsync",
                       side_effect=[None, OSError(errno.EIO, "directory sync failed")]):
                with self.assertRaisesRegex(OSError, "Output was published"):
                    publish_exclusive(target, b"package")
            self.assertEqual(target.read_bytes(), b"package")
            self.assertEqual([path.name for path in Path(folder).iterdir()], ["out.suf2"])


if __name__ == "__main__":
    unittest.main()
