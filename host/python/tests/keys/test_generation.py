# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
import io
import os
import tempfile
import unittest
from contextlib import nullcontext, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from suf2.cli import main


class KeyGeneratorTests(unittest.TestCase):
    def test_keygen_cleans_partial_output_and_reports_cleanup_failures(self):
        for cleanup_fails in (False, True):
            with self.subTest(cleanup_fails=cleanup_fails), tempfile.TemporaryDirectory() as folder:
                root = Path(folder) / "keys"
                real_open = os.open

                def failing_open(path, flags, mode=0o777, **kwargs):
                    if Path(path).name == "signing-public.pem":
                        raise OSError("simulated key creation failure")
                    return real_open(path, flags, mode, **kwargs)

                cleanup = (patch.object(Path, "unlink", side_effect=OSError("cleanup denied"))
                           if cleanup_fails else nullcontext())
                error = io.StringIO()
                with patch("suf2.keys.generation.os.open", side_effect=failing_open), cleanup, \
                        redirect_stderr(error), redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(main(["keygen", "--output", str(root)]), 1)
                self.assertEqual(output.getvalue(), "")
                self.assertIn("Error:", error.getvalue())
                self.assertNotIn("BEGIN PRIVATE KEY", error.getvalue())
                self.assertEqual({path.name for path in root.iterdir()},
                                 {"signing-private.pem"} if cleanup_fails else set())
                if cleanup_fails:
                    self.assertIn("cannot remove incomplete file", error.getvalue())
                    self.assertIn("cleanup denied", error.getvalue())
                else:
                    with redirect_stdout(io.StringIO()):
                        self.assertEqual(main(["keygen", "--output", str(root)]), 0)

    @unittest.skipUnless(os.name == "posix", "POSIX permission bits")
    def test_keys_are_private_and_a_shared_directory_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "keys"
            with redirect_stdout(io.StringIO()):
                self.assertEqual(main(["keygen", "--output", str(root)]), 0)
            self.assertEqual({path.stat().st_mode & 0o777 for path in root.iterdir()}, {0o600})
            shared = Path(folder) / "shared"
            shared.mkdir()
            shared.chmod(0o755)
            with redirect_stderr(io.StringIO()) as error, redirect_stdout(io.StringIO()):
                self.assertEqual(main(["keygen", "--output", str(shared)]), 1)
            self.assertIn("group or other", error.getvalue())
            self.assertEqual(list(shared.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
