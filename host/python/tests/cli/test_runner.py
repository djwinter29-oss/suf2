# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
import io
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from contextlib import nullcontext, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from fixtures import REPO_ROOT, SRC, signing_pem, uf2_fixture

from suf2.cli import main


class RunnerTests(unittest.TestCase):
    def test_interrupted_output_never_leaves_a_partial_package(self):
        for cleanup_fails in (False, True):
            with self.subTest(cleanup_fails=cleanup_fails), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                image, output = root / "image.bin", root / "image.suf2"
                image.write_bytes(b"firmware")
                key = REPO_ROOT / "secret/signing-private.pem"
                args = ["pack", "--input", str(image), "--output", str(output), "--key", str(key),
                        "--product", "test", "--key-id", "1", "--family", "7", "--base", "0x1000"]
                error = io.StringIO()
                cleanup = (patch.object(Path, "unlink", side_effect=OSError("cleanup denied"))
                           if cleanup_fails else nullcontext())
                with patch("suf2.output.publish.os.fsync",
                           side_effect=OSError("simulated full output device")), cleanup, \
                        redirect_stderr(error), redirect_stdout(io.StringIO()):
                    self.assertEqual(main(args), 1)
                self.assertIn("Error:", error.getvalue())
                self.assertFalse(output.exists())
                leftovers = [path.name for path in root.glob(".image.suf2.*.tmp")]
                self.assertEqual(bool(leftovers), cleanup_fails)
                if cleanup_fails:
                    self.assertIn("cannot remove incomplete file", error.getvalue())
                    self.assertIn("cleanup denied", error.getvalue())
                else:
                    with redirect_stdout(io.StringIO()):
                        self.assertEqual(main(args), 0)
                    self.assertGreater(output.stat().st_size, 32)
                    self.assertEqual([path.name for path in root.iterdir() if path.name.endswith(".tmp")], [])

    def test_pack_and_refuse_overwrite_or_invalid_input(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            image = root / "firmware.bin"
            image.write_bytes(b"firmware")
            key = root / "key.pem"
            key.write_bytes(signing_pem())
            output = root / "firmware.suf2"
            command = [sys.executable, "-m", "suf2", "pack", "--input", str(image),
                       "--output", str(output), "--key", str(key), "--product", "test",
                       "--key-id", "1", "--family", "0xe48bff56",
                       "--base", "0x10010000"]
            env = dict(os.environ, PYTHONPATH=str(SRC))
            first = subprocess.run(command, env=env, capture_output=True, text=True)
            self.assertEqual(first.returncode, 0, first.stderr)
            original = output.read_bytes()
            second = subprocess.run(command, env=env, capture_output=True, text=True)
            self.assertNotEqual(second.returncode, 0)
            self.assertEqual(output.read_bytes(), original)
            output.unlink()
            image.write_bytes(b"")
            invalid = subprocess.run(command, env=env, capture_output=True, text=True)
            self.assertNotEqual(invalid.returncode, 0)
            self.assertIn("nonempty", invalid.stderr)
            self.assertFalse(output.exists())
            self.assertNotIn("PRIVATE KEY", invalid.stderr)

    def test_uf2_input_is_packed_and_invalid_uf2_leaves_no_output(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source, output = root / "firmware.uf2", root / "out.suf2"
            key = REPO_ROOT / "secret/signing-private.pem"
            args = ["pack", "--input", str(source), "--output", str(output), "--key", str(key),
                    "--product", "test", "--key-id", "1", "--family", "7", "--base", "0x1000"]
            source.write_bytes(uf2_fixture([(0x1000, b"abcd"), (0x1004, b"efgh")]))
            with redirect_stdout(io.StringIO()) as stdout:
                self.assertEqual(main(args), 0)
            self.assertIn("8 image bytes in 1 region(s)", stdout.getvalue())
            output.unlink()
            source.write_bytes(uf2_fixture([(0x1000, b"abc")]))
            with redirect_stderr(io.StringIO()) as stderr:
                self.assertEqual(main(args), 1)
            self.assertIn("UF2 block 0", stderr.getvalue())
            self.assertFalse(output.exists())

    def test_optional_cli_flag_is_accepted_and_help_is_shown(self):
        for args in (["--cli", "--help"], ["--cli"], ["--help"]):
            out = io.StringIO()
            with self.subTest(args), redirect_stdout(out):
                self.assertEqual(main(args), 0)
            self.assertIn("Usage:", out.getvalue())

    def test_optional_cli_flag_precedes_pack_and_keygen(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "image.bin").write_bytes(b"firmware")
            (root / "key.pem").write_bytes(signing_pem())
            args = ["--cli", "pack", "--input", str(root / "image.bin"),
                    "--output", str(root / "out.suf2"), "--key", str(root / "key.pem"),
                    "--product", "test", "--key-id", "1", "--family", "7", "--base", "0x1000"]
            with redirect_stdout(io.StringIO()):
                self.assertEqual(main(args), 0)
                self.assertEqual(main(["--cli", "keygen", "--output", str(root / "keys")]), 0)
            self.assertTrue((root / "out.suf2").is_file())
            self.assertTrue((root / "keys" / "master-key.pem").is_file())

    def test_io_errors_report_safe_operation_and_reason(self):
        with tempfile.TemporaryDirectory() as folder:
            missing_input = Path(folder) / "missing firmware.bin"
            error = io.StringIO()
            key = REPO_ROOT / "secret/signing-private.pem"
            args = ["pack", "--input", str(missing_input), "--output", str(Path(folder) / "out.suf2"),
                    "--key", str(key), "--product", "test", "--key-id", "1",
                    "--family", "7", "--base", "0x1000"]
            with redirect_stderr(error):
                self.assertEqual(main(args), 1)
            self.assertIn("firmware input: ", error.getvalue())
            self.assertIn(os.strerror(2), error.getvalue())
            self.assertNotIn(str(missing_input), error.getvalue())

    def test_io_errors_keep_messages_without_errno(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            image, output, key = root / "image.bin", root / "out.suf2", root / "key.pem"
            image.write_bytes(b"firmware")
            key.write_bytes(signing_pem())
            args = ["pack", "--input", str(image), "--output", str(output), "--key", str(key),
                    "--product", "test", "--key-id", "1", "--family", "7", "--base", "0x1000"]
            error = io.StringIO()
            with patch("suf2.output.package.publish_exclusive_from",
                       side_effect=OSError("simulated stream write failure")), \
                    redirect_stderr(error), redirect_stdout(io.StringIO()):
                self.assertEqual(main(args), 1)
            self.assertIn("simulated stream write failure", error.getvalue())

    def test_cli_rejects_legacy_options_and_keeps_strict_syntax(self):
        env = dict(os.environ, PYTHONPATH=str(SRC))

        def run(*args):
            return subprocess.run([sys.executable, "-m", "suf2", *args], env=env,
                                  capture_output=True, text=True)

        helped = run("--help")
        self.assertEqual(helped.returncode, 0)
        self.assertTrue(helped.stdout.startswith("SUF2 packer (current profile)"))
        self.assertTrue(helped.stdout.endswith("\n"))
        self.assertFalse(helped.stdout.endswith("\n\n"))
        for args in ([], ["-h"], ["pack", "--help"], ["pack", "-h"], ["--cli"],
                     ["--cli", "--help"], ["--cli", "-h"], ["--cli", "pack", "--help"],
                     ["--cli", "pack", "-h"], ["keygen", "--help"], ["keygen", "-h"],
                     ["--cli", "keygen", "--help"], ["--cli", "keygen", "-h"]):
            with self.subTest(args=args):
                result = run(*args)
                self.assertEqual(result.returncode, 0)
                self.assertEqual(result.stdout, helped.stdout)
                self.assertEqual(result.stderr, "")
        for args in (["pack", "--inp", "x"], ["pack", "--input=x"], ["unpack"],
                     ["pack", "--input", "a", "--input", "b"],
                     ["pack", "--product-id", "00" * 16],
                     ["pack", "--salt", "00" * 16], ["pack", "--nonce", "00" * 12],
                     ["--cli", "--cli", "pack"]):
            result = run(*args)
            self.assertEqual(result.returncode, 1)
            self.assertTrue(result.stderr.startswith("Error: "), result.stderr)
        base = ["pack", "--input", "a.bin", "--output", "b", "--key", "k",
                "--product", "test", "--key-id", "1", "--family", "0", "--base", "0x1000"]
        self.assertIn("--fill requires --end", run(*base, "--fill", "0xff").stderr)
        self.assertIn("Invalid fill value", run(*base, "--end", "0x2000", "--fill", "256").stderr)
        self.assertIn("--end requires --fill", run(*base, "--end", "0x2000").stderr)
        self.assertIn("--end must be greater", run(*base, "--end", "0x1000", "--fill", "0").stderr)

    def test_encrypted_cli_uses_master_bundle_and_leaves_no_output_on_key_error(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "firmware.bin").write_bytes(b"firmware")
            (root / "key.pem").write_bytes(signing_pem())
            master = root / "master.pem"
            fixture = REPO_ROOT / "secret/master-key.pem"
            master.write_bytes(fixture.read_bytes())
            command = [sys.executable, "-m", "suf2", "pack",
                       "--input", str(root / "firmware.bin"), "--output", str(root / "out.suf2"),
                       "--key", str(root / "key.pem"), "--product", "test", "--key-id", "1",
                       "--family", "7", "--base", "0x1000", "--encrypt", "all",
                       "--master-key", str(master), "--master-key-id", "2"]
            env = dict(os.environ, PYTHONPATH=str(SRC))
            result = subprocess.run(command, env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("encryption: all", result.stdout)
            package = (root / "out.suf2").read_bytes()
            self.assertEqual(struct.unpack_from("<2I", package, 36), (11, 2))
            self.assertEqual(struct.unpack_from("<2I", package, 512 + 36), (9, 2))
            (root / "out.suf2").unlink()
            master.write_bytes((REPO_ROOT / "secret/signing-public.pem").read_bytes())
            result = subprocess.run(command, env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)
            self.assertIn("MASTER KEY", result.stderr)
            self.assertFalse((root / "out.suf2").exists())


if __name__ == "__main__":
    unittest.main()
