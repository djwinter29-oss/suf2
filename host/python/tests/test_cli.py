import os
import base64
from contextlib import contextmanager, nullcontext, redirect_stderr, redirect_stdout
import io
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import struct

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from suf2.arguments import parse
from suf2.cli import main
from suf2.keys import load_master_key


class CliTests(unittest.TestCase):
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
                with patch("suf2.keys.generator.os.open", side_effect=failing_open), cleanup, \
                        redirect_stderr(error), redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(main(["keygen", "--output", str(root)]), 1)
                self.assertEqual(output.getvalue(), "")
                self.assertIn("Error:", error.getvalue())
                self.assertNotIn("BEGIN PRIVATE KEY", error.getvalue())
                self.assertEqual({path.name for path in root.iterdir()},
                                 {"signing-private.pem"} if cleanup_fails else set())
                if cleanup_fails:
                    self.assertIn("Cannot remove incomplete key", error.getvalue())
                    self.assertIn("cleanup denied", error.getvalue())
                else:
                    with redirect_stdout(io.StringIO()):
                        self.assertEqual(main(["keygen", "--output", str(root)]), 0)

    def test_output_failures_remove_only_new_output_and_report_cleanup_errors(self):
        for fault, cleanup_fails in (("write", False), ("close", False), ("write", True)):
            with self.subTest(fault=fault, cleanup_fails=cleanup_fails), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                image, output = root / "image.bin", root / "image.suf2"
                image.write_bytes(b"firmware")
                key = Path(__file__).resolve().parents[3] / "secret/signing-private.pem"
                args = ["pack", "--input", str(image), "--output", str(output), "--key", str(key),
                        "--product", "test", "--key-id", "1", "--family", "7", "--base", "0x1000"]
                real_open = Path.open

                @contextmanager
                def failing_open(path, mode="r", *args, **kwargs):
                    with real_open(path, mode, *args, **kwargs) as stream:
                        if path == output and fault == "write":
                            class PartialWriter:
                                def write(self, data):
                                    stream.write(data[:32])
                                    stream.flush()
                                    raise OSError("simulated full output device")
                            yield PartialWriter()
                        else:
                            yield stream
                    if path == output and fault == "close":
                        raise OSError("simulated output close failure")

                error = io.StringIO()
                cleanup = (patch.object(Path, "unlink", side_effect=OSError("cleanup denied"))
                           if cleanup_fails else nullcontext())
                with patch.object(Path, "open", failing_open), cleanup, \
                        redirect_stderr(error), redirect_stdout(io.StringIO()):
                    self.assertEqual(main(args), 1)
                self.assertIn("Error:", error.getvalue())
                self.assertEqual(output.exists(), cleanup_fails)
                if cleanup_fails:
                    self.assertIn("Cannot remove incomplete output", error.getvalue())
                    self.assertIn("cleanup denied", error.getvalue())
                    self.assertEqual(output.stat().st_size, 32)
                else:
                    with redirect_stdout(io.StringIO()):
                        self.assertEqual(main(args), 0)
                    self.assertGreater(output.stat().st_size, 32)

    def test_pack_and_refuse_overwrite_or_invalid_input(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            image = root / "firmware.bin"
            image.write_bytes(b"firmware")
            key = root / "key.pem"
            key.write_bytes(ec.generate_private_key(ec.SECP256R1()).private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption()))
            output = root / "firmware.suf2"
            command = [sys.executable, "-m", "suf2", "pack", "--input", str(image),
                       "--output", str(output), "--key", str(key), "--product", "test",
                       "--key-id", "1", "--family", "0xe48bff56",
                       "--base", "0x10010000"]
            env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1] / "src"))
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

    def test_io_errors_report_safe_operation_and_reason(self):
        with tempfile.TemporaryDirectory() as folder:
            missing_input = Path(folder) / "missing firmware.bin"
            error = io.StringIO()
            key = Path(__file__).resolve().parents[3] / "secret/signing-private.pem"
            args = ["pack", "--input", str(missing_input), "--output", str(Path(folder) / "out.suf2"),
                    "--key", str(key), "--product", "test", "--key-id", "1",
                    "--family", "7", "--base", "0x1000"]
            with redirect_stderr(error):
                self.assertEqual(main(args), 1)
            self.assertIn("firmware input: ", error.getvalue())
            self.assertIn(os.strerror(2), error.getvalue())
            self.assertNotIn(str(missing_input), error.getvalue())

    def test_cli_rejects_legacy_options_and_keeps_strict_syntax(self):
        env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1] / "src"))

        def run(*args):
            return subprocess.run([sys.executable, "-m", "suf2", *args], env=env,
                                  capture_output=True, text=True)

        helped = run("--help")
        self.assertEqual(helped.returncode, 0)
        self.assertTrue(helped.stdout.startswith("SUF2 packer (current draft profile)"))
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

    def test_metadata_and_encryption_options_are_validated_before_file_access(self):
        base = ["pack", "--input", "missing.bin", "--output", "out", "--key", "missing.pem",
                "--product", "", "--key-id", "1", "--family", "0", "--base", "0"]
        parsed = parse(base + ["--security-version", "0xffffffff", "--timestamp", "0xffffffffffffffff"])
        self.assertEqual((parsed["product"], parsed["security_version"], parsed["timestamp"]),
                         ("", 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF))
        names = base.copy()
        names[names.index("--product") + 1] = "--PRODUCT"
        self.assertEqual(parse(names + ["--creator", "--builder"])["product"], "--PRODUCT")
        for value in ("0" * 5000 + "1", "0x" + "0" * 5000 + "1"):
            numeric = base.copy()
            numeric[numeric.index("--family") + 1] = value
            self.assertEqual(parse(numeric)["family"], 1)
        for value in ("1" * 5000, "0x" + "f" * 5000):
            numeric = base.copy()
            numeric[numeric.index("--family") + 1] = value
            with self.assertRaisesRegex(ValueError, "Invalid family value"):
                parse(numeric)
        for extra in (["--key-id", "0"], ["--key-id", "-1"], ["--key-id", "4294967296"],
                      ["--family", "-1"], ["--family", "4294967296"],
                      ["--product", "too long name"], ["--creator", "a" * 16],
                      ["--security-version", "4294967296"], ["--timestamp", "18446744073709551616"],
                      ["--encrypt", "all"], ["--master-key", "key.pem"],
                      ["--encrypt", "all", "--master-key", "key.pem", "--master-key-id", "0"]):
            replaced = [item for pair in zip(base[1::2], base[2::2])
                        if pair[0] not in extra[::2] for item in pair]
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                parse(["pack", *replaced, *extra])

    def test_encrypted_cli_uses_master_bundle_and_leaves_no_output_on_key_error(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "firmware.bin").write_bytes(b"firmware")
            (root / "key.pem").write_bytes(ec.generate_private_key(ec.SECP256R1()).private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption()))
            master = root / "master.pem"
            fixture = Path(__file__).resolve().parents[3] / "secret/master-key.pem"
            master.write_bytes(fixture.read_bytes())
            command = [sys.executable, "-m", "suf2", "pack",
                       "--input", str(root / "firmware.bin"), "--output", str(root / "out.suf2"),
                       "--key", str(root / "key.pem"), "--product", "test", "--key-id", "1",
                       "--family", "7", "--base", "0x1000", "--encrypt", "all",
                       "--master-key", str(master), "--master-key-id", "2"]
            env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1] / "src"))
            result = subprocess.run(command, env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("encryption: all", result.stdout)
            package = (root / "out.suf2").read_bytes()
            self.assertEqual(struct.unpack_from("<2I", package, 36), (11, 2))
            self.assertEqual(struct.unpack_from("<2I", package, 512 + 36), (9, 2))
            (root / "out.suf2").unlink()
            master.write_bytes((Path(__file__).resolve().parents[3] / "secret/encryption-key.pem").read_bytes())
            result = subprocess.run(command, env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)
            self.assertIn("MASTER KEY", result.stderr)
            self.assertFalse((root / "out.suf2").exists())

    def test_master_bundle_rejects_malformed_legacy_and_zero_keys(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "key.pem"
            for payload in (b"SUF2KMR1" + b"\x02" + bytes(range(32)),
                            b"SUF2KMR1" + b"\0" * 33, b"SUF2KEY1" + b"\0" * 33):
                encoded = base64.b64encode(payload).decode("ascii")
                path.write_text("-----BEGIN SUF2 AES-256 MASTER KEY-----\n" + encoded
                                + "\n-----END SUF2 AES-256 MASTER KEY-----\n")
                with self.assertRaises(ValueError):
                    load_master_key(path)


if __name__ == "__main__":
    unittest.main()
