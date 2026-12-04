# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
import base64
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec


ROOT = Path(__file__).resolve().parents[2]


class ToolScripts(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.bin = self.directory / "bin"
        self.bin.mkdir()
        self.log = self.directory / "calls.jsonl"
        self.environment = dict(os.environ, PATH=str(self.bin) + os.pathsep + os.environ["PATH"],
                                TOOL_CALLS=str(self.log))

    def run_script(self, path, *arguments, environment=None):
        return subprocess.run(
            [sys.executable if path.suffix == ".py" else "bash", str(path), *arguments], cwd=self.directory,
            env=self.environment if environment is None else environment,
            capture_output=True, text=True, timeout=15)

    def fake_tools(self, *names):
        for name in names:
            path = self.bin / name
            path.write_text(f"#!{sys.executable}\n" + """
import json
import os
from pathlib import Path
import sys

name = Path(sys.argv[0]).name
with open(os.environ["TOOL_CALLS"], "a") as output:
    output.write(json.dumps([name, *sys.argv[1:]]) + "\\n")
if name == "dotnet" and sys.argv[1:2] == ["build"]:
    sys.exit(int(os.environ.get("BUILD_EXIT", "0")))
""")
            path.chmod(0o755)

    def calls(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def copy_script(self, relative):
        target = self.directory / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / relative, target)
        return target

    def test_dotnet_launcher_builds_before_running_even_with_an_existing_dll(self):
        script = self.copy_script("tools/host/run_dotnet.sh")
        dll = self.directory / "host/dotnet/src/Suf2.App/bin/Release/net10.0/suf2.dll"
        dll.parent.mkdir(parents=True)
        dll.write_bytes(b"existing build")
        self.fake_tools("dotnet")
        for build_exit in (0, 7):
            with self.subTest(build_exit=build_exit):
                self.log.unlink(missing_ok=True)
                environment = dict(self.environment, BUILD_EXIT=str(build_exit))
                result = self.run_script(script, "--help", environment=environment)
                self.assertEqual(result.returncode, build_exit, result.stderr)
                calls = self.calls()
                self.assertEqual(calls[0][:2], ["dotnet", "build"])
                if build_exit:
                    self.assertEqual(len(calls), 1)
                else:
                    self.assertEqual(calls[1], ["dotnet", str(dll), "--help"])

    def test_firmware_options_report_missing_values_before_doing_work(self):
        for script, options in (
                ("build.sh", ("--key",)),
                ("flash.sh", ("--method", "--port", "--app", "--app-only", "--timeout"))):
            for option in options:
                for tail in ((), ("--dry-run",)):
                    with self.subTest(script=script, option=option, tail=tail):
                        result = self.run_script(ROOT / "tools/firmware" / script, option, *tail)
                        self.assertEqual(result.returncode, 2)
                        self.assertIn(option + " requires", result.stderr)
                        self.assertNotIn("unbound variable", result.stderr)
                        self.assertEqual(result.stdout, "")

    def test_flash_timeout_rejects_invalid_values_without_writing(self):
        package = self.directory / "app.suf2"
        package.write_bytes(b"dry-run only")
        for timeout in ("-1", "08", "1+1", "999999999999999999999999", "4611686018427387904"):
            with self.subTest(timeout=timeout):
                result = self.run_script(
                    ROOT / "tools/firmware/flash.sh", "--app-only", str(package),
                    "--timeout", timeout, "--dry-run")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("--timeout", result.stderr)
                self.assertEqual(result.stdout, "")
        for timeout in ("0", "30"):
            with self.subTest(timeout=timeout):
                result = self.run_script(
                    ROOT / "tools/firmware/flash.sh", "--app-only", str(package),
                    "--timeout", timeout, "--dry-run")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("+ cp ", result.stdout)
                self.assertEqual(package.read_bytes(), b"dry-run only")

    def test_esp_idf_setup_restores_nounset_on_success_and_failure(self):
        sdk = self.directory / "sdk"
        sdk.mkdir()
        self.fake_tools("xtensa-esp32s3-elf-gcc", "idf.py")
        environment = dict(self.environment, IDF_PATH=str(sdk))
        helper = ROOT / "tools/firmware/lib/esp_idf_env.sh"
        for nounset in (False, True):
            for export_status in (0, 1):
                with self.subTest(nounset=nounset, export_status=export_status):
                    (sdk / "export.sh").write_text(f"return {export_status}\n")
                    command = f'''
source "{helper}"
set {"-u" if nounset else "+u"}
if suf2_esp32_environment "{self.directory}"; then result=0; else result=$?; fi
printf '%s:%s\\n' "$result" "$-"
'''
                    result = subprocess.run(
                        ["bash", "-c", command], cwd=self.directory, env=environment,
                        capture_output=True, text=True, timeout=15)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    status, flags = result.stdout.strip().split(":")
                    self.assertEqual(int(status), export_status)
                    self.assertEqual("u" in flags, nounset)
                    if export_status:
                        self.assertIn("ESP-IDF environment setup failed", result.stderr)

    def test_key_header_rejects_duplicate_ids_for_distinct_keys(self):
        script = ROOT / "firmware/boards/cmake/suf2_keys_header.py"
        signing_paths = [self.directory / "signing-a.pem", self.directory / "signing-b.pem"]
        for path in signing_paths:
            public_key = ec.generate_private_key(ec.SECP256R1()).public_key()
            path.write_bytes(public_key.public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo))

        master_paths = [self.directory / "master-a.pem", self.directory / "master-b.pem"]
        for path, key_byte in zip(master_paths, (0x41, 0x42), strict=True):
            payload = b"SUF2KMR1\x01" + bytes([key_byte]) * 32
            encoded = base64.b64encode(payload).decode("ascii")
            path.write_text(
                "-----BEGIN SUF2 AES-256 MASTER KEY-----\n"
                f"{encoded}\n"
                "-----END SUF2 AES-256 MASTER KEY-----\n")

        for key_type, key_paths in (("signing", signing_paths), ("master", master_paths)):
            with self.subTest(key_type=key_type):
                output = self.directory / f"{key_type}.h"
                result = self.run_script(
                    script, "--key-type", key_type, "--output", str(output),
                    *(f"7:{path}" for path in key_paths))
                self.assertEqual(result.returncode, 2)
                self.assertIn("duplicate key ID 7", result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertFalse(output.exists())

    def test_release_version_rejects_missing_or_extra_arguments(self):
        script = ROOT / "tools/release/release_version.py"
        for arguments in ((), ("v1.2.3", "ignored")):
            with self.subTest(arguments=arguments):
                result = self.run_script(script, *arguments)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("usage:", result.stderr.lower())
                self.assertEqual(result.stdout, "")

    def test_release_version_rules(self):
        script = ROOT / "tools/release/release_version.py"
        for tag in ("v1.2.3", "v10.0.0"):
            result = self.run_script(script, tag)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), tag[1:])
        for tag in ("1.2.3", "v1.2", "v01.2.3", "v1.2.3-rc1", "v1.2.3.4",
                    "v1.2.3\nnot-a-version", "v1.2.3\n", "not-a-version\nv1.2.3"):
            with self.subTest(tag=tag):
                result = self.run_script(script, tag)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main()
