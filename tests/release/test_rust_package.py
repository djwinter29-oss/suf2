# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
import importlib.util
from pathlib import Path
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "tools/release"
spec = importlib.util.spec_from_file_location("stage_rust_crate", TOOLS / "stage_rust_crate.py")
rust = importlib.util.module_from_spec(spec)
with patch.object(sys, "path", [str(TOOLS), *sys.path]):
    spec.loader.exec_module(rust)


class RustPackageTests(unittest.TestCase):
    def test_tag_version_resolves_workspace_without_changing_sources(self):
        workspace = ROOT / "firmware-rs/Cargo.toml"
        original = workspace.read_bytes()
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "suf2"
            self.assertEqual(rust.stage_crate("v1.2.3", output), "1.2.3")
            manifest = tomllib.loads((output / "Cargo.toml").read_text())
            self.assertEqual(manifest["package"]["version"], "1.2.3")
            self.assertEqual(manifest["package"]["rust-version"], "1.82")
            self.assertNotIn("workspace", manifest["lints"])
            self.assertEqual((output / "src/lib.rs").read_bytes(),
                             (ROOT / "firmware-rs/suf2/src/lib.rs").read_bytes())
            self.assertEqual((output / "LICENSE").read_bytes(), (ROOT / "LICENSE").read_bytes())
        self.assertEqual(workspace.read_bytes(), original)

    def test_invalid_tag_and_existing_output_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "suf2"
            for tag in ("1.2.3", "v01.2.3", "v1.2.3-alpha.1"):
                with self.subTest(tag=tag), self.assertRaises(ValueError):
                    rust.stage_crate(tag, output)
                self.assertFalse(output.exists())
            output.mkdir()
            with self.assertRaises(FileExistsError):
                rust.stage_crate("v1.2.3", output)


if __name__ == "__main__":
    unittest.main()
