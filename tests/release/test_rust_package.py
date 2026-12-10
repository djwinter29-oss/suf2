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
        readme = ROOT / "firmware-rs/suf2/README.md"
        original_readme = readme.read_bytes()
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
            staged_readme = (output / "README.md").read_text()
            self.assertIn('suf2 = "1.2.3"', staged_readme)
            self.assertIn(
                "https://github.com/djwinter29-oss/suf2/blob/v1.2.3/"
                "firmware-rs/boards/rp2/suf2-boot/src/update/collect.rs",
                staged_readme,
            )
            self.assertIn(
                "https://docs.rs/suf2/1.2.3/suf2/port/crypto/trait.CryptoPort.html",
                staged_readme,
            )
            self.assertIn("https://docs.rs/suf2/1.2.3/suf2/", staged_readme)
            self.assertIn(
                "[update flow below](#what-your-bootloader-still-needs-to-do)",
                staged_readme,
            )
            self.assertNotIn("/blob/main/", staged_readme)
            self.assertNotIn("https://docs.rs/suf2/latest/", staged_readme)
        self.assertEqual(workspace.read_bytes(), original)
        self.assertEqual(readme.read_bytes(), original_readme)

    def test_missing_or_ambiguous_readme_dependency_is_rejected(self):
        source_readme = ROOT / "firmware-rs/suf2/README.md"
        read_text = Path.read_text
        for example in ("# suf2\n", 'suf2 = "0.1.0"\nsuf2 = "0.1.0"\n'):
            with self.subTest(example=example), tempfile.TemporaryDirectory() as directory:
                output = Path(directory) / "suf2"

                def read_fixture(path, *args, **kwargs):
                    return example if path == source_readme else read_text(path, *args, **kwargs)

                with patch.object(Path, "read_text", autospec=True, side_effect=read_fixture):
                    with self.assertRaisesRegex(ValueError, "exactly one suf2 dependency"):
                        rust.stage_crate("v1.2.3", output)
                self.assertFalse(output.exists())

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
