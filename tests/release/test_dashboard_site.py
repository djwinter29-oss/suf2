# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
import importlib.util
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("dashboard_site", ROOT / "host/direct/dashboard_site.py")
site = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(site)


class DashboardStagingTests(unittest.TestCase):
    def test_build_publishes_only_explicitly_listed_assets(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            shutil.copytree(site.SOURCE, source)
            (source / "unexpected.txt").write_text("must not be published")
            output = root / "site"

            with patch.object(site, "SOURCE", source):
                site.build(output, "1.2.3")
                site.verify(output, "1.2.3")

            self.assertFalse((output / "unexpected.txt").exists())
            files = sorted(str(path.relative_to(output)) for path in output.rglob("*") if path.is_file())
            self.assertEqual(files, sorted(site.PUBLIC_FILES + site.GENERATED))

    def test_build_and_verify_reject_symlinked_assets(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            shutil.copytree(site.SOURCE, source)
            target = root / "unexpected.txt"
            target.write_text("must not be published")
            (source / "ui/favicon.svg").unlink()
            (source / "ui/favicon.svg").symlink_to(target)
            output = root / "source-link"

            with patch.object(site, "SOURCE", source):
                with self.assertRaisesRegex(ValueError, "must not be a symlink"):
                    site.build(output, "1.2.3")
            self.assertFalse(output.exists())

            output = root / "output-link"
            site.build(output, "1.2.3")
            (output / "ui/favicon.svg").unlink()
            (output / "ui/favicon.svg").symlink_to(target)
            with self.assertRaisesRegex(SystemExit, "contains symbolic links"):
                site.verify(output, "1.2.3")

    def test_verify_rejects_altered_demo_fixtures_or_extra_code_even_when_matching_source(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            shutil.copytree(site.SOURCE, source)
            demo = source / "ui/demo-key.js"
            original = demo.read_text(encoding="utf-8")
            changes = (
                ("altered-fixture", original.replace("-----BEGIN PRIVATE KEY-----",
                                                    "-----BEGIN EC PRIVATE KEY-----")),
                ("extra-code", original + "export const unexpected = true;\n"),
            )
            for name, content in changes:
                with self.subTest(name=name), patch.object(site, "SOURCE", source):
                    demo.write_text(content, encoding="utf-8")
                    output = root / name
                    site.build(output, "1.2.3")
                    with self.assertRaisesRegex(SystemExit, "only the published development"):
                        site.verify(output, "1.2.3")

    def test_build_does_not_overwrite_a_file_created_after_directory_validation(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "site"
            render = site.rendered_index

            def concurrent_file(version):
                (output / "index.html").write_text("concurrent content")
                return render(version)

            with patch.object(site, "rendered_index", side_effect=concurrent_file):
                with self.assertRaises(FileExistsError):
                    site.build(output, "1.2.3")
            self.assertEqual((output / "index.html").read_text(), "concurrent content")
            self.assertEqual(list(output.iterdir()), [output / "index.html"])

    def test_build_cleans_partial_output_after_a_source_read_error(self):
        original_read_bytes = Path.read_bytes

        def fail_on_second_asset(path):
            if path == site.SOURCE / "core/format/limits.js":
                raise OSError("injected read failure")
            return original_read_bytes(path)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for existing in (False, True):
                if existing:
                    output = root / "existing-parent" / "site"
                    output.parent.mkdir()
                    output.mkdir()
                else:
                    output = root / "new-parent" / "nested" / "site"
                with self.subTest(existing=existing), patch.object(
                        Path, "read_bytes", new=fail_on_second_asset):
                    with self.assertRaisesRegex(OSError, "injected read failure"):
                        site.build(output, "1.2.3")
                if existing:
                    self.assertEqual(list(output.iterdir()), [])
                else:
                    self.assertFalse(output.exists())
                    self.assertFalse(output.parent.exists())
                    self.assertFalse(output.parent.parent.exists())

    def test_build_verifies_new_and_empty_outputs_without_deleting_existing_contents(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for existing in (False, True):
                output = root / str(existing)
                if existing:
                    output.mkdir()
                site.build(output, "1.2.3")
                site.verify(output, "1.2.3")
                self.assertEqual((output / "LICENSE").read_bytes(), (ROOT / "LICENSE").read_bytes())
                original = (output / "index.html").read_bytes()
                with self.assertRaisesRegex(ValueError, "new or empty"):
                    site.build(output, "1.2.4")
                self.assertEqual((output / "index.html").read_bytes(), original)
            output = root / "unrelated"
            output.mkdir()
            sentinel = output / "keep.txt"
            sentinel.write_text("unrelated content")
            with self.assertRaisesRegex(ValueError, "new or empty"):
                site.build(output, "1.2.3")
            self.assertEqual(sentinel.read_text(), "unrelated content")
            self.assertEqual(list(output.iterdir()), [sentinel])
            result = subprocess.run(
                [sys.executable, str(ROOT / "host/direct/dashboard_site.py"), "build",
                 "--output", str(output), "--version", "1.2.3"],
                capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("new or empty", result.stderr)
            self.assertNotIn("Traceback", result.stderr)
            self.assertEqual(sentinel.read_text(), "unrelated content")

    def test_verify_rejects_invalid_version(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "site"
            site.build(output, "1.2.3")

            with self.assertRaisesRegex(ValueError, "Invalid dashboard version"):
                site.verify(output, "not-a-version")

            result = subprocess.run(
                [sys.executable, str(ROOT / "host/direct/dashboard_site.py"), "verify",
                 "--output", str(output), "--version", "not-a-version"],
                capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Invalid dashboard version", result.stderr)
            self.assertNotIn("Traceback", result.stderr)

    def test_version_validation_enforces_semver_identifiers(self):
        for version in ("1.2.3-rc.1+build.7", "0.0.0", "1.2.3-alpha-1"):
            with self.subTest(version=version):
                site.validate_version(version)

        for version in ("1.2.3-..", "1.2.3-01", "1.2.3+build..7", "01.2.3"):
            with self.subTest(version=version), self.assertRaisesRegex(
                    ValueError, "Invalid dashboard version"):
                site.validate_version(version)

    def test_verify_rejects_noncanonical_version_file(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "site"
            site.build(output, "1.2.3")

            for content in (" 1.2.3\n", "1.2.3\n\n"):
                with self.subTest(content=content):
                    (output / "version.txt").write_text(content, encoding="utf-8")
                    with self.assertRaisesRegex(SystemExit, "version.txt does not match"):
                        site.verify(output, "1.2.3")

    def test_build_refuses_a_file_or_symlink_even_when_the_target_is_empty(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / "file"
            output.write_text("keep")
            with self.assertRaises(ValueError):
                site.build(output, "1.2.3")
            self.assertEqual(output.read_text(), "keep")
            target = root / "empty"
            target.mkdir()
            link = root / "link"
            link.symlink_to(target, target_is_directory=True)
            with self.assertRaises(ValueError):
                site.build(link, "1.2.3")
            self.assertEqual(list(target.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
