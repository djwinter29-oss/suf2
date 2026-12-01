import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from zipfile import ZipFile


ROOT = Path(__file__).resolve().parents[2]


def load_tool(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


dotnet = load_tool("dotnet_notices", ROOT / "tools/release/dotnet_notices.py")
wheel = load_tool("check_python_wheel", Path(__file__).with_name("check_python_wheel.py"))


class DistributionLicenseTests(unittest.TestCase):
    def test_wheel_requires_declared_complete_license_text(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "suf2.whl"
            prefix = "suf2-1.2.3.dist-info/"
            for license_text in ((ROOT / "LICENSE").read_bytes(), None, b"BSD-3-Clause"):
                with self.subTest(license_text=license_text is not None):
                    with ZipFile(path, "w") as archive:
                        archive.writestr(prefix + "METADATA",
                                         "Name: suf2\nLicense-Expression: BSD-3-Clause\n"
                                         "License-File: LICENSE\n")
                        if license_text is not None:
                            archive.writestr(prefix + "licenses/LICENSE", license_text)
                    if license_text == (ROOT / "LICENSE").read_bytes():
                        wheel.verify_wheel(path)
                    else:
                        with self.assertRaisesRegex(ValueError, "license text"):
                            wheel.verify_wheel(path)

    def test_dotnet_includes_runtime_and_package_texts_and_checks_archive_coverage(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cache, output = root / "cache", root / "publish"
            output.mkdir()
            (output / "LICENSE").write_bytes((ROOT / "LICENSE").read_bytes())
            libraries = {
                "suf2/1.2.3": {"type": "project"},
                "Example/1.0": {"type": "package", "path": "example/1.0"},
                "runtimepack.Microsoft.NETCore.App.Runtime.test/1.0": {"type": "runtimepack"},
            }
            (output / "suf2.deps.json").write_text(json.dumps({"libraries": libraries}))
            for name in ("example/1.0", "microsoft.netcore.app.runtime.test/1.0"):
                folder = cache / name
                folder.mkdir(parents=True)
                (folder / "LICENSE.TXT").write_text(f"Full test license for {name}")
                (folder / "THIRD-PARTY-NOTICES.txt").write_text(f"Bundled notices for {name}")
            dotnet.stage_notices(output, cache)
            dotnet.verify_notices(output)
            notices = (output / "THIRD-PARTY-NOTICES.txt").read_text()
            for name in ("example/1.0", "microsoft.netcore.app.runtime.test/1.0"):
                self.assertIn(f"Full test license for {name}", notices)
                self.assertIn(f"Bundled notices for {name}", notices)
            (output / "THIRD-PARTY-NOTICES.txt").write_text(
                notices.replace("===== SUF2 dependency: Example/1.0 =====", "removed"))
            with self.assertRaisesRegex(ValueError, "Missing dependency notices"):
                dotnet.verify_notices(output)

    def test_dotnet_uses_reviewed_upstream_text_and_blocks_unreviewed_mit_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cache, output = root / "cache", root / "publish"
            package = cache / "example/1.0"
            package.mkdir(parents=True)
            output.mkdir()
            (output / "LICENSE").write_bytes((ROOT / "LICENSE").read_bytes())
            (output / "suf2.deps.json").write_text(json.dumps({
                "libraries": {"Example/1.0": {"type": "package", "path": "example/1.0"}}}))
            spec = package / "example.nuspec"
            spec.write_text('<package><metadata><license type="expression">MIT</license>'
                            '<repository commit="unreviewed"/></metadata></package>')
            with self.assertRaisesRegex(ValueError, "needs review"):
                dotnet.stage_notices(output, cache)
            self.assertFalse((output / "THIRD-PARTY-NOTICES.txt").exists())
            spec.write_text(spec.read_text().replace(
                "unreviewed", "76785efcafd91b5902fd19dd11145f6dd655b7b4"))
            dotnet.stage_notices(output, cache)
            self.assertIn((ROOT / "host/dotnet/licenses/microcom.txt").read_text(),
                          (output / "THIRD-PARTY-NOTICES.txt").read_text())


if __name__ == "__main__":
    unittest.main()
