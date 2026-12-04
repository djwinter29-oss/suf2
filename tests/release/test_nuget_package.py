# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/release"))
from release_version import validate_nuget_prerelease, validate_nuget_version, version_from_tag

import check_nuget_package as nuget
from check_nuget_package import validate_package


class NuGetPackageTests(unittest.TestCase):
    def test_only_explicit_canonical_prerelease_versions_are_accepted(self):
        for version in ("0.1.0-alpha.1", "0.1.0-beta.0", "1.0.0-rc.12"):
            self.assertEqual(validate_nuget_prerelease(version), version)
        for version in ("0.1.0", "v0.1.0-alpha.1", "01.1.0-alpha.1", "0.1.0-alpha.01",
                        "0.1.0-preview.1", "0.1.0-alpha.1+build", "0.1.0-alpha.1\n"):
            with self.subTest(version=version), self.assertRaises(ValueError):
                validate_nuget_prerelease(version)
        with self.assertRaises(ValueError):
            version_from_tag("v0.1.0-alpha.1")

    def test_package_validation_accepts_final_versions_but_not_other_forms(self):
        self.assertEqual(validate_nuget_version("1.2.3"), "1.2.3")
        self.assertEqual(validate_nuget_version("1.2.3-rc.1"), "1.2.3-rc.1")
        for version in ("v1.2.3", "1.2", "1.2.3-preview.1", "1.2.3+build"):
            with self.subTest(version=version), self.assertRaises(ValueError):
                validate_nuget_version(version)

    def package(self, directory, *, extra=None, dependency="", version="0.1.0-alpha.1", readme=None):
        path = Path(directory) / "Suf2.Core.0.1.0-alpha.1.nupkg"
        metadata = f"""<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">
          <metadata><id>Suf2.Core</id><version>{version}</version>
          <license type="expression">BSD-3-Clause</license><readme>README.md</readme>
          <repository type="git" url="https://github.com/djwinter29-oss/suf2" commit="expected"/>
          <dependencies>{dependency}</dependencies></metadata></package>"""
        files = {
            "Suf2.Core.nuspec": metadata.encode(),
            "_rels/.rels": b"", "[Content_Types].xml": b"",
            "lib/net10.0/Suf2.Core.dll": b"assembly fixture",
            "lib/net10.0/Suf2.Core.xml": b"documentation fixture",
            "LICENSE": (ROOT / "LICENSE").read_bytes(),
            "README.md": (ROOT / "host/dotnet/src/Suf2.Core/README.md").read_bytes()
            if readme is None else readme,
        }
        files.update(extra or {})
        with ZipFile(path, "w") as archive:
            for name, data in files.items():
                archive.writestr(name, data)
        return path

    def test_package_metadata_source_commit_and_owning_documents_are_verified(self):
        with tempfile.TemporaryDirectory() as directory:
            package = self.package(directory)
            validate_package(package, "0.1.0-alpha.1", "expected")
            with self.assertRaisesRegex(ValueError, "source commit"):
                validate_package(package, "0.1.0-alpha.1", "different")
            package = self.package(directory, version="0.1.0-alpha.2")
            with self.assertRaisesRegex(ValueError, "version"):
                validate_package(package, "0.1.0-alpha.1")
            package = self.package(directory, readme=b"stale readme")
            with self.assertRaisesRegex(ValueError, "README"):
                validate_package(package, "0.1.0-alpha.1")

    def test_unexpected_content_and_runtime_dependencies_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            for name in ("secret/master-key.pem", "lib/net10.0/suf2.dll", "content/test.bin"):
                package = self.package(directory, extra={name: b"unexpected fixture"})
                with self.subTest(name=name), self.assertRaisesRegex(ValueError, "Unexpected.*content"):
                    validate_package(package, "0.1.0-alpha.1")
            package = self.package(directory, dependency='<dependency id="Avalonia" version="12.1.6"/>')
            with self.assertRaisesRegex(ValueError, "runtime dependencies"):
                validate_package(package, "0.1.0-alpha.1")

    def test_consumer_uses_only_the_local_feed_and_a_new_cache_outside_the_repository(self):
        calls = []

        def run(command, **kwargs):
            calls.append(command)
            work = Path(kwargs["cwd"])
            self.assertNotEqual(work, ROOT)
            self.assertNotIn(ROOT, work.parents)
            self.assertEqual(kwargs["env"]["NUGET_PACKAGES"], str(work / "packages"))
            self.assertTrue(kwargs["check"])
            project = (work / "consumer/NuGetConsumer.csproj").read_text()
            self.assertIn('PackageReference Include="Suf2.Core"', project)
            self.assertNotIn("ProjectReference", project)
            if command[1] == "restore":
                configuration = ET.parse(command[command.index("--configfile") + 1])
                sources = configuration.getroot().find("packageSources")
                self.assertEqual([node.tag for node in sources], ["clear", "add"])
                self.assertEqual(sources.find("add").get("value"), str(work / "feed"))
                self.assertEqual([path.name for path in (work / "feed").iterdir()],
                                 ["Suf2.Core.0.1.0-alpha.1.nupkg"])
            else:
                self.assertIn("--no-restore", command)

        with tempfile.TemporaryDirectory() as directory:
            package = self.package(directory)
            with patch.object(nuget.subprocess, "run", side_effect=run):
                nuget.check_consumer(package, "0.1.0-alpha.1")
        self.assertEqual([command[1] for command in calls], ["restore", "run"])


if __name__ == "__main__":
    unittest.main()
