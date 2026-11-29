#!/usr/bin/env python3
"""Tests for dashboard version derivation and version stamping."""

from pathlib import Path
import subprocess
import tempfile
import unittest

import dashboard_site


def git(root: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(root), *args],
        check=True,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ).stdout.strip()


def commit(root: Path, content: str) -> None:
    (root / "source.txt").write_text(content, encoding="utf-8")
    git(root, "add", "source.txt")
    subprocess.run(
        [
            "git", "-C", str(root), "-c", "user.name=Dashboard Test",
            "-c", "user.email=dashboard@example.invalid", "-c", "commit.gpgsign=false",
            "commit", "-m", content,
        ],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


class DashboardSiteVersionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def repository(self) -> Path:
        git(self.root, "init", "-q")
        commit(self.root, "first")
        return self.root

    def test_version_uses_release_tag_commit_height_and_dirty_state(self) -> None:
        root = self.repository()
        git(root, "tag", "v1.2.3")
        version, commit_id, dirty = dashboard_site.identity(root)
        self.assertEqual(version, f"1.2.3+g{commit_id[:12]}")
        self.assertFalse(dirty)

        commit(root, "second")
        version, commit_id, dirty = dashboard_site.identity(root)
        self.assertEqual(version, f"1.2.4-dev.1+g{commit_id[:12]}")
        self.assertFalse(dirty)

        (root / "untracked.txt").write_text("dirty", encoding="utf-8")
        version, commit_id, dirty = dashboard_site.identity(root)
        self.assertEqual(version, f"1.2.4-dev.1+g{commit_id[:12]}.dirty")
        self.assertTrue(dirty)

    def test_version_without_release_tags_uses_commit_count(self) -> None:
        root = self.repository()
        version, commit_id, dirty = dashboard_site.identity(root)
        self.assertEqual(version, f"0.0.0-dev.1+g{commit_id[:12]}")
        self.assertFalse(dirty)

    def test_build_stamps_version_in_staged_copy_only(self) -> None:
        source = dashboard_site.SOURCE / "index.html"
        original = source.read_text(encoding="utf-8")
        output = self.root / "site"
        version = "1.2.3+gabcdef012345.dirty"

        dashboard_site.build(output, version)
        dashboard_site.verify(output, version)

        page = (output / "index.html").read_text(encoding="utf-8")
        self.assertIn(
            '<small class="app-version" title="Build identity: 1.2.3+gabcdef012345.dirty" '
            'aria-label="Application version 1.2.3+gabcdef012345.dirty">App v1.2.3</small>',
            page,
        )
        self.assertEqual(source.read_text(encoding="utf-8"), original)

    def test_build_rejects_invalid_versions(self) -> None:
        with self.assertRaisesRegex(ValueError, "Invalid dashboard version"):
            dashboard_site.build(self.root / "site", "<script>")


if __name__ == "__main__":
    unittest.main()
