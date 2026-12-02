#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
"""Exercise campaign provenance with real Git and stubbed build/fuzz tools."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]


class CampaignRunner(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        directory = Path(temporary.name)
        self.repo = directory / "repo"
        runner = self.repo / "tests/runner/fuzz_suf2.sh"
        runner.parent.mkdir(parents=True)
        shutil.copy2(ROOT / "tests/runner/fuzz_suf2.sh", runner)
        self.source = self.repo / "source.c"
        self.source.write_text("original\n")
        (self.repo / ".gitignore").write_text("build/\n")
        self.environment = os.environ.copy()
        for key in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"):
            self.environment.pop(key, None)
        self.git("init", "-q")
        self.git("add", ".")
        self.git("-c", "user.name=SUF2 fixture", "-c", "user.email=fixture@example.invalid",
                 "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null",
                 "commit", "-qm", "Create runner fixture")
        self.revision = self.git("rev-parse", "HEAD").strip()
        binaries = directory / "bin"
        binaries.mkdir()
        native = self.repo / "build/validation/firmware-fuzz/native"
        native.mkdir(parents=True)
        for executable in [*(binaries / name for name in ("cmake", "ctest", "clang", "python3")),
                           native / "suf2_fuzz", native / "suf2_fuzz_structural"]:
            executable.write_text("#!/bin/sh\nexit 0\n")
            executable.chmod(0o755)
        self.environment["PATH"] = str(binaries) + os.pathsep + self.environment["PATH"]

    def git(self, *arguments):
        return subprocess.run(
            ["git", "-C", str(self.repo), *arguments], env=self.environment,
            check=True, capture_output=True, text=True).stdout

    def check_logs(self, expected, status=None):
        subprocess.run(["bash", str(self.repo / "tests/runner/fuzz_suf2.sh")],
                       env=self.environment, check=True, capture_output=True, text=True)
        for mode in ("crypto", "structural"):
            with self.subTest(mode=mode):
                log = (self.repo / f"build/validation/firmware-fuzz/{mode}-campaign.log").read_text()
                self.assertIn(f"revision={self.revision}\n", log)
                self.assertIn(f"tracked_worktree={expected}\n", log)
                if status is not None:
                    self.assertIn(f"\n{status} source.c\n", log)

    def test_clean_revision(self):
        self.check_logs("clean")

    def test_staged_changes(self):
        self.source.write_text("staged\n")
        self.git("add", "source.c")
        self.check_logs("modified", "M ")

    def test_unstaged_changes(self):
        self.source.write_text("unstaged\n")
        self.check_logs("modified", " M")


if __name__ == "__main__":
    unittest.main()
