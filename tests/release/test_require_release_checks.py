# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
"""Publication must wait for active checks without accepting unsuccessful runs."""
import importlib.util
import io
import json
import os
from contextlib import ExitStack
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import call, patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/release"))
spec = importlib.util.spec_from_file_location(
    "require_release_checks", ROOT / "tools/release/require_release_checks.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)

SHA = "a" * 40
REPOSITORY = "example/suf2"


def response(*runs):
    return subprocess.CompletedProcess(
        [], 0, stdout=json.dumps([{"workflow_runs": list(runs)}]))


class ReleaseChecks(unittest.TestCase):
    def setUp(self):
        self.passed_run = {
            "head_sha": SHA, "event": "push", "head_branch": "main",
            "run_number": 10, "run_attempt": 1, "status": "completed",
            "conclusion": "success", "html_url": "https://github.com/example/suf2/actions/runs/10",
        }
        patches = ExitStack()
        self.addCleanup(patches.close)
        self.api = patches.enter_context(patch.object(gate.subprocess, "run"))
        self.clock = patches.enter_context(patch.object(gate.time, "monotonic", return_value=0))
        self.sleep = patches.enter_context(patch.object(gate.time, "sleep"))
        self.output = patches.enter_context(patch("sys.stdout", new_callable=io.StringIO))

    def test_waits_for_latest_attempt_through_queue_and_execution(self):
        self.api.side_effect = [
            response(self.passed_run, dict(self.passed_run, run_attempt=2, status=status, conclusion=conclusion))
            for status, conclusion in (("queued", None), ("in_progress", None), ("completed", "success"))
        ]
        gate.require_successful_run(REPOSITORY, "pr-check.yml", SHA, wait_seconds=60)
        self.assertEqual(self.api.call_count, 3)
        self.assertEqual(self.sleep.call_count, 2)
        self.assertIn("Waiting for required checks", self.output.getvalue())
        self.assertIn("Passed pr-check.yml", self.output.getvalue())

    def test_newer_failed_run_blocks_older_success(self):
        self.api.side_effect = [
            response(self.passed_run, dict(self.passed_run, run_number=11, status="queued", conclusion=None)),
            response(self.passed_run, dict(self.passed_run, run_number=11, conclusion="failure")),
        ]
        with self.assertRaisesRegex(RuntimeError, "completed/failure"):
            gate.require_successful_run(REPOSITORY, "pr-check.yml", SHA, wait_seconds=60)
        self.assertEqual(self.api.call_count, 2)
        self.sleep.assert_called_once_with(30)

    def test_unsuccessful_completed_checks_never_wait(self):
        for conclusion in ("failure", "cancelled", "timed_out", "skipped", "neutral", "action_required"):
            with self.subTest(conclusion=conclusion):
                self.api.return_value = response(dict(self.passed_run, conclusion=conclusion))
                with self.assertRaisesRegex(RuntimeError, f"completed/{conclusion}"):
                    gate.require_successful_run(REPOSITORY, "pr-check.yml", SHA, wait_seconds=60)
        self.sleep.assert_not_called()

    def test_pending_check_times_out_without_passing(self):
        self.api.return_value = response(dict(self.passed_run, status="queued", conclusion=None))
        self.clock.side_effect = [0, 0, 1]
        with self.assertRaisesRegex(RuntimeError, "Timed out after 1s.*queued/None"):
            gate.require_successful_run(REPOSITORY, "pr-check.yml", SHA, wait_seconds=1)
        self.assertEqual(self.api.call_count, 2)
        self.sleep.assert_called_once_with(1)
        self.assertNotIn("Passed", self.output.getvalue())

    def test_default_still_checks_once_without_waiting(self):
        self.api.return_value = response(dict(self.passed_run, status="queued", conclusion=None))
        with self.assertRaisesRegex(RuntimeError, "latest run is queued/None"):
            gate.require_successful_run(REPOSITORY, "pr-check.yml", SHA)
        self.api.assert_called_once()
        self.sleep.assert_not_called()

    def test_tag_selection_ignores_other_commits_events_and_branches(self):
        tagged = dict(self.passed_run, head_branch="v1.2.3")
        for field, value in (("head_sha", "b" * 40), ("head_branch", "main"),
                             ("event", "workflow_dispatch"), ("event", "pull_request")):
            with self.subTest(field=field, value=value):
                self.api.return_value = response(
                    tagged, dict(tagged, run_number=11, conclusion="failure", **{field: value}))
                gate.require_successful_run(REPOSITORY, "release.yml", SHA, "v1.2.3", wait_seconds=60)
        self.sleep.assert_not_called()
        self.assertIn("Passed release.yml", self.output.getvalue())

    def test_missing_required_run_blocks_immediately_without_waiting(self):
        self.api.return_value = response(dict(self.passed_run, head_sha="b" * 40))
        with self.assertRaisesRegex(RuntimeError, "no required test run found"):
            gate.require_successful_run(REPOSITORY, "pr-check.yml", SHA)
        self.sleep.assert_not_called()

    def test_waits_for_tag_workflow_to_appear(self):
        tagged = dict(self.passed_run, head_branch="v1.2.3")
        self.api.side_effect = [response(self.passed_run), response(tagged)]
        gate.require_successful_run(REPOSITORY, "release.yml", SHA, "v1.2.3", wait_seconds=60)
        self.assertEqual(self.api.call_count, 2)
        self.sleep.assert_called_once_with(30)
        self.assertIn("no required test run found", self.output.getvalue())
        self.assertIn("Passed release.yml", self.output.getvalue())

    def test_missing_required_run_times_out_without_passing(self):
        self.api.return_value = response()
        self.clock.side_effect = [0, 0, 1]
        with self.assertRaisesRegex(RuntimeError, "Timed out after 1s.*no required test run found"):
            gate.require_successful_run(REPOSITORY, "release.yml", SHA, "v1.2.3", wait_seconds=1)
        self.assertEqual(self.api.call_count, 2)
        self.sleep.assert_called_once_with(1)
        self.assertNotIn("Passed", self.output.getvalue())

    def test_cli_passes_wait_budget_to_each_required_workflow(self):
        self.api.return_value = subprocess.CompletedProcess([], 0, stdout=json.dumps({"sha": SHA}))
        with patch.dict(os.environ, {"GITHUB_REPOSITORY": REPOSITORY}, clear=True), \
                patch.object(gate.sys, "argv", ["gate", "--tag", "v1.2.3", "--wait-seconds", "60"]), \
                patch.object(gate, "require_successful_run") as require:
            self.assertEqual(gate.main(), 0)
        self.assertEqual(require.call_args_list, [
            call(REPOSITORY, "pr-check.yml", SHA, wait_seconds=60),
            call(REPOSITORY, "release.yml", SHA, "v1.2.3", wait_seconds=60),
        ])

    def test_published_gate_emits_version_only_after_final_release_and_checks_pass(self):
        self.api.side_effect = [
            subprocess.CompletedProcess([], 0, stdout=json.dumps({"isDraft": False, "isPrerelease": False})),
            subprocess.CompletedProcess([], 0, stdout=json.dumps({"sha": SHA})),
        ]
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "output"
            environment = {"GITHUB_REPOSITORY": REPOSITORY, "GITHUB_OUTPUT": str(output)}
            with patch.dict(os.environ, environment, clear=True), \
                    patch.object(gate.sys, "argv", ["gate", "--tag", "v1.2.3", "--published"]), \
                    patch.object(gate, "require_successful_run") as require:
                self.assertEqual(gate.main(), 0)
            self.assertEqual(output.read_text(), f"sha={SHA}\nversion=1.2.3\n")
            self.assertEqual(require.call_count, 2)

    def test_published_gate_blocks_draft_and_prerelease_before_checking_runs(self):
        for metadata in ({"isDraft": True, "isPrerelease": False},
                         {"isDraft": False, "isPrerelease": True}):
            with self.subTest(metadata=metadata):
                self.api.side_effect = [
                    subprocess.CompletedProcess([], 0, stdout=json.dumps(metadata)),
                ]
                with patch.dict(os.environ, {"GITHUB_REPOSITORY": REPOSITORY}, clear=True), \
                        patch.object(gate.sys, "argv", ["gate", "--tag", "v1.2.3", "--published"]), \
                        patch.object(gate, "require_successful_run") as require, \
                        patch("sys.stderr", new_callable=io.StringIO) as errors:
                    self.assertEqual(gate.main(), 1)
                    self.assertIn("must be published, final", errors.getvalue())
                    require.assert_not_called()


if __name__ == "__main__":
    unittest.main()
