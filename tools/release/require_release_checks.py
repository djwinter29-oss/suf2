# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
"""Fail publication unless the selected commit's latest required workflow runs passed."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from urllib.parse import quote


def require_successful_run(repository: str, workflow: str, sha: str, tag: str | None = None,
                           *, wait_seconds: int = 0) -> None:
    """Require the latest matching run, including its latest attempt, to have succeeded."""
    deadline = time.monotonic() + wait_seconds
    while True:
        result = subprocess.run(
            ["gh", "api", "--paginate", "--slurp", "-X", "GET",
             "-F", f"head_sha={sha}", "-F", "per_page=100",
             f"repos/{repository}/actions/workflows/{workflow}/runs"],
            check=True, capture_output=True, text=True,
        )
        runs = [run for page in json.loads(result.stdout) for run in page["workflow_runs"]
                if run["head_sha"] == sha and run["event"] in ("push", "pull_request")
                and (tag is None or (run["event"] == "push" and run["head_branch"] == tag))]
        if not runs:
            raise RuntimeError(f"{workflow}: no required test run found for {sha}")
        latest = max(runs, key=lambda run: (run["run_number"], run["run_attempt"]))
        if latest["status"] == "completed" and latest["conclusion"] == "success":
            print(f"Passed {workflow}: {latest['html_url']}")
            return
        message = (f"{workflow}: latest run is {latest['status']}/{latest['conclusion']}; "
                   f"publication blocked: {latest['html_url']}")
        if latest["status"] not in ("queued", "in_progress", "waiting", "pending", "requested"):
            raise RuntimeError(message)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            if wait_seconds:
                raise RuntimeError(f"Timed out after {wait_seconds}s waiting for {message}")
            raise RuntimeError(message)
        print(f"Waiting for required checks: {message}", flush=True)
        time.sleep(min(30, remaining))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    selection = parser.add_mutually_exclusive_group(required=True)
    selection.add_argument("--tag", help="release tag; requires PR Check and Release to have passed")
    selection.add_argument("--sha", help="commit; requires PR Check to have passed")
    parser.add_argument("--expected-sha", help="fail unless the tag or commit resolves to this SHA")
    parser.add_argument("--published", action="store_true",
                        help="also require a final published release and emit its validated version")
    parser.add_argument("--wait-seconds", type=int, default=0,
                        help="wait up to this many seconds per workflow for active checks (default: 0)")
    arguments = parser.parse_args()
    if arguments.wait_seconds < 0:
        parser.error("--wait-seconds must be nonnegative")
    if arguments.published and not arguments.tag:
        parser.error("--published requires --tag")
    repository = os.environ["GITHUB_REPOSITORY"]
    try:
        version = None
        if arguments.published:
            resolver = Path(__file__).resolve().with_name("resolve-release-version.sh")
            version = subprocess.run(["bash", str(resolver), arguments.tag], check=True,
                                     capture_output=True, text=True).stdout.strip()
            release = subprocess.run(
                ["gh", "release", "view", arguments.tag, "--repo", repository,
                 "--json", "isDraft,isPrerelease"], check=True, capture_output=True, text=True)
            metadata = json.loads(release.stdout)
            if metadata["isDraft"] is not False or metadata["isPrerelease"] is not False:
                raise RuntimeError("The selected release must be published, final and not a draft")
        result = subprocess.run(
            ["gh", "api", f"repos/{repository}/commits/{quote(arguments.tag or arguments.sha, safe='')}"],
            check=True, capture_output=True, text=True,
        )
        sha = json.loads(result.stdout)["sha"]
        if arguments.expected_sha and sha != arguments.expected_sha:
            raise RuntimeError("selected tag/commit no longer matches the triggering workflow commit")
        require_successful_run(repository, "pr-check.yml", sha, wait_seconds=arguments.wait_seconds)
        if arguments.tag:
            require_successful_run(repository, "release.yml", sha, arguments.tag,
                                   wait_seconds=arguments.wait_seconds)
        if output_file := os.environ.get("GITHUB_OUTPUT"):
            with open(output_file, "a", encoding="utf-8") as output:
                output.write(f"sha={sha}\n")
                if version is not None:
                    output.write(f"version={version}\n")
    except (subprocess.CalledProcessError, RuntimeError, KeyError, ValueError) as error:
        print(f"Required tests have not passed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
