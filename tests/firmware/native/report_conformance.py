#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
"""Run native package assertions and report their limited catalogue relevance."""
import argparse
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import sys
import unittest

ROOT = Path(__file__).resolve().parents[3]
TEST_MODULE = Path(__file__).with_name("test_package_verification.py")
CATALOGUE = ROOT / "docs/spec/conformance.md"
ID_PATTERN = re.compile(r"\b(?:PR|[VSITEB])\d+[a-z]?\b")
RANGE_PATTERN = re.compile(
    r"\b(PR|[VSITEB])(\d+)([a-z]?)\s*[-–]\s*\1(\d+)([a-z]?)\b"
)

# These are targeted relationships, not claims that a test completes a catalogue case.
CASE_ASSERTIONS = {
    "test_frozen_packages_verify_every_region_without_boot_or_install_results": (
        "V1", "V4", "V19", "V20", "V21", "V22", "V23", "V28", "V30", "V32",
        "E1", "E22", "E25",
    ),
    "test_python_cli_current_profile_packages_verify_with_portable_library": ("I1",),
    "test_package_block_count_boundaries_and_indices_are_enforced": (
        "T24", "T25", "T26", "T43",
    ),
    "test_reverse_arrival_uses_global_indices_not_address_sorting": ("V5",),
    "test_fragmented_interleaved_vector_uses_global_block_indices": ("V49",),
    "test_v49_interleaved_vectors_accept_every_arrival_order": ("V49",),
    "test_fragment_gaps_and_overlaps_reject_selectively_encrypted_packages": ("I8", "T54", "T58"),
    "test_full_capacity_image_last_byte_is_authenticated_or_hashed": ("E2", "I1"),
    "test_alternate_key_ids_require_exact_authorized_mappings": ("V30",),
    "test_signature_plaintext_and_encrypted_tag_mutations_are_rejected": ("S1a", "E1", "E2", "I1"),
    "test_image_index_order_is_not_repaired_by_sorting_addresses": ("T56",),
    "test_requested_product_family_and_image_window_are_enforced": ("T50",),
    "test_encryption_requires_the_selected_master_and_exact_key_file": ("E17",),
}


class ReportingResult(unittest.TestResult):
    def __init__(self):
        super().__init__()
        self.outcomes = {}

    @staticmethod
    def _name(test):
        return test.id().rsplit(".", 1)[-1]

    def _record(self, test, status):
        name = self._name(test)
        priority = {"Pass": 0, "Skipped": 1, "Error": 2, "Fail": 3}
        if priority.get(status, 0) >= priority.get(self.outcomes.get(name), -1):
            self.outcomes[name] = status

    def addSuccess(self, test):
        self._record(test, "Pass")
        super().addSuccess(test)

    def addFailure(self, test, err):
        self._record(test, "Fail")
        super().addFailure(test, err)

    def addError(self, test, err):
        self._record(test, "Error")
        super().addError(test, err)

    def addSkip(self, test, reason):
        self._record(test, "Skipped")
        super().addSkip(test, reason)

    def addSubTest(self, test, subtest, err):
        if err is not None:
            self._record(test, "Fail")
        super().addSubTest(test, subtest, err)


def expand_ids(text):
    ids = set(ID_PATTERN.findall(text))
    for prefix, first, first_suffix, last, last_suffix in RANGE_PATTERN.findall(text):
        if first_suffix and last_suffix and first == last and first_suffix <= last_suffix:
            ids.update(
                f"{prefix}{first}{chr(suffix)}"
                for suffix in range(ord(first_suffix), ord(last_suffix) + 1)
            )
        elif first_suffix == last_suffix and int(first) <= int(last):
            ids.update(
                f"{prefix}{number}{first_suffix}"
                for number in range(int(first), int(last) + 1)
            )
    return ids


def catalogue_ids_and_retired(text):
    ids = expand_ids(text)
    retired = set()
    for line in text.splitlines():
        for segment in re.split(r"[.;]", line):
            marker = re.search(r"\b(?:is|are|remain|remains)\s+retired\b", segment)
            if marker:
                retired.update(expand_ids(segment[:marker.start()]))
    return sorted(ids), retired


def run_tests(verifier):
    spec = importlib.util.spec_from_file_location("suf2_package_verification", TEST_MODULE)
    module = importlib.util.module_from_spec(spec)
    previous_argv = sys.argv
    sys.argv = [str(TEST_MODULE), str(verifier)]
    try:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            spec.loader.exec_module(module)
            suite = unittest.defaultTestLoader.loadTestsFromModule(module)
            result = ReportingResult()
            unittest.TextTestRunner(stream=io.StringIO(), verbosity=0, resultclass=lambda *args, **kwargs: result).run(suite)
        return result
    finally:
        sys.argv = previous_argv


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "verifier", nargs="?", type=Path,
        default=ROOT / "build/tests-firmware/native/suf2_verify_package",
        help="native package verifier executable",
    )
    parser.add_argument("--output", type=Path, help="write JSON to this path instead of the default build-directory path")
    args = parser.parse_args()
    verifier = args.verifier.resolve()
    if not verifier.is_file():
        parser.error(f"verifier does not exist: {verifier}")

    result = run_tests(verifier)
    catalogue_ids, retired = catalogue_ids_and_retired(CATALOGUE.read_text())
    cases = []
    for case_id in catalogue_ids:
        related = [
            {"unittest": name, "result": result.outcomes[name]}
            for name, ids in CASE_ASSERTIONS.items()
            if case_id in ids and name in result.outcomes
        ]
        if case_id in retired:
            disposition = "N/A"
            reason = "The catalogue marks this case as retired."
        elif any(item["result"] in ("Fail", "Error") for item in related):
            disposition = "Fail"
            reason = "A related package assertion failed; this is not a full case evaluation."
        elif related and all(item["result"] == "Pass" for item in related):
            disposition = "Partial"
            reason = "Related assertion(s) passed; remaining catalogue conditions are not established."
        elif related:
            disposition = "Not run"
            reason = "Related assertion(s) were skipped."
        else:
            disposition = "Not run"
            reason = "No related assertion was executed by this report."
        cases.append({
            "id": case_id,
            "disposition": disposition,
            "full_case_disposition": "N/A" if case_id in retired else "Not run",
            "reason": reason,
            "related_assertions": related,
        })

    region_limit = int(os.environ.get("SUF2_TEST_MAX_REGIONS", "4"))
    output = args.output.resolve() if args.output else (
        verifier.parents[1] / f"suf2-conformance-evidence-{region_limit}.json"
    )
    report = {
        "schema": "suf2-conformance-evidence/v1",
        "scope": "Native portable verification of frozen and Python-produced packages; no full producer-pipeline, board runtime, installation, or hardware evidence.",
        "overall": "partial" if result.wasSuccessful() else "failure",
        "full_catalogue_pass": False,
        "verifier": str(verifier),
        "report_file": str(output),
        "region_limit": region_limit,
        "unittest": {
            "tests_run": result.testsRun,
            "failures": len(result.failures),
            "errors": len(result.errors),
            "skipped": len(result.skipped),
            "assertions": [
                {"name": name, "result": status}
                for name, status in sorted(result.outcomes.items())
            ],
        },
        "catalogue_cases": cases,
    }
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(rendered)
    print(output)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
