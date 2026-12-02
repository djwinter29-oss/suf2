#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
"""Resource reports must use current build evidence and the actual IDF compiler."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location("suf2_resources", Path(__file__).with_name("suf2_resources.py"))
resources = importlib.util.module_from_spec(spec)
spec.loader.exec_module(resources)


class ResourceReports(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.build = Path(self.temporary.name)
        current = self.build / "current"
        current.mkdir()
        source = str(ROOT / "firmware/suf2/src/suf2_region.c")
        commands = []
        for name in ("resource_sizes", "suf2_region"):
            output = current / f"{name}.c.o"
            output.write_bytes(b"object")
            commands.append({
                "directory": str(self.build), "output": str(output),
                "arguments": ["fixture-gcc", "-Os", "-o", str(output), "-c", source], "file": source
            })
        (self.build / "compile_commands.json").write_text(json.dumps(commands))
        (self.build / "CMakeCache.txt").write_text(
            "CMAKE_C_COMPILER:FILEPATH=fixture-gcc\nCMAKE_NM:FILEPATH=fixture-nm\n")
        (current / "suf2_region.c.su").write_text(f"{source}:1:1:suf2_region_update\t48\tstatic\n")
        stale = self.build / "stale"
        stale.mkdir()
        (stale / "resource_sizes.c.o").write_bytes(b"old object")
        (stale / "suf2_region.c.su").write_text(f"{source}:1:1:suf2_region_update\t9999\tstatic\n")

    @staticmethod
    def tool_output(*arguments):
        if arguments[-1] == "--version":
            return f"{arguments[0]} version\n"
        if arguments[-1] == "-dumpmachine":
            return "fixture-target\n"
        if "-S" in arguments:
            return "00000000 00000090 R suf2_resource_region\n"
        raise AssertionError(arguments)

    def test_stale_objects_and_stack_reports_are_not_measurement_evidence(self):
        with patch.object(resources, "run", side_effect=self.tool_output):
            report = resources.collect(self.build)
        self.assertEqual(len(report["target_layouts"]), 1)
        self.assertEqual([frame["bytes"] for frame in report["frames"]], [48])
        self.assertEqual(report["core_archives_checked"], [])
        self.assertIn("not available", report["core_heap_check"])

    def test_idf_compiler_is_taken_from_its_project_description(self):
        (self.build / "CMakeCache.txt").write_text("CMAKE_NM:FILEPATH=fixture-nm\n")
        (self.build / "project_description.json").write_text(json.dumps({"c_compiler": "idf-fixture-gcc"}))
        with patch.object(resources, "run", side_effect=self.tool_output):
            report = resources.collect(self.build)
        self.assertEqual(report["compiler"], "idf-fixture-gcc version")

    def test_regression_limits_accept_boundary_and_reject_growth_or_dynamic_frames(self):
        report = {"frames": [{"category": "core", "function": "hash", "bytes": 48, "kind": "static"}],
                  "target_layouts": [{"bytes": {"disk": 128}}]}
        resources.check_limits(report, 48, 128)
        with self.assertRaisesRegex(ValueError, "Core frame regression"):
            resources.check_limits(report, 47, 128)
        with self.assertRaisesRegex(ValueError, "Disk storage regression"):
            resources.check_limits(report, 48, 127)
        report["frames"][0]["kind"] = "dynamic"
        with self.assertRaisesRegex(ValueError, "Core frame regression"):
            resources.check_limits(report, 48, 128)

    def test_requested_limits_require_measurement_evidence(self):
        with self.assertRaisesRegex(ValueError, "No core frames"):
            resources.check_limits({"frames": []}, max_core_frame=48)
        with self.assertRaisesRegex(ValueError, "No disk layout"):
            resources.check_limits({"target_layouts": [{"bytes": {"region": 144}}]}, max_disk_bytes=128)


if __name__ == "__main__":
    unittest.main()
