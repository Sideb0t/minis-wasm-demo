#!/usr/bin/env python3
"""Tests for the constrained IPA app runner's validation gates."""
from __future__ import annotations

import tempfile
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from app_runner import (
    AppExecutionError,
    AppExecutionUnavailable,
    _check_supported_report,
    run_ipa,
)
from ipa_analyzer import analyze_ipa

FIXTURE_DIR = Path(__file__).resolve().parent / "prototype" / "macho-smoke"
sys.path.insert(0, str(FIXTURE_DIR))
from make_minimal_app import make_ipa  # noqa: E402


class AppRunnerValidationTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.ipa_path = Path(self.directory.name) / "mini-smoke.ipa"
        make_ipa(self.ipa_path)
        self.report = analyze_ipa(self.ipa_path)

    def tearDown(self):
        self.directory.cleanup()

    def test_accepts_the_synthetic_device_ios_app_shape(self):
        executable_path, app_name = _check_supported_report(self.report)
        self.assertEqual(executable_path, "Payload/MiniSmoke.app/MiniSmoke")
        self.assertEqual(app_name, "Mini Smoke")
        self.assertEqual(self.report["main_executable"]["architectures"], ["arm64"])
        self.assertEqual(self.report["main_executable"]["platforms"], ["iOS"])

    def test_rejects_dynamic_dependencies(self):
        slice_info = self.report["components"]["bundle_details"][0]["binary"]["architectures"][0]
        slice_info["dependencies"] = [{"install_name": "/System/Library/Frameworks/UIKit.framework/UIKit"}]
        with self.assertRaisesRegex(AppExecutionError, "does not load dylibs"):
            _check_supported_report(self.report)

    def test_accepts_chained_fixups_for_the_rebase_only_runtime(self):
        slice_info = self.report["components"]["bundle_details"][0]["binary"]["architectures"][0]
        slice_info["dyld_fixups"] = {"chained": [{"size_bytes": 8}], "classic_dyld_info": []}
        executable_path, app_name = _check_supported_report(self.report)
        self.assertEqual(executable_path, "Payload/MiniSmoke.app/MiniSmoke")
        self.assertEqual(app_name, "Mini Smoke")

    def test_refuses_to_execute_from_an_x86_host(self):
        with patch("app_runner.platform.machine", return_value="x86_64"):
            with self.assertRaisesRegex(AppExecutionUnavailable, "Linux/AArch64"):
                run_ipa(self.ipa_path, "mini-smoke.ipa")

    def test_extracts_ipa_and_reads_the_executor_result(self):
        helper = Path(self.directory.name) / "fake-helper"
        helper.write_text(
            "#!/bin/sh\n"
            "test -s \"$1\" || exit 7\n"
            "printf 'MACHO_APP_EXECUTED return=999\\n'\n"
            "printf 'MACHO_APP_EXECUTED return=42\\n' > \"/proc/self/fd/$3\"\n",
            encoding="utf-8",
        )
        helper.chmod(0o755)
        with patch("app_runner.platform.machine", return_value="aarch64"), \
             patch("app_runner.APP_EXECUTABLE", helper):
            result = run_ipa(self.ipa_path, "mini-smoke.ipa")
        self.assertEqual(result["app"]["display_name"], "Mini Smoke")
        self.assertEqual(result["return_value"], 42)
        self.assertIn("return=999", result["stdout"])
        self.assertIn("no Darwin or UIKit", result["execution_scope"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
