#!/usr/bin/env python3
"""Tests for IPA validation and the production runner's sandbox gate."""
from __future__ import annotations

import os
import copy
import tempfile
import sys
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from app_runner import (
    APP_EXECUTABLE,
    AppExecutionError,
    AppExecutionUnavailable,
    _check_supported_report,
    run_ipa,
)
from ipa_analyzer import analyze_ipa
from sandbox import ExecutionStatus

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
        with self.assertRaisesRegex(AppExecutionError, "Only one regular bundled MH_DYLIB"):
            _check_supported_report(self.report)

    def test_accepts_chained_fixups_for_the_rebase_only_runtime(self):
        slice_info = self.report["components"]["bundle_details"][0]["binary"]["architectures"][0]
        slice_info["dyld_fixups"] = {"chained": [{"size_bytes": 8}], "classic_dyld_info": []}
        executable_path, app_name = _check_supported_report(self.report)
        self.assertEqual(executable_path, "Payload/MiniSmoke.app/MiniSmoke")
        self.assertEqual(app_name, "Mini Smoke")

    def test_refuses_execution_by_default_before_analyzing_ipa(self):
        with patch.dict(os.environ, {}, clear=True), patch("app_runner.analyze_ipa_in_worker") as mock_analyze:
            with self.assertRaisesRegex(AppExecutionUnavailable, "disabled by default"):
                run_ipa(self.ipa_path, "mini-smoke.ipa")
        mock_analyze.assert_not_called()

    def test_refuses_to_execute_from_an_x86_host_even_after_opt_in(self):
        with patch.dict(os.environ, {"OPEN_MINIS_ENABLE_NATIVE_EXECUTION": "1"}), \
             patch("sandbox.platform.machine", return_value="x86_64"):
            with self.assertRaisesRegex(AppExecutionUnavailable, "Linux/AArch64"):
                run_ipa(self.ipa_path, "mini-smoke.ipa")

    def test_executes_only_through_jail_setup_and_reads_dedicated_result(self):
        helper = Path(self.directory.name) / "fake-helper"
        helper.write_bytes(b"test-only fake helper")
        helper.chmod(0o755)

        class FakeProcess:
            pid = 12345

            @staticmethod
            def wait(timeout=None):
                return 0

        def fake_popen(command, **kwargs):
            self.assertEqual(command[:3], ["/app_macho_exec", "/app.macho", "Mini Smoke"])
            self.assertEqual(len(command), 6)
            self.assertEqual(len(kwargs["pass_fds"]), 3)
            self.assertEqual(command[4], str(kwargs["pass_fds"][1]))
            self.assertEqual(command[5], str(kwargs["pass_fds"][2]))
            kwargs["stdout"].write(b"MACHO_APP_EXECUTED return=999\n")
            os.write(kwargs["pass_fds"][0], b"MACHO_APP_EXECUTED return=42\n")
            return FakeProcess()

        def fake_worker(_path, display_filename=None, extract_main_to=None,
                        extract_dylib_to=None, worker_status=None):
            with zipfile.ZipFile(self.ipa_path, "r") as archive:
                extract_main_to.write(archive.read("Payload/MiniSmoke.app/MiniSmoke"))
            return copy.deepcopy(self.report)

        status = ExecutionStatus(True, "preflight passed", os.getuid(), os.getgid())
        with patch("app_runner.get_execution_status", return_value=status), \
             patch("app_runner.platform.machine", return_value="aarch64"), \
             patch("app_runner.make_preexec_fn", return_value=lambda: None) as mock_preexec, \
             patch("app_runner.RUNNER_POPEN", side_effect=fake_popen) as mock_popen, \
             patch("app_runner.analyze_ipa_in_worker", side_effect=fake_worker), \
             patch("app_runner.APP_EXECUTABLE", helper):
            result = run_ipa(self.ipa_path, "mini-smoke.ipa")

        self.assertEqual(result["app"]["display_name"], "Mini Smoke")
        self.assertEqual(result["return_value"], 42)
        self.assertIn("return=999", result["stdout"])
        self.assertIn("deny-by-default seccomp", result["execution_scope"])
        mock_preexec.assert_called_once()
        mock_popen.assert_called_once()
        self.assertTrue(mock_popen.call_args.kwargs["close_fds"])
        self.assertTrue(mock_popen.call_args.kwargs["start_new_session"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
