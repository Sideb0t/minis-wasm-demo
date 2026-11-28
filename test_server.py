#!/usr/bin/env python3
"""HTTP-level tests for local inspection and the fail-closed launch endpoint."""
import json
import os
import plistlib
import socket
import struct
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
import zipfile
from types import SimpleNamespace
from http.server import HTTPServer
from pathlib import Path
from unittest.mock import patch

from app_runner import APP_EXECUTABLE
from sandbox import ExecutionStatus
from server import DemoHandler, _early_root_supervisor_gate


def make_test_ipa(path):
    info = {
        "CFBundleExecutable": "Smoke",
        "CFBundleIdentifier": "org.example.smoke",
        "CFBundleName": "Smoke",
        "CFBundlePackageType": "APPL",
        "MinimumOSVersion": "15.0",
    }
    build = struct.pack("<IIIIII", 0x32, 24, 2, 0x000F0000, 0x00110000, 0)
    header = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 1, len(build), 0, 0)
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("Payload/Smoke.app/Info.plist", plistlib.dumps(info, fmt=plistlib.FMT_BINARY))
        archive.writestr("Payload/Smoke.app/Smoke", header + build)


def make_preflight_request(base, data=b"", origin=None):
    return urllib.request.Request(
        base + "/preflight", data=data,
        headers={"Origin": origin or base}, method="POST",
    )


class LocalServerTests(unittest.TestCase):
    def test_root_startup_gate_rejects_non_isolated_python_before_project_imports(self):
        flags = SimpleNamespace(isolated=False, no_site=False, no_user_site=False, ignore_environment=False)
        with patch("server.os.geteuid", return_value=0), patch("server.sys.flags", flags):
            with self.assertRaisesRegex(SystemExit, "-I -S"):
                _early_root_supervisor_gate()

    def test_root_startup_gate_adds_verified_project_to_isolated_import_path(self):
        flags = SimpleNamespace(isolated=True, no_site=True, no_user_site=True, ignore_environment=True)
        project_root = str(Path(__file__).resolve().parent)
        original_path = list(os.sys.path)
        try:
            while project_root in os.sys.path:
                os.sys.path.remove(project_root)
            with patch("server.os.geteuid", return_value=0), \
                 patch("server.sys.flags", flags), \
                 patch("server.os.stat", return_value=SimpleNamespace(st_mode=0o100755, st_uid=0)), \
                 patch.dict(os.environ, {}, clear=True):
                _early_root_supervisor_gate()
            self.assertEqual(os.sys.path[0], project_root)
        finally:
            os.sys.path[:] = original_path

    def test_root_startup_gate_rejects_injection_variables(self):
        flags = SimpleNamespace(isolated=True, no_site=True, no_user_site=True, ignore_environment=True)
        for variable in ("PYTHONPATH", "TMPDIR"):
            with self.subTest(variable=variable), \
                 patch("server.os.geteuid", return_value=0), \
                 patch("server.sys.flags", flags), \
                 patch.dict(os.environ, {variable: "/tmp/injected"}, clear=True):
                with self.assertRaisesRegex(SystemExit, "override variables"):
                    _early_root_supervisor_gate()

    @classmethod
    def setUpClass(cls):
        cls.httpd = HTTPServer(("127.0.0.1", 0), DemoHandler)
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.httpd.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.thread.join(timeout=2)

    def test_health_discloses_inspection_but_not_default_execution(self):
        with patch("server.get_execution_status", return_value=ExecutionStatus(
            False, "Native execution is disabled by default."
        )), patch("server.get_ipa_worker_status", return_value=ExecutionStatus(
            True, "worker ready", os.getuid(), os.getgid()
        )), patch.dict(os.environ, {}, clear=True):
            with urllib.request.urlopen(self.base + "/health", timeout=3) as response:
                data = json.load(response)
        self.assertTrue(data["ipa_inspection"])
        self.assertIn("worker ready", data["ipa_inspection_reason"])
        self.assertFalse(data["ipa_execution"])
        self.assertFalse(data["ipa_execution_enabled"])
        self.assertIn("disabled by default", data["ipa_execution_reason"])
        self.assertIn("seccomp", data["ipa_execution_scope"])

    def test_health_reports_unavailable_ipa_worker_reason(self):
        reason = "sandbox probe failed: OSError: Function not implemented"
        with patch("server.get_execution_status", return_value=ExecutionStatus(
            False, "Native execution is disabled by default."
        )), patch("server.get_ipa_worker_status", return_value=ExecutionStatus(
            False, reason
        )), patch.dict(os.environ, {}, clear=True):
            with urllib.request.urlopen(self.base + "/health", timeout=3) as response:
                data = json.load(response)
        self.assertFalse(data["ipa_inspection"])
        self.assertEqual(data["ipa_inspection_reason"], reason)

    def test_preflight_endpoint_returns_each_failed_control_without_upload_or_execution(self):
        report = {
            "ok": False,
            "checks": [
                {"id": "namespaces", "name": "Private namespaces", "status": "fail",
                 "detail": "PermissionError: unshare: Operation not permitted"},
                {"id": "seccomp", "name": "Deny-by-default seccomp enforcement", "status": "pass",
                 "detail": "fixed forbidden syscall was terminated with SIGSYS"},
            ],
            "launch_enabled": False,
            "message": "Current host only.",
        }
        with patch("server.get_readonly_preflight_report", return_value=report) as preflight, \
             patch("server.get_execution_status") as execution_status, \
             patch("server.run_ipa") as run_ipa, \
             patch("server.tempfile.NamedTemporaryFile") as temporary_upload:
            with urllib.request.urlopen(make_preflight_request(self.base), timeout=3) as response:
                data = json.load(response)
        self.assertFalse(data["ok"])
        self.assertFalse(data["launch_enabled"])
        self.assertEqual(data["checks"][0]["detail"], "PermissionError: unshare: Operation not permitted")
        preflight.assert_called_once_with()
        execution_status.assert_not_called()
        run_ipa.assert_not_called()
        temporary_upload.assert_not_called()

    def test_preflight_endpoint_runs_real_fixed_probe_and_reports_every_control(self):
        with urllib.request.urlopen(make_preflight_request(self.base), timeout=10) as response:
            report = json.load(response)
        expected_ids = {
            "platform", "sandbox_account", "namespace_mount", "namespace_network",
            "namespace_ipc", "namespace_uts", "chroot", "resource_limits",
            "privilege_drop", "no_new_privs", "parent_death_signal", "seccomp",
        }
        self.assertIsInstance(report["ok"], bool)
        self.assertFalse(report["launch_enabled"])
        self.assertTrue(report["message"])
        self.assertEqual({item["id"] for item in report["checks"]}, expected_ids)
        self.assertTrue(all(item["status"] in {"pass", "fail", "not_run"} for item in report["checks"]))
        self.assertTrue(all(item["detail"] for item in report["checks"]))
        self.assertEqual(set(report["process_status"]), {"host", "child_before_chroot"})
        for snapshot in report["process_status"].values():
            self.assertIn(snapshot["available"], {True, False})
            if snapshot["available"]:
                self.assertTrue({"Seccomp", "NoNewPrivs"}.issubset(snapshot["fields"]))
                self.assertTrue(any(name.startswith("Cap") for name in snapshot["fields"]))
            else:
                self.assertTrue(snapshot["detail"])

    def test_positive_preflight_response_does_not_unlock_launch(self):
        report = {
            "ok": True,
            "checks": [{"id": "all", "name": "All controls", "status": "pass", "detail": "verified"}],
            "launch_enabled": False,
            "message": "Current host only.",
        }
        with patch.dict(os.environ, {"OPEN_MINIS_ENABLE_NATIVE_EXECUTION": "1"}), \
             patch("server.get_readonly_preflight_report", return_value=report), \
             patch("server.get_execution_status", return_value=ExecutionStatus(True, "mock ready")) as status, \
             patch("server.run_ipa") as run_ipa, \
             patch("server.tempfile.NamedTemporaryFile") as temporary_upload:
            with urllib.request.urlopen(make_preflight_request(self.base), timeout=3) as response:
                data = json.load(response)
            request = urllib.request.Request(
                self.base + "/launch", data=b"not an IPA", headers={
                    "Content-Type": "application/octet-stream", "Origin": self.base,
                }, method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as context:
                urllib.request.urlopen(request, timeout=3)
        self.assertTrue(data["ok"])
        self.assertFalse(data["launch_enabled"])
        self.assertEqual(context.exception.code, 501)
        self.assertIn("physical Minis", json.load(context.exception)["error"])
        status.assert_not_called()
        run_ipa.assert_not_called()
        temporary_upload.assert_not_called()

    def test_preflight_rejects_cross_origin_and_nonempty_body_before_running_probe(self):
        with patch("server.get_readonly_preflight_report") as preflight:
            for request, expected_status in (
                (urllib.request.Request(self.base + "/preflight", method="GET"), 405),
                (make_preflight_request(self.base, origin="https://attacker.example"), 403),
                (make_preflight_request(self.base, data=b"untrusted", origin=self.base), 400),
            ):
                with self.subTest(expected_status=expected_status), \
                     self.assertRaises(urllib.error.HTTPError) as context:
                    urllib.request.urlopen(request, timeout=3)
                self.assertEqual(context.exception.code, expected_status)
            preflight.assert_not_called()

    def test_home_page_exposes_one_tap_preflight_without_a_launch_control(self):
        with urllib.request.urlopen(self.base + "/", timeout=3) as response:
            page = response.read().decode("utf-8")
        self.assertIn('id="run-preflight"', page)
        self.assertIn('fetch("/preflight", { method: "POST", cache: "no-store" })', page)
        self.assertIn("launch gate remains hard-disabled", page)
        self.assertNotIn('fetch("/launch"', page)


    def test_home_page_exposes_local_json_ipa_report_download(self):
        with urllib.request.urlopen(self.base + "/", timeout=3) as response:
            page = response.read().decode("utf-8")
        self.assertIn('id="ipa-availability" class="note warning" role="status"', page)
        self.assertIn('id="ipa-file" type="file" accept=".ipa,application/octet-stream" aria-label="Choose an iOS IPA file" disabled', page)
        self.assertIn('id="inspect-ipa" type="button" disabled', page)
        self.assertIn('fetch("/health", { cache: "no-store" })', page)
        self.assertIn("health.ipa_inspection === true", page)
        self.assertIn("health.ipa_inspection_reason", page)
        self.assertIn("File selection and upload are disabled.", page)
        self.assertIn('id="download-ipa-report" type="button" disabled', page)
        self.assertIn('downloadReportButton.addEventListener("click"', page)
        self.assertIn("JSON.stringify(lastIpaReport, null, 2)", page)
        self.assertIn('type: "application/json"', page)
        self.assertIn("URL.createObjectURL(reportBlob)", page)
        self.assertIn("ipaInput.files?.[0] !== file", page)
        self.assertIn('link.download = "ipa-inspection-report.json"', page)
        self.assertIn("The IPA itself is not included.", page)
        self.assertNotIn('fetch("/export"', page)

    def test_upload_returns_inspection_report_even_when_execution_is_disabled(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "smoke.ipa"
            make_test_ipa(path)
            payload = path.read_bytes()
        request = urllib.request.Request(
            self.base + "/analyze",
            data=payload,
            headers={
                "Content-Type": "application/octet-stream",
                "X-IPA-Filename": "smoke.ipa",
            },
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=5) as response:
            report = json.load(response)
        self.assertEqual(report["file"]["name"], "smoke.ipa")
        self.assertEqual(report["app"]["bundle_identifier"], "org.example.smoke")
        self.assertFalse(report["execution_assessment"]["can_launch_as_linux_app"])

    def test_rejects_invalid_archive_with_client_error(self):
        request = urllib.request.Request(
            self.base + "/analyze",
            data=b"not an IPA",
            headers={"Content-Type": "application/octet-stream"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as context:
            urllib.request.urlopen(request, timeout=5)
        self.assertEqual(context.exception.code, 422)
        self.assertIn("IPA", json.load(context.exception)["error"])

    def test_analysis_fails_closed_before_spooling_when_worker_isolation_is_unavailable(self):
        request = urllib.request.Request(
            self.base + "/analyze",
            data=b"bounded but untrusted upload",
            headers={"Content-Type": "application/octet-stream"},
            method="POST",
        )
        with patch("server.get_ipa_worker_status", return_value=ExecutionStatus(
            False, "required namespaces unavailable"
        )), patch("server.tempfile.NamedTemporaryFile") as mock_temp, \
             patch("server.analyze_ipa_in_worker") as mock_worker:
            with self.assertRaises(urllib.error.HTTPError) as context:
                urllib.request.urlopen(request, timeout=5)
        self.assertEqual(context.exception.code, 503)
        self.assertIn("namespaces unavailable", json.load(context.exception)["error"])
        mock_temp.assert_not_called()
        mock_worker.assert_not_called()


    def test_disabled_launch_replies_without_waiting_for_declared_upload_body(self):
        request = (
            b"POST /launch HTTP/1.1\r\n"
            + f"Host: 127.0.0.1:{self.httpd.server_port}\r\n".encode()
            + f"Origin: {self.base}\r\n".encode()
            + b"Content-Type: application/octet-stream\r\n"
            + b"Content-Length: 1048576\r\n"
            + b"Connection: close\r\n\r\n"
        )
        with socket.create_connection(self.httpd.server_address, timeout=3) as connection:
            connection.settimeout(3)
            connection.sendall(request)
            chunks = []
            while True:
                block = connection.recv(4096)
                if not block:
                    break
                chunks.append(block)
        response = b"".join(chunks)
        status_line = response.split(b"\r\n", 1)[0]
        self.assertIn(b" 501 ", status_line)
        self.assertIn(b"physical Minis", response)

    def test_launch_is_disabled_until_physical_minis_preflight_even_with_opt_in(self):
        request = urllib.request.Request(
            self.base + "/launch",
            data=b"not an IPA",
            headers={
                "Content-Type": "application/octet-stream",
                "X-IPA-Filename": "bad.ipa",
                "Origin": self.base,
                # A local process can forge these headers; they are not auth.
                "Sec-Fetch-Site": "same-origin",
            },
            method="POST",
        )
        with patch.dict(os.environ, {"OPEN_MINIS_ENABLE_NATIVE_EXECUTION": "1"}), \
             patch("server.get_execution_status", return_value=ExecutionStatus(
                 True, "mock preflight passed", 65534, 65534
             )) as mock_status, patch("server.run_ipa") as mock_run, \
             patch("server.tempfile.NamedTemporaryFile") as mock_temp:
            with self.assertRaises(urllib.error.HTTPError) as context:
                urllib.request.urlopen(request, timeout=5)
        self.assertEqual(context.exception.code, 501)
        self.assertIn("physical Minis", json.load(context.exception)["error"])
        mock_status.assert_not_called()
        mock_run.assert_not_called()
        mock_temp.assert_not_called()

    def test_launch_route_rejects_cross_origin_requests(self):
        request = urllib.request.Request(
            self.base + "/launch",
            data=b"not an IPA",
            headers={
                "Content-Type": "application/octet-stream",
                "X-IPA-Filename": "bad.ipa",
                "Origin": "https://attacker.example",
            },
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as context:
            urllib.request.urlopen(request, timeout=5)
        self.assertEqual(context.exception.code, 403)

    def test_launch_route_does_not_accept_mocked_physical_preflight_confirmation(self):
        request = urllib.request.Request(
            self.base + "/launch",
            data=b"synthetic package bytes",
            headers={
                "Content-Type": "application/octet-stream",
                "X-IPA-Filename": "mini%20smoke.ipa",
                "Origin": self.base,
            },
            method="POST",
        )
        with patch("server.get_execution_status", return_value=ExecutionStatus(
            True, "preflight passed", 65534, 65534
        )), patch("server.run_ipa") as mock_run, \
             patch("server.tempfile.NamedTemporaryFile") as mock_temp:
            with self.assertRaises(urllib.error.HTTPError) as context:
                urllib.request.urlopen(request, timeout=5)
        self.assertEqual(context.exception.code, 501)
        self.assertIn("physical Minis", json.load(context.exception)["error"])
        mock_run.assert_not_called()
        mock_temp.assert_not_called()


if __name__ == "__main__":
    unittest.main()
