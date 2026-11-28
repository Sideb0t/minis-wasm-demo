#!/usr/bin/env python3
"""HTTP-level tests for the local Minis server routes."""
import json
import os
import plistlib
import platform
import struct
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
import zipfile
from http.server import HTTPServer
from pathlib import Path
from unittest.mock import patch

from app_runner import APP_EXECUTABLE
from server import DemoHandler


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


class LocalServerTests(unittest.TestCase):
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

    def test_health_discloses_inspection_not_execution(self):
        with urllib.request.urlopen(self.base + "/health", timeout=3) as response:
            data = json.load(response)
        self.assertTrue(data["ipa_inspection"])
        self.assertEqual(
            data["ipa_execution"],
            platform.machine().lower() in ("aarch64", "arm64")
            and APP_EXECUTABLE.is_file()
            and os.access(APP_EXECUTABLE, os.X_OK),
        )
        self.assertIn("no Darwin or UIKit", data["ipa_execution_scope"])

    def test_upload_returns_inspection_report(self):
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

    def test_launch_route_refuses_non_aarch64_hosts(self):
        if platform.machine().lower() in ("aarch64", "arm64"):
            self.skipTest("this host can attempt only the explicitly supported ARM64 subset")
        request = urllib.request.Request(
            self.base + "/launch",
            data=b"not an IPA",
            headers={
                "Content-Type": "application/octet-stream",
                "X-IPA-Filename": "bad.ipa",
                "Origin": self.base,
            },
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as context:
            urllib.request.urlopen(request, timeout=5)
        self.assertEqual(context.exception.code, 501)
        self.assertIn("Linux/AArch64", json.load(context.exception)["error"])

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

    @patch("server.run_ipa", return_value={"app": {"display_name": "Mini Smoke"}, "return_value": 42})
    def test_launch_route_streams_to_runner_and_removes_temporary_ipa(self, mock_run):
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
        with urllib.request.urlopen(request, timeout=5) as response:
            result = json.load(response)
        self.assertEqual(result["return_value"], 42)
        self.assertEqual(result["app"]["display_name"], "Mini Smoke")
        mock_run.assert_called_once()
        temporary_path = Path(mock_run.call_args.args[0])
        self.assertEqual(mock_run.call_args.kwargs["display_filename"], "mini smoke.ipa")
        self.assertFalse(temporary_path.exists())


if __name__ == "__main__":
    unittest.main()
