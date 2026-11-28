#!/usr/bin/env python3
"""HTTP-level tests for the local Minis server routes."""
import json
import plistlib
import struct
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
import zipfile
from http.server import HTTPServer
from pathlib import Path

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
        self.assertFalse(data["ipa_execution"])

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


if __name__ == "__main__":
    unittest.main()
