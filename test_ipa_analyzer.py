#!/usr/bin/env python3
"""Dependency-free tests for the read-only IPA inspector."""
import plistlib
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

from ipa_analyzer import AnalysisError, analyze_ipa, inspect_macho


def make_macho(encrypted=False):
    platform = struct.pack("<IIIIII", 0x32, 24, 2, 0x00110000, 0x00120000, 0)
    crypt = struct.pack("<IIIIII", 0x2C, 24, 0, 0, 1 if encrypted else 0, 0)
    library = b"/System/Library/Frameworks/UIKit.framework/UIKit\0"
    command_size = (24 + len(library) + 7) & ~7
    load_library = struct.pack("<IIIIII", 0x0C, command_size, 24, 0, 0, 0)
    load_library += library + b"\0" * (command_size - 24 - len(library))
    commands = platform + crypt + load_library
    header = struct.pack(
        "<IiiIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 3, len(commands), 0, 0
    )
    return header + commands


def make_ipa(path, encrypted=False):
    info = {
        "CFBundleExecutable": "Demo",
        "CFBundleIdentifier": "org.example.demo",
        "CFBundleName": "Demo",
        "CFBundleDisplayName": "Demo App",
        "CFBundlePackageType": "APPL",
        "CFBundleShortVersionString": "1.2.3",
        "CFBundleVersion": "42",
        "MinimumOSVersion": "16.0",
    }
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("Payload/Demo.app/Info.plist", plistlib.dumps(info, fmt=plistlib.FMT_BINARY))
        archive.writestr("Payload/Demo.app/Demo", make_macho(encrypted))


class MachOInspectorTests(unittest.TestCase):
    def test_reads_thin_arm64_ios_binary_and_frameworks(self):
        payload = make_macho()
        result = inspect_macho(__import__("io").BytesIO(payload), len(payload))
        self.assertEqual(result["format"], "Mach-O")
        self.assertEqual(result["architectures"][0]["architecture"], "arm64")
        self.assertEqual(result["architectures"][0]["platform"], "iOS")
        self.assertEqual(result["architectures"][0]["minimum_os"], "17.0")
        self.assertFalse(result["architectures"][0]["encrypted"])
        self.assertIn("UIKit.framework/UIKit", result["architectures"][0]["linked_libraries"][0])

    def test_reads_universal_macho(self):
        thin = make_macho()
        table_size = 8 + 20
        fat = struct.pack(">II", 0xCAFEBABE, 1)
        fat += struct.pack(">IIIII", 0x0100000C, 0, table_size, len(thin), 0)
        fat += thin
        result = inspect_macho(__import__("io").BytesIO(fat), len(fat))
        self.assertTrue(result["universal"])
        self.assertEqual(result["architectures"][0]["architecture"], "arm64")


class IPAAnalyzerTests(unittest.TestCase):
    def test_reports_app_metadata_and_encryption(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "demo.ipa"
            make_ipa(path, encrypted=True)
            report = analyze_ipa(path)
            expected_size = path.stat().st_size
        self.assertEqual(report["app"]["display_name"], "Demo App")
        self.assertEqual(report["app"]["bundle_identifier"], "org.example.demo")
        self.assertEqual(report["app"]["minimum_os"], "17.0")
        self.assertEqual(report["main_executable"]["architectures"], ["arm64"])
        self.assertTrue(report["main_executable"]["encrypted"])
        self.assertFalse(report["execution_assessment"]["can_launch_as_linux_app"])
        self.assertEqual(report["file"]["size_bytes"], expected_size)

    def test_rejects_non_ipa_archive(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "not-an-ipa.zip"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("readme.txt", "not an app")
            with self.assertRaisesRegex(AnalysisError, "Info.plist"):
                analyze_ipa(path)

    def test_rejects_non_zip_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "broken.ipa"
            path.write_bytes(b"not a ZIP archive")
            with self.assertRaises(AnalysisError):
                analyze_ipa(path)


if __name__ == "__main__":
    unittest.main()
