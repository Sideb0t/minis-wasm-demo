#!/usr/bin/env python3
"""Dependency-free tests for the read-only IPA inspector."""
import io
import plistlib
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

from ipa_analyzer import AnalysisError, analyze_ipa, inspect_macho


def _dylib_command(command, name):
    raw = name.encode("utf-8") + b"\0"
    size = (24 + len(raw) + 7) & ~7
    return struct.pack("<IIIIII", command, size, 24, 0, 0, 0) + raw + b"\0" * (size - 24 - len(raw))


def _rpath_command(path):
    raw = path.encode("utf-8") + b"\0"
    size = (12 + len(raw) + 7) & ~7
    return struct.pack("<III", 0x8000001C, size, 12) + raw + b"\0" * (size - 12 - len(raw))


def make_macho(encrypted=False, dependencies=None, rpaths=(), dylib_id=None, file_type=2, cpu_type=0x0100000C):
    platform = struct.pack("<IIIIII", 0x32, 24, 2, 0x00110000, 0x00120000, 0)
    crypt = struct.pack("<IIIIII", 0x2C, 24, 0, 0, 1 if encrypted else 0, 0)
    if dependencies is None:
        dependencies = [(0x0C, "/System/Library/Frameworks/UIKit.framework/UIKit")]
    commands = [platform, crypt]
    commands.extend(_dylib_command(command, name) for command, name in dependencies)
    commands.extend(_rpath_command(path) for path in rpaths)
    if dylib_id is not None:
        commands.append(_dylib_command(0x0D, dylib_id))
    command_bytes = b"".join(commands)
    header = struct.pack(
        "<IiiIIIII", 0xFEEDFACF, cpu_type, 0, file_type,
        len(commands), len(command_bytes), 0, 0
    )
    return header + command_bytes


def make_ipa(path, encrypted=False, app_dependencies=None, app_rpaths=(), include_embedded=False,
             embedded_dylib_cpu_type=0x0100000C):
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
        archive.writestr(
            "Payload/Demo.app/Demo",
            make_macho(encrypted, dependencies=app_dependencies, rpaths=app_rpaths),
        )
        if include_embedded:
            framework_info = {
                "CFBundleExecutable": "DemoFramework",
                "CFBundleIdentifier": "org.example.demo.framework",
                "CFBundleName": "DemoFramework",
                "CFBundlePackageType": "FMWK",
            }
            archive.writestr(
                "Payload/Demo.app/Frameworks/Demo.framework/Info.plist",
                plistlib.dumps(framework_info, fmt=plistlib.FMT_BINARY),
            )
            archive.writestr(
                "Payload/Demo.app/Frameworks/Demo.framework/DemoFramework",
                make_macho(
                    dependencies=[],
                    dylib_id="@rpath/Demo.framework/DemoFramework",
                    file_type=6,
                ),
            )
            archive.writestr(
                "Payload/Demo.app/Frameworks/libSide.dylib",
                make_macho(
                    dependencies=[],
                    dylib_id="@rpath/libSide.dylib",
                    file_type=6,
                    cpu_type=embedded_dylib_cpu_type,
                ),
            )


class MachOInspectorTests(unittest.TestCase):
    def test_reads_thin_arm64_ios_binary_and_frameworks(self):
        payload = make_macho()
        result = inspect_macho(io.BytesIO(payload), len(payload))
        slice_info = result["architectures"][0]
        self.assertEqual(result["format"], "Mach-O")
        self.assertEqual(slice_info["architecture"], "arm64")
        self.assertEqual(slice_info["platform"], "iOS")
        self.assertEqual(slice_info["minimum_os"], "17.0")
        self.assertFalse(slice_info["encrypted"])
        self.assertIn("UIKit.framework/UIKit", slice_info["linked_libraries"][0])
        self.assertEqual(slice_info["dependencies"][0]["kind"], "load")
        self.assertEqual(slice_info["rpaths"], [])
        self.assertIsNone(slice_info["dylib_id"])

    def test_reads_runpaths_and_typed_dylib_commands(self):
        payload = make_macho(
            dependencies=[
                (0x80000018, "@rpath/Optional.dylib"),
                (0x8000001F, "@rpath/Reexport.framework/Reexport"),
            ],
            rpaths=["@executable_path/Frameworks"],
            dylib_id="@rpath/Demo.framework/Demo",
            file_type=6,
        )
        slice_info = inspect_macho(io.BytesIO(payload), len(payload))["architectures"][0]
        self.assertEqual(slice_info["dylib_id"], "@rpath/Demo.framework/Demo")
        self.assertEqual(slice_info["rpaths"], ["@executable_path/Frameworks"])
        self.assertEqual(
            slice_info["dependencies"],
            [
                {"install_name": "@rpath/Optional.dylib", "kind": "weak load"},
                {"install_name": "@rpath/Reexport.framework/Reexport", "kind": "re-export"},
            ],
        )

    def test_rejects_invalid_dylib_name_offset(self):
        payload = bytearray(make_macho())
        # Two 24-byte commands precede the LC_LOAD_DYLIB command.
        struct.pack_into("<I", payload, 32 + 24 + 24 + 8, 0xFFFF)
        with self.assertRaisesRegex(AnalysisError, "string offset"):
            inspect_macho(io.BytesIO(payload), len(payload))

    def test_reads_universal_macho(self):
        thin = make_macho()
        table_size = 8 + 20
        fat = struct.pack(">II", 0xCAFEBABE, 1)
        fat += struct.pack(">IIIII", 0x0100000C, 0, table_size, len(thin), 0)
        fat += thin
        result = inspect_macho(io.BytesIO(fat), len(fat))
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
        self.assertEqual(report["components"]["dependency_resolution"]["counts"]["system"], 1)

    def test_resolves_direct_app_dependencies_to_embedded_system_and_missing(self):
        dependencies = [
            (0x0C, "@rpath/Demo.framework/DemoFramework"),
            (0x0C, "@rpath/libSide.dylib"),
            (0x0C, "/System/Library/Frameworks/UIKit.framework/UIKit"),
            (0x80000018, "@rpath/NotBundled.dylib"),
        ]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "demo.ipa"
            make_ipa(
                path,
                app_dependencies=dependencies,
                app_rpaths=["@executable_path/Frameworks"],
                include_embedded=True,
                embedded_dylib_cpu_type=0x01000007,
            )
            report = analyze_ipa(path)
        resolution = report["components"]["dependency_resolution"]
        self.assertEqual(resolution["counts"], {
            "bundled": 2,
            "system": 1,
            "unresolved": 1,
            "ambiguous": 0,
        })
        self.assertEqual(resolution["scope"], "Direct load-command dependencies of the main app executable; not recursive.")
        self.assertEqual(report["main_executable"]["run_paths"], ["@executable_path/Frameworks"])
        bundled = [entry for entry in resolution["entries"] if entry["status"] == "bundled"]
        self.assertEqual(
            {entry["resolved_path"] for entry in bundled},
            {
                "Payload/Demo.app/Frameworks/Demo.framework/DemoFramework",
                "Payload/Demo.app/Frameworks/libSide.dylib",
            },
        )
        self.assertTrue(all(entry["resolved_binary_inspected"] for entry in bundled))
        arch_presence = {
            entry["install_name"]: entry["resolved_architecture_present"]
            for entry in bundled
        }
        self.assertTrue(arch_presence["@rpath/Demo.framework/DemoFramework"])
        self.assertFalse(arch_presence["@rpath/libSide.dylib"])
        self.assertEqual(report["components"]["standalone_dynamic_libraries_inspected"], 1)

    def test_does_not_resolve_rpath_dependency_from_install_id_without_a_run_path(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "demo.ipa"
            make_ipa(
                path,
                app_dependencies=[(0x0C, "@rpath/Demo.framework/DemoFramework")],
                include_embedded=True,
            )
            report = analyze_ipa(path)
        dependency = report["components"]["dependency_resolution"]["entries"][0]
        self.assertEqual(dependency["status"], "unresolved")
        self.assertIsNone(dependency["resolved_path"])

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
