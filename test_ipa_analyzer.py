#!/usr/bin/env python3
"""Dependency-free tests for the read-only IPA inspector."""
import io
import plistlib
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from dependency_graph import MAX_GRAPH_EDGES, resolve_dependency_graph
from ipa_analyzer import AnalysisError, analyze_ipa, inspect_macho


def _dylib_command(command, name):
    raw = name.encode("utf-8") + b"\0"
    size = (24 + len(raw) + 7) & ~7
    return struct.pack("<IIIIII", command, size, 24, 0, 0, 0) + raw + b"\0" * (size - 24 - len(raw))


def _rpath_command(path):
    raw = path.encode("utf-8") + b"\0"
    size = (12 + len(raw) + 7) & ~7
    return struct.pack("<III", 0x8000001C, size, 12) + raw + b"\0" * (size - 12 - len(raw))


def _segment_64(name, vmaddr, vmsize, fileoff, filesize, maxprot, initprot, sections=0):
    encoded_name = name.encode("ascii")[:16].ljust(16, b"\0")
    return struct.pack(
        "<II16sQQQQIIII", 0x19, 72 + sections * 80, encoded_name,
        vmaddr, vmsize, fileoff, filesize, maxprot, initprot, sections, 0,
    )


def _macho_with_commands(commands, trailing=b""):
    command_bytes = b"".join(commands)
    header = struct.pack(
        "<IiiIIIII", 0xFEEDFACF, 0x0100000C, 0, 2,
        len(commands), len(command_bytes), 0, 0,
    )
    return header + command_bytes + trailing


def _uleb128(value):
    output = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        output.append(byte | 0x80 if value else byte)
        if not value:
            return bytes(output)


def _export_trie(name, address):
    edge = name.encode("utf-8")
    prefix = b"\x00\x01" + edge + b"\x00"
    child_offset = len(prefix)
    while True:
        root = prefix + _uleb128(child_offset)
        if len(root) == child_offset:
            break
        child_offset = len(root)
    terminal = _uleb128(0) + _uleb128(address)
    return root + _uleb128(len(terminal)) + terminal + b"\x00"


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
             embedded_dylib_cpu_type=0x0100000C, framework_dependencies=(),
             framework_rpaths=(), dylib_dependencies=(), dylib_rpaths=()):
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
                    dependencies=framework_dependencies,
                    rpaths=framework_rpaths,
                    dylib_id="@rpath/Demo.framework/DemoFramework",
                    file_type=6,
                ),
            )
            archive.writestr(
                "Payload/Demo.app/Frameworks/libSide.dylib",
                make_macho(
                    dependencies=dylib_dependencies,
                    rpaths=dylib_rpaths,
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

    def test_reads_segments_entry_point_and_chained_fixup_metadata(self):
        trailing = b"\0" * 16
        main = struct.pack("<IIQQ", 0x80000028, 24, 144, 0)
        fixups = struct.pack("<IIII", 0x80000034, 16, 152, 8)
        total_size = 32 + 72 + len(main) + len(fixups) + len(trailing)
        segment = _segment_64("__TEXT", 0x100000000, 0x1000, 0, total_size, 7, 5)
        payload = _macho_with_commands([segment, main, fixups], trailing)
        slice_info = inspect_macho(io.BytesIO(payload), len(payload))["architectures"][0]

        self.assertEqual(slice_info["segments"], [{
            "name": "__TEXT",
            "vm_address": "0x100000000",
            "vm_size_bytes": 0x1000,
            "file_offset_bytes": 0,
            "file_size_bytes": total_size,
            "max_protection": "rwx",
            "initial_protection": "r-x",
            "section_count": 0,
        }])
        self.assertEqual(slice_info["entry_point"], {
            "file_offset_bytes": 144,
            "stack_size_bytes": 0,
            "segment": "__TEXT",
            "mapped": True,
            "executable": True,
            "vm_address": "0x100000090",
        })
        self.assertEqual(slice_info["dyld_fixups"]["model"], "chained")
        self.assertEqual(slice_info["dyld_fixups"]["chained"], [{
            "offset_bytes": 152,
            "size_bytes": 8,
        }])

    def test_reads_classic_dyld_info_ranges_and_empty_export_table(self):
        dyld_info = struct.pack(
            "<II10I", 0x80000022, 48,
            80, 4, 84, 4, 0, 0, 0, 0, 88, 4,
        )
        payload = _macho_with_commands([dyld_info], b"\0" * 12)
        slice_info = inspect_macho(io.BytesIO(payload), len(payload))["architectures"][0]

        self.assertEqual(slice_info["dyld_fixups"]["model"], "classic-opcodes")
        self.assertEqual(slice_info["dyld_fixups"]["classic_dyld_info"][0]["rebase"], {
            "offset_bytes": 80,
            "size_bytes": 4,
        })
        self.assertEqual(slice_info["dyld_fixups"]["classic_dyld_info"][0]["export"], {
            "offset_bytes": 88,
            "size_bytes": 4,
        })
        self.assertEqual(slice_info["dyld_fixups"]["decoded_export_count"], 0)
        self.assertTrue(slice_info["dyld_fixups"]["export_decode_complete"])

    def test_reads_export_trie_range(self):
        trie = _export_trie("_answer", 0x1234)
        exports = struct.pack("<IIII", 0x80000033, 16, 48, len(trie))
        payload = _macho_with_commands([exports], trie)
        slice_info = inspect_macho(io.BytesIO(payload), len(payload))["architectures"][0]
        self.assertEqual(slice_info["dyld_fixups"]["exports_trie"], [{
            "offset_bytes": 48,
            "size_bytes": len(trie),
        }])
        self.assertEqual(slice_info["dyld_fixups"]["decoded_export_count"], 1)
        self.assertEqual(slice_info["dyld_fixups"]["export_tables"][0]["sample_names"], ["_answer"])
        self.assertTrue(slice_info["dyld_fixups"]["export_decode_complete"])

    def test_analyze_ipa_decodes_exports_from_compressed_member(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "exports.ipa"
            make_ipa(path)
            with zipfile.ZipFile(path, "r") as source:
                members = {name: source.read(name) for name in source.namelist()}
            trie = _export_trie("_from_ipa", 0x80)
            command = struct.pack("<IIII", 0x80000033, 16, 48, len(trie))
            members["Payload/Demo.app/Demo"] = _macho_with_commands([command], trie)
            with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as target:
                for name, payload in members.items():
                    target.writestr(name, payload)
            report = analyze_ipa(path)

        fixups = report["components"]["bundle_details"][0]["binary"]["architectures"][0]["dyld_fixups"]
        self.assertEqual(fixups["decoded_export_count"], 1)
        self.assertEqual(fixups["export_tables"][0]["sample_names"], ["_from_ipa"])

    def test_decodes_exports_from_each_universal_slice_offset(self):
        trie = _export_trie("_fat_export", 0x40)
        command = struct.pack("<IIII", 0x80000033, 16, 48, len(trie))
        thin_arm64 = _macho_with_commands([command], trie)
        thin_x86 = bytearray(thin_arm64)
        struct.pack_into("<I", thin_x86, 4, 0x01000007)
        table_size = 8 + 2 * 20
        first_offset = table_size
        second_offset = first_offset + len(thin_arm64)
        fat = struct.pack(">II", 0xCAFEBABE, 2)
        fat += struct.pack(">IIIII", 0x0100000C, 0, first_offset, len(thin_arm64), 0)
        fat += struct.pack(">IIIII", 0x01000007, 3, second_offset, len(thin_x86), 0)
        fat += thin_arm64 + thin_x86

        slices = inspect_macho(io.BytesIO(fat), len(fat))["architectures"]

        self.assertEqual([item["architecture"] for item in slices], ["arm64", "x86_64"])
        self.assertEqual([item["dyld_fixups"]["decoded_export_count"] for item in slices], [1, 1])
        self.assertEqual(
            [item["dyld_fixups"]["export_tables"][0]["sample_names"] for item in slices],
            [["_fat_export"], ["_fat_export"]],
        )

    def test_malformed_export_trie_is_reported_without_aborting_inspection(self):
        malformed = b"\x05\x00"
        command = struct.pack("<IIII", 0x80000033, 16, 48, len(malformed))
        payload = _macho_with_commands([command], malformed)

        slice_info = inspect_macho(io.BytesIO(payload), len(payload))["architectures"][0]

        self.assertFalse(slice_info["dyld_fixups"]["export_decode_complete"])
        self.assertIn("extends beyond", slice_info["dyld_fixups"]["export_tables"][0]["error"])

    def test_rejects_chained_fixup_data_outside_file(self):
        command = struct.pack("<IIII", 0x80000034, 16, 1000, 4)
        payload = _macho_with_commands([command])
        with self.assertRaisesRegex(AnalysisError, "chained fixups.*outside"):
            inspect_macho(io.BytesIO(payload), len(payload))

    def test_rejects_lc_main_entry_outside_file(self):
        command = struct.pack("<IIQQ", 0x80000028, 24, 0xFFFFFFFFFFFFFFFF, 0)
        payload = _macho_with_commands([command])
        with self.assertRaisesRegex(AnalysisError, "LC_MAIN entry point.*outside"):
            inspect_macho(io.BytesIO(payload), len(payload))

    def test_rejects_classic_dyld_range_outside_file(self):
        command = struct.pack("<II10I", 0x22, 48, 80, 4, 0, 0, 0, 0, 0, 0, 0, 0)
        payload = _macho_with_commands([command])
        with self.assertRaisesRegex(AnalysisError, "dyld rebase.*outside"):
            inspect_macho(io.BytesIO(payload), len(payload))

    def test_rejects_segment_file_size_larger_than_virtual_size(self):
        segment = _segment_64("__TEXT", 0x100000000, 16, 0, 32, 7, 5)
        payload = _macho_with_commands([segment])
        with self.assertRaisesRegex(AnalysisError, "file size exceeds its virtual size"):
            inspect_macho(io.BytesIO(payload), len(payload))

    def test_rejects_truncated_segment_section_table(self):
        segment = bytearray(_segment_64("__TEXT", 0x100000000, 0x1000, 0, 32, 7, 5, sections=2))
        segment.extend(b"\0" * 80)
        struct.pack_into("<I", segment, 4, len(segment))
        payload = _macho_with_commands([bytes(segment)])
        with self.assertRaisesRegex(AnalysisError, "section table is truncated"):
            inspect_macho(io.BytesIO(payload), len(payload))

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
        self.assertIn("Recursively follows inspected bundled MH_DYLIB", resolution["scope"])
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

    def test_builds_recursive_framework_dylib_graph_with_path_macros(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "recursive.ipa"
            make_ipa(
                path,
                app_dependencies=[(0x0C, "@rpath/Demo.framework/DemoFramework")],
                app_rpaths=["@executable_path/Frameworks"],
                include_embedded=True,
                framework_dependencies=[
                    (0x0C, "@loader_path/../libSide.dylib"),
                    (0x80000018, "@executable_path/Frameworks/libSide.dylib"),
                    (0x8000001F, "@rpath/libSide.dylib"),
                ],
                dylib_dependencies=[(0x0C, "/usr/lib/libSystem.B.dylib")],
            )
            report = analyze_ipa(path)

        graph = report["components"]["dependency_resolution"]
        self.assertEqual(graph["counts"], {
            "bundled": 4,
            "system": 1,
            "unresolved": 0,
            "ambiguous": 0,
        })
        self.assertEqual(len(graph["nodes"]), 3)
        self.assertEqual(graph["total"], 5)
        framework_path = "Payload/Demo.app/Frameworks/Demo.framework/DemoFramework"
        dylib_path = "Payload/Demo.app/Frameworks/libSide.dylib"
        nested = [entry for entry in graph["entries"] if entry["from_path"] == framework_path]
        self.assertEqual(len(nested), 3)
        self.assertTrue(all(entry["resolved_path"] == dylib_path for entry in nested))
        self.assertEqual({entry["kind"] for entry in nested}, {"load", "weak load", "re-export"})
        self.assertEqual(
            next(entry for entry in graph["entries"] if entry["from_path"] == dylib_path)["status"],
            "system",
        )

    def test_terminates_dependency_cycles_without_retraversing_images(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "cycle.ipa"
            make_ipa(
                path,
                app_dependencies=[(0x0C, "@rpath/Demo.framework/DemoFramework")],
                app_rpaths=["@executable_path/Frameworks"],
                include_embedded=True,
                framework_dependencies=[(0x0C, "@rpath/libSide.dylib")],
                dylib_dependencies=[(0x0C, "@rpath/Demo.framework/DemoFramework")],
            )
            graph = analyze_ipa(path)["components"]["dependency_resolution"]

        self.assertEqual(graph["total"], 3)
        self.assertEqual(len(graph["nodes"]), 3)
        cycle_edges = [entry for entry in graph["entries"] if entry["cycle"]]
        self.assertEqual(len(cycle_edges), 1)
        self.assertIn("cycle", cycle_edges[0]["note"])

    def test_keeps_escape_and_backslash_install_names_unresolved(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "unsafe-paths.ipa"
            make_ipa(
                path,
                app_dependencies=[
                    (0x0C, "@rpath/../../Other.dylib"),
                    (0x0C, r"@rpath\\libSide.dylib"),
                    (0x0C, "/private/var/containers/Outside.dylib"),
                ],
                app_rpaths=["@executable_path/Frameworks"],
            )
            with zipfile.ZipFile(path, "a") as archive:
                archive.writestr("Payload/Other.dylib", make_macho(dependencies=[], file_type=6))
            graph = analyze_ipa(path)["components"]["dependency_resolution"]

        self.assertEqual(graph["counts"]["unresolved"], 3)
        self.assertTrue(all(entry["resolved_path"] is None for entry in graph["entries"]))

    def test_reports_duplicate_archive_member_as_ambiguous(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "duplicate.ipa"
            make_ipa(
                path,
                app_dependencies=[(0x0C, "@rpath/libSide.dylib")],
                app_rpaths=["@executable_path/Frameworks"],
                include_embedded=True,
            )
            with zipfile.ZipFile(path, "a") as archive:
                archive.writestr(
                    "Payload/Demo.app/Frameworks/libSide.dylib",
                    make_macho(dependencies=[], file_type=6),
                )
            graph = analyze_ipa(path)["components"]["dependency_resolution"]

        self.assertEqual(graph["counts"]["ambiguous"], 1)
        self.assertEqual(graph["entries"][0]["status"], "ambiguous")
        self.assertEqual(graph["nodes"], [{
            "path": "Payload/Demo.app/Demo",
            "architecture": "arm64",
            "file_type": "executable",
            "dylib_id": None,
            "dependency_count": 1,
        }])

    def test_caps_dependency_graph_edges(self):
        slice_info = {
            "architecture": "arm64",
            "file_type": "executable",
            "dependencies": [
                {"install_name": "/private/unknown/lib.dylib", "kind": "load"}
            ] * (MAX_GRAPH_EDGES + 7),
            "rpaths": [],
        }
        graph = resolve_dependency_graph(
            [slice_info],
            "Payload/Demo.app/Demo",
            "Payload/Demo.app",
            {},
            [],
            set(),
        )

        self.assertTrue(graph["truncated"])
        self.assertEqual(graph["total"], MAX_GRAPH_EDGES)
        self.assertEqual(len(graph["entries"]), MAX_GRAPH_EDGES)
        self.assertEqual(graph["counts"]["unresolved"], MAX_GRAPH_EDGES)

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

    def test_rejects_archive_path_traversal(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "traversal.ipa"
            make_ipa(path)
            with zipfile.ZipFile(path, "a") as archive:
                archive.writestr("Payload/Demo.app/../../outside", b"not extracted")
            with self.assertRaisesRegex(AnalysisError, "unsafe or over-deep archive path"):
                analyze_ipa(path)

    def test_rejects_oversized_archive_entry_before_reading_it(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "oversized-entry.ipa"
            make_ipa(path)
            with zipfile.ZipFile(path, "a") as archive:
                archive.writestr("Payload/Demo.app/oversized.bin", b"x" * 1024)
            with patch("ipa_analyzer.MAX_ARCHIVE_ENTRY_BYTES", 512):
                with self.assertRaisesRegex(AnalysisError, "entry larger than"):
                    analyze_ipa(path)

    def test_rejects_total_expanded_archive_limit(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "expanded-total.ipa"
            make_ipa(path)
            with patch("ipa_analyzer.MAX_ARCHIVE_EXPANDED_BYTES", 16):
                with self.assertRaisesRegex(AnalysisError, "expands beyond"):
                    analyze_ipa(path)

    def test_rejects_zip_bomb_like_compression_ratio(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "zip-bomb-like.ipa"
            make_ipa(path)
            with zipfile.ZipFile(path, "a", compression=zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("Payload/Demo.app/repetitive.bin", b"A" * (16 * 1024 * 1024 + 1))
            with patch("ipa_analyzer.MAX_COMPRESSION_RATIO", 2):
                with self.assertRaisesRegex(AnalysisError, "compression ratio"):
                    analyze_ipa(path)

    def test_rejects_archive_member_count_over_limit(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "many-members.ipa"
            make_ipa(path)
            with zipfile.ZipFile(path, "a") as archive:
                archive.writestr("Payload/Demo.app/resource", b"x")
            with patch("ipa_analyzer.MAX_ARCHIVE_MEMBERS", 2):
                with self.assertRaisesRegex(AnalysisError, "more than 2 archive entries"):
                    analyze_ipa(path)

    def test_rejects_non_zip_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "broken.ipa"
            path.write_bytes(b"not a ZIP archive")
            with self.assertRaises(AnalysisError):
                analyze_ipa(path)


if __name__ == "__main__":
    unittest.main()
