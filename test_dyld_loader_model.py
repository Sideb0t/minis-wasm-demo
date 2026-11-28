#!/usr/bin/env python3
"""Tests for the no-execution, bytearray-only synthetic dylib loader model."""
from __future__ import annotations

import io
import struct
import sys
import unittest
import zipfile
from pathlib import Path

from dyld_loader_model import SyntheticDyldLoadError, load_synthetic_images

SYNTHETIC_FIXTURE_DIR = Path(__file__).resolve().parent / "prototype" / "macho-smoke"
sys.path.insert(0, str(SYNTHETIC_FIXTURE_DIR))
from make_synthetic_dylib_pair import (  # noqa: E402
    DYLIB_BASE as PAIR_DYLIB_BASE,
    INSTALL_NAME as PAIR_INSTALL_NAME,
    MAIN_BASE as PAIR_MAIN_BASE,
    make_pair,
)

MAGIC_64 = 0xFEEDFACF
CPU_ARM64 = 0x0100000C
LC_SEGMENT_64 = 0x19
LC_LOAD_DYLIB = 0x0C
LC_ID_DYLIB = 0x0D
LC_BUILD_VERSION = 0x32
LC_MAIN = 0x80000028
LC_DYLD_CHAINED_FIXUPS = 0x80000034
LC_DYLD_EXPORTS_TRIE = 0x80000033
PAGE = 0x1000
ROOT_BASE = 0x100000000
DYLIB_BASE = 0x200000000
LIBRARY_ID = "@rpath/libAnswer.dylib"


def _uleb(value: int) -> bytes:
    output = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        output.append(byte | 0x80 if value else byte)
        if not value:
            return bytes(output)


def _export_trie(name: str, address: int) -> bytes:
    edge = name.encode("utf-8")
    prefix = b"\x00\x01" + edge + b"\x00"
    child_offset = len(prefix)
    while True:
        root = prefix + _uleb(child_offset)
        if len(root) == child_offset:
            break
        child_offset = len(root)
    terminal = _uleb(0) + _uleb(address)
    return root + _uleb(len(terminal)) + terminal + b"\x00"


def _segment(name: str, vmaddr: int, fileoff: int, filesize: int,
             initprot: int, maxprot: int | None = None) -> bytes:
    return struct.pack(
        "<II16sQQQQiiII",
        LC_SEGMENT_64,
        72,
        name.encode("ascii").ljust(16, b"\0"),
        vmaddr,
        PAGE,
        fileoff,
        filesize,
        initprot if maxprot is None else maxprot,
        initprot,
        0,
        0,
    )


def _string_command(command: int, name: str) -> bytes:
    encoded = name.encode("utf-8") + b"\0"
    size = (24 + len(encoded) + 7) & ~7
    header = struct.pack("<IIIIII", command, size, 24, 0, 0, 0)
    return header + encoded + b"\0" * (size - len(header) - len(encoded))


def _chained_blob() -> bytes:
    starts_offset = 28
    segment_record_offset = 16
    segment_record = struct.pack(
        "<IHHQIHH",
        24,
        PAGE,
        6,
        PAGE,
        0,
        1,
        0,
    )
    starts = struct.pack("<IIII", 3, 0, segment_record_offset, 0) + segment_record
    imports_offset = starts_offset + len(starts)
    symbols_offset = imports_offset + 4
    header = struct.pack(
        "<7I", 0, starts_offset, imports_offset, symbols_offset, 1, 1, 0
    )
    return header + starts + struct.pack("<I", 1) + b"answer\0"


def _mach_o(file_type: int, commands: list[bytes], image_size: int) -> bytearray:
    command_bytes = b"".join(commands)
    header = struct.pack(
        "<IiiIIIII",
        MAGIC_64,
        CPU_ARM64,
        0,
        file_type,
        len(commands),
        len(command_bytes),
        0,
        0,
    )
    image = bytearray(image_size)
    image[:len(header + command_bytes)] = header + command_bytes
    return image


def make_main_image(*, dependency: str = LIBRARY_ID) -> bytes:
    blob = _chained_blob()
    commands = [
        _segment("__TEXT", ROOT_BASE, 0, PAGE, 5, 7),
        _segment("__DATA", ROOT_BASE + PAGE, PAGE, PAGE, 3),
        _segment("__LINKEDIT", ROOT_BASE + 2 * PAGE, 2 * PAGE, PAGE, 1),
        _string_command(LC_LOAD_DYLIB, dependency),
        struct.pack("<IIQQ", LC_MAIN, 24, 0x100, 0),
        struct.pack("<IIII", LC_BUILD_VERSION, 24, 2, 0x000D0000)
        + struct.pack("<II", 0x000D0000, 0),
        struct.pack("<IIII", LC_DYLD_CHAINED_FIXUPS, 16, 2 * PAGE, len(blob)),
    ]
    image = _mach_o(2, commands, 3 * PAGE)
    struct.pack_into("<Q", image, PAGE, 1 << 63)
    image[2 * PAGE:2 * PAGE + len(blob)] = blob
    return bytes(image)


def make_dylib(*, install_name: str = LIBRARY_ID, trie: bytes | None = None) -> bytes:
    export_data = _export_trie("answer", 0x200) if trie is None else trie
    commands = [
        _segment("__TEXT", DYLIB_BASE, 0, PAGE, 5, 7),
        _segment("__LINKEDIT", DYLIB_BASE + PAGE, PAGE, PAGE, 1),
        _string_command(LC_ID_DYLIB, install_name),
        struct.pack("<IIII", LC_DYLD_EXPORTS_TRIE, 16, PAGE, len(export_data)),
        struct.pack("<IIII", LC_BUILD_VERSION, 24, 2, 0x000D0000)
        + struct.pack("<II", 0x000D0000, 0),
    ]
    image = _mach_o(6, commands, 2 * PAGE)
    image[PAGE:PAGE + len(export_data)] = export_data
    return bytes(image)


class SyntheticDylibLoaderTests(unittest.TestCase):
    def test_maps_embedded_dylib_and_resolves_chained_import_without_execution(self):
        ipa_bytes = io.BytesIO()
        with zipfile.ZipFile(ipa_bytes, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("Payload/Demo.app/Demo", make_main_image())
            archive.writestr("Payload/Demo.app/Frameworks/libAnswer.dylib", make_dylib())
        with zipfile.ZipFile(io.BytesIO(ipa_bytes.getvalue()), "r") as archive:
            loaded = load_synthetic_images(
                archive.read("Payload/Demo.app/Demo"),
                {LIBRARY_ID: archive.read("Payload/Demo.app/Frameworks/libAnswer.dylib")},
                {"@main": ROOT_BASE, LIBRARY_ID: DYLIB_BASE},
            )

        main = loaded["@main"]
        dylib = loaded[LIBRARY_ID]
        self.assertEqual(dylib.file_type, "dylib")
        self.assertEqual(dylib.symbol_table.exports[0]["name"], "answer")
        self.assertEqual(len(main.applied_fixups), 1)
        self.assertEqual(main.segment("__DATA").data[:8], (DYLIB_BASE + 0x200).to_bytes(8, "little"))

    def test_qemu_pair_fixture_resolves_ordinal_one_to_exact_export(self):
        main_image, dylib_image = make_pair()
        install_name = PAIR_INSTALL_NAME.decode("ascii")
        loaded = load_synthetic_images(
            main_image,
            {install_name: dylib_image},
            {"@main": PAIR_MAIN_BASE, install_name: PAIR_DYLIB_BASE},
        )
        self.assertEqual(
            loaded["@main"].segment("__DATA").data[:8],
            (PAIR_DYLIB_BASE + 0x400).to_bytes(8, "little"),
        )

    def test_rejects_missing_embedded_dependency(self):
        with self.assertRaisesRegex(SyntheticDyldLoadError, "were not supplied"):
            load_synthetic_images(make_main_image(), {})

    def test_rejects_overlapping_loaded_images(self):
        with self.assertRaisesRegex(SyntheticDyldLoadError, "overlaps an already loaded image"):
            load_synthetic_images(
                make_main_image(),
                {LIBRARY_ID: make_dylib()},
                {"@main": ROOT_BASE, LIBRARY_ID: ROOT_BASE + PAGE},
            )

    def test_rejects_malformed_export_trie_even_if_inspection_can_report_it(self):
        with self.assertRaisesRegex(SyntheticDyldLoadError, "export trie is invalid"):
            load_synthetic_images(
                make_main_image(),
                {LIBRARY_ID: make_dylib(trie=b"\x05\x00")},
                {"@main": ROOT_BASE, LIBRARY_ID: DYLIB_BASE},
            )

    def test_rejects_embedded_image_key_that_disagrees_with_install_id(self):
        with self.assertRaisesRegex(SyntheticDyldLoadError, "does not match LC_ID_DYLIB"):
            load_synthetic_images(
                make_main_image(),
                {"@rpath/not-answer.dylib": make_dylib()},
                {"@main": ROOT_BASE, "@rpath/not-answer.dylib": DYLIB_BASE},
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
