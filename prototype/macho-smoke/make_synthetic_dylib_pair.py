#!/usr/bin/env python3
"""Build the exact synthetic MH_EXECUTE + MH_DYLIB pair used by QEMU tests.

These files are fixtures only. They are not extracted from or accepted as an
arbitrary iOS app; the paired C test runner validates their exact layout/code.
"""
from __future__ import annotations

import argparse
import plistlib
import struct
import zipfile
from pathlib import Path

MH_MAGIC_64 = 0xFEEDFACF
CPU_ARM64 = 0x0100000C
MH_EXECUTE = 2
MH_DYLIB = 6
LC_SEGMENT_64 = 0x19
LC_LOAD_DYLIB = 0x0C
LC_ID_DYLIB = 0x0D
LC_RPATH = 0x8000001C
LC_DYLD_EXPORTS_TRIE = 0x80000033
LC_DYLD_CHAINED_FIXUPS = 0x80000034
LC_MAIN = 0x80000028
LC_BUILD_VERSION = 0x32
PAGE = 0x4000
MAIN_BASE = 0x100000000
DYLIB_BASE = 0x200000000
MAIN_LINKEDIT_OFFSET = 2 * PAGE
DYLIB_LINKEDIT_OFFSET = PAGE
ENTRY_OFFSET = 0x300
ANSWER_OFFSET = 0x400
INSTALL_NAME = b"@rpath/libAnswer.dylib"
SYMBOL = b"answer"
FIXUP_BLOB_SIZE = 79
EXPORT_TRIE = bytes((0, 1)) + SYMBOL + bytes((0, 10, 3, 0, 0x80, 0x08, 0))
MAIN_CALL_CODE = struct.pack(
    "<6I",
    0xA9BF7BFD,  # stp x29, x30, [sp, #-16]!
    0x90000030,  # adrp x16, __DATA page (four pages forward)
    0xF9400210,  # ldr x16, [x16]
    0xD63F0200,  # blr x16
    0xA8C17BFD,  # ldp x29, x30, [sp], #16
    0xD65F03C0,  # ret
)
ANSWER_CODE = struct.pack("<II", 0x52800540, 0xD65F03C0)  # mov w0, #42; ret


def _segment(name: str, vmaddr: int, vmsize: int, fileoff: int,
             filesize: int, maxprot: int, initprot: int) -> bytes:
    return struct.pack(
        "<II16sQQQQiiII",
        LC_SEGMENT_64,
        72,
        name.encode("ascii").ljust(16, b"\0"),
        vmaddr,
        vmsize,
        fileoff,
        filesize,
        maxprot,
        initprot,
        0,
        0,
    )


def _string_command(command: int, value: bytes) -> bytes:
    encoded = value + b"\0"
    size = (24 + len(encoded) + 7) & ~7
    return struct.pack("<IIIIII", command, size, 24, 0, 0, 0) + encoded + bytes(size - 24 - len(encoded))


def _rpath_command(value: bytes) -> bytes:
    encoded = value + b"\0"
    size = (12 + len(encoded) + 7) & ~7
    return struct.pack("<III", LC_RPATH, size, 12) + encoded + bytes(size - 12 - len(encoded))


def _build_version() -> bytes:
    # Platform 2 is device iOS. The version values are deliberately synthetic.
    return struct.pack("<IIIIII", LC_BUILD_VERSION, 24, 2, 0x000D0000, 0x000D0000, 0)


def _header(file_type: int, commands: list[bytes]) -> bytes:
    command_bytes = b"".join(commands)
    return struct.pack(
        "<IiiIIIII",
        MH_MAGIC_64,
        CPU_ARM64,
        0,
        file_type,
        len(commands),
        len(command_bytes),
        0,
        0,
    ) + command_bytes


def _chained_fixups() -> bytes:
    # dyld_chained_fixups_header: 3 segment slots; one 4-byte import table row;
    # the row's library ordinal is 1, and its symbol-name offset is zero.
    starts_offset = 28
    segment_record_offset = 16
    segment_record = struct.pack(
        "<IHHQIHH",
        24,       # starts-in-segment size
        PAGE,
        6,        # DYLD_CHAINED_PTR_64_OFFSET
        PAGE,     # __DATA's offset from the image base
        0,        # max_valid_pointer
        1,        # page_count
        0,        # page_start: pointer at start of __DATA page
    )
    starts = struct.pack("<IIII", 3, 0, segment_record_offset, 0) + segment_record
    imports_offset = starts_offset + len(starts)
    symbols_offset = imports_offset + 4
    header = struct.pack(
        "<7I", 0, starts_offset, imports_offset, symbols_offset, 1, 1, 0
    )
    blob = header + starts + struct.pack("<I", 1) + SYMBOL + b"\0"
    if len(blob) != FIXUP_BLOB_SIZE:
        raise AssertionError(f"fixup blob size mismatch: {len(blob)}")
    return blob


def make_pair() -> tuple[bytes, bytes]:
    fixups = _chained_fixups()
    main_commands = [
        _segment("__TEXT", MAIN_BASE, PAGE, 0, PAGE, 7, 5),
        _segment("__DATA", MAIN_BASE + PAGE, PAGE, PAGE, 8, 3, 3),
        _segment("__LINKEDIT", MAIN_BASE + 2 * PAGE, PAGE, 2 * PAGE, len(fixups), 1, 1),
        _string_command(LC_LOAD_DYLIB, INSTALL_NAME),
        _rpath_command(b"@executable_path/Frameworks"),
        struct.pack("<IIQQ", LC_MAIN, 24, ENTRY_OFFSET, 0),
        _build_version(),
        struct.pack("<IIII", LC_DYLD_CHAINED_FIXUPS, 16, MAIN_LINKEDIT_OFFSET, len(fixups)),
    ]
    main = bytearray(MAIN_LINKEDIT_OFFSET + len(fixups))
    main[:32 + sum(map(len, main_commands))] = _header(MH_EXECUTE, main_commands)
    main[ENTRY_OFFSET:ENTRY_OFFSET + len(MAIN_CALL_CODE)] = MAIN_CALL_CODE
    # The pointer is a chained bind (bit 63) for import-table index zero.
    struct.pack_into("<Q", main, PAGE, 1 << 63)
    main[MAIN_LINKEDIT_OFFSET:] = fixups

    dylib_commands = [
        _segment("__TEXT", DYLIB_BASE, PAGE, 0, PAGE, 7, 5),
        _segment("__LINKEDIT", DYLIB_BASE + PAGE, PAGE, PAGE, len(EXPORT_TRIE), 1, 1),
        _string_command(LC_ID_DYLIB, INSTALL_NAME),
        struct.pack("<IIII", LC_DYLD_EXPORTS_TRIE, 16, DYLIB_LINKEDIT_OFFSET, len(EXPORT_TRIE)),
        _build_version(),
    ]
    dylib = bytearray(DYLIB_LINKEDIT_OFFSET + len(EXPORT_TRIE))
    dylib[:32 + sum(map(len, dylib_commands))] = _header(MH_DYLIB, dylib_commands)
    dylib[ANSWER_OFFSET:ANSWER_OFFSET + len(ANSWER_CODE)] = ANSWER_CODE
    dylib[DYLIB_LINKEDIT_OFFSET:] = EXPORT_TRIE
    return bytes(main), bytes(dylib)


def write_pair(directory: Path) -> tuple[Path, Path]:
    directory.mkdir(parents=True, exist_ok=True)
    main, dylib = make_pair()
    main_path = directory / "synthetic-main.macho"
    dylib_path = directory / "libAnswer.dylib"
    main_path.write_bytes(main)
    dylib_path.write_bytes(dylib)
    return main_path, dylib_path


def write_ipa(path: Path) -> Path:
    """Write a synthetic fixture IPA; it is not a general iOS app package."""
    main, dylib = make_pair()
    info = {
        "CFBundleExecutable": "MiniSmoke",
        "CFBundleIdentifier": "org.openminis.synthetic-pair",
        "CFBundleName": "MiniSmoke",
        "CFBundleDisplayName": "Synthetic Pair",
        "CFBundlePackageType": "APPL",
        "CFBundleShortVersionString": "1.0",
        "CFBundleVersion": "1",
        "MinimumOSVersion": "15.0",
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(
            "Payload/MiniSmoke.app/Info.plist",
            plistlib.dumps(info, fmt=plistlib.FMT_BINARY),
        )
        archive.writestr("Payload/MiniSmoke.app/MiniSmoke", main)
        archive.writestr("Payload/MiniSmoke.app/Frameworks/libAnswer.dylib", dylib)
    return path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output_directory", type=Path)
    args = parser.parse_args()
    main_path, dylib_path = write_pair(args.output_directory)
    print(f"Wrote fixture-only pair: {main_path.name} ({main_path.stat().st_size} B), "
          f"{dylib_path.name} ({dylib_path.stat().st_size} B)")


if __name__ == "__main__":
    main()
