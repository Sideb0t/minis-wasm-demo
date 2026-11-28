#!/usr/bin/env python3
"""Build a synthetic, dependency-free ARM64 iOS .app IPA for loader tests."""
from __future__ import annotations

import argparse
import plistlib
import struct
import zipfile
from pathlib import Path

from make_fixture import (
    CPU_TYPE_ARM64,
    DATA_FILEOFF,
    DATA_MARKER,
    DATA_VMADDR,
    ENTRY_OFFSET,
    PAGE_BYTES,
    TEXT_VMADDR,
)

MH_MAGIC_64 = 0xFEEDFACF
MH_EXECUTE = 2
LC_SEGMENT_64 = 0x19
LC_MAIN = 0x80000028
LC_BUILD_VERSION = 0x32


def _segment(name: bytes, vmaddr: int, vmsize: int, fileoff: int,
             filesize: int, maxprot: int, initprot: int) -> bytes:
    return struct.pack(
        "<II16sQQQQiiII",
        LC_SEGMENT_64, 72, name.ljust(16, b"\0"), vmaddr, vmsize,
        fileoff, filesize, maxprot, initprot, 0, 0,
    )


def make_executable() -> bytes:
    # movz w0, #42; ret x30. The entry returns without calling iOS APIs.
    code = struct.pack("<II", 0x52800540, 0xD65F03C0)
    commands = (
        _segment(b"__TEXT", TEXT_VMADDR, PAGE_BYTES, 0, PAGE_BYTES, 7, 5)
        + _segment(b"__DATA", DATA_VMADDR, PAGE_BYTES, DATA_FILEOFF, len(DATA_MARKER), 3, 3)
        + struct.pack("<IIQQ", LC_MAIN, 24, ENTRY_OFFSET, 0)
        + struct.pack("<IIIIII", LC_BUILD_VERSION, 24, 2, 0x000F0000, 0x00110000, 0)
    )
    header = struct.pack(
        "<IiiIIIII", MH_MAGIC_64, CPU_TYPE_ARM64, 0, MH_EXECUTE,
        4, len(commands), 0, 0,
    )
    text = bytearray(PAGE_BYTES)
    text[:len(header)] = header
    text[len(header):len(header) + len(commands)] = commands
    text[ENTRY_OFFSET:ENTRY_OFFSET + len(code)] = code
    return bytes(text) + DATA_MARKER


def make_ipa(path: Path) -> None:
    info = {
        "CFBundleExecutable": "MiniSmoke",
        "CFBundleIdentifier": "org.openminis.smoke",
        "CFBundleName": "MiniSmoke",
        "CFBundleDisplayName": "Mini Smoke",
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
        archive.writestr("Payload/MiniSmoke.app/MiniSmoke", make_executable())


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    make_ipa(args.output)
    print(f"Wrote synthetic dependency-free iOS ARM64 .app IPA: {args.output}")


if __name__ == "__main__":
    main()
