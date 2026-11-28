#!/usr/bin/env python3
"""Generate a tiny synthetic arm64 Mach-O MH_EXECUTE return-42 fixture."""
from __future__ import annotations

import argparse
import struct
from pathlib import Path

MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_ARM64 = 0x0100000C
MH_EXECUTE = 2
LC_SEGMENT_64 = 0x19
LC_MAIN = 0x80000028
TEXT_VMSIZE = 0x4000
ENTRY_OFFSET = 128

# AArch64 instruction words, encoded little-endian in the ARM64 Mach-O file.
CODE = struct.pack("<II", 0x52800540, 0xD65F03C0)  # movz w0, #42; ret x30


def make_fixture() -> bytes:
    file_size = ENTRY_OFFSET + len(CODE)
    header = struct.pack(
        "<IiiIIIII",
        MH_MAGIC_64,
        CPU_TYPE_ARM64,
        0,  # CPU_SUBTYPE_ARM64_ALL
        MH_EXECUTE,
        2,  # LC_SEGMENT_64 + LC_MAIN
        96,  # 72-byte segment command + 24-byte entry command
        0,
        0,
    )
    segment = struct.pack(
        "<II16sQQQQiiII",
        LC_SEGMENT_64,
        72,
        b"__TEXT\0".ljust(16, b"\0"),
        0x100000000,
        TEXT_VMSIZE,
        0,  # fileoff
        file_size,
        7,  # maxprot: read, write, execute (loader applies stricter final RX)
        5,  # initprot: read, execute
        0,  # nsects
        0,  # flags
    )
    main = struct.pack("<IIQQ", LC_MAIN, 24, ENTRY_OFFSET, 0)
    image = header + segment + main + CODE
    if len(image) != file_size:
        raise AssertionError(f"fixture size mismatch: {len(image)} != {file_size}")
    return image


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="where to write the synthetic Mach-O file")
    args = parser.parse_args()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    payload = make_fixture()
    args.output.write_bytes(payload)
    print(f"Wrote {len(payload)} bytes: ARM64 Mach-O MH_EXECUTE, entry offset {ENTRY_OFFSET}")


if __name__ == "__main__":
    main()
