#!/usr/bin/env python3
"""Generate a synthetic two-segment ARM64 Mach-O MH_EXECUTE fixture."""
from __future__ import annotations

import argparse
import struct
from pathlib import Path

MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_ARM64 = 0x0100000C
MH_EXECUTE = 2
LC_SEGMENT_64 = 0x19
LC_MAIN = 0x80000028
PAGE_BYTES = 0x4000
TEXT_VMADDR = 0x100000000
DATA_VMADDR = TEXT_VMADDR + PAGE_BYTES
DATA_FILEOFF = PAGE_BYTES
ENTRY_OFFSET = 256
DATA_MARKER = b"DATA_SEGMENT_OK!"
CODE = struct.pack("<II", 0x52800540, 0xD65F03C0)  # movz w0, #42; ret x30
FIXTURE_BYTES = DATA_FILEOFF + len(DATA_MARKER)


def _segment(name: bytes, vmaddr: int, vmsize: int, fileoff: int,
             filesize: int, maxprot: int, initprot: int) -> bytes:
    return struct.pack(
        "<II16sQQQQiiII",
        LC_SEGMENT_64,
        72,
        name.ljust(16, b"\0"),
        vmaddr,
        vmsize,
        fileoff,
        filesize,
        maxprot,
        initprot,
        0,  # nsects: this fixture has no sections
        0,  # flags
    )


def make_fixture() -> bytes:
    text = bytearray(PAGE_BYTES)
    text[ENTRY_OFFSET:ENTRY_OFFSET + len(CODE)] = CODE
    data = DATA_MARKER
    commands = (
        _segment(b"__TEXT", TEXT_VMADDR, PAGE_BYTES, 0, PAGE_BYTES, 7, 5)
        + _segment(b"__DATA", DATA_VMADDR, PAGE_BYTES, DATA_FILEOFF, len(data), 3, 3)
        + struct.pack("<IIQQ", LC_MAIN, 24, ENTRY_OFFSET, 0)
    )
    header = struct.pack(
        "<IiiIIIII",
        MH_MAGIC_64,
        CPU_TYPE_ARM64,
        0,  # CPU_SUBTYPE_ARM64_ALL
        MH_EXECUTE,
        3,  # two LC_SEGMENT_64 commands + LC_MAIN
        len(commands),
        0,
        0,
    )
    image = header + commands + text[len(header) + len(commands):] + data
    if len(image) != FIXTURE_BYTES:
        raise AssertionError(f"fixture size mismatch: {len(image)} != {FIXTURE_BYTES}")
    # The file-backed __TEXT range starts at file offset zero. Preserve its
    # header/load commands and use the generated code at ENTRY_OFFSET.
    image = bytearray(image)
    image[ENTRY_OFFSET:ENTRY_OFFSET + len(CODE)] = CODE
    image[DATA_FILEOFF:] = data
    return bytes(image)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="where to write the synthetic Mach-O file")
    args = parser.parse_args()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    payload = make_fixture()
    args.output.write_bytes(payload)
    print(
        f"Wrote {len(payload)} bytes: ARM64 MH_EXECUTE with __TEXT + __DATA, "
        f"entry offset {ENTRY_OFFSET}, {len(DATA_MARKER)} initialized data bytes"
    )


if __name__ == "__main__":
    main()
