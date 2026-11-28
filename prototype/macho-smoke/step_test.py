#!/usr/bin/env python3
"""Interpret only MOVZ W0,#imm16 and RET X30 in the local test fixture."""
from __future__ import annotations

import argparse
import struct
from pathlib import Path

MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_ARM64 = 0x0100000C
LC_SEGMENT_64 = 0x19
LC_MAIN = 0x80000028
EXPECTED_SIZE = 136
EXPECTED_ENTRY = 128


def read_fixture(path: Path) -> tuple[bytes, int]:
    image = path.read_bytes()
    if len(image) != EXPECTED_SIZE:
        raise ValueError("expected the exact 136-byte synthetic smoke image")
    if struct.unpack_from("<I", image, 0)[0] != MH_MAGIC_64:
        raise ValueError("not a little-endian Mach-O 64-bit image")
    if struct.unpack_from("<I", image, 4)[0] != CPU_TYPE_ARM64:
        raise ValueError("not an ARM64 Mach-O image")
    file_type, command_count, command_bytes = struct.unpack_from("<III", image, 12)
    if file_type != 2 or command_count != 2 or command_bytes != 96:
        raise ValueError("unsupported Mach-O header or load-command table")

    at = 32
    end = at + command_bytes
    segment_seen = False
    entry = None
    while at < end:
        command, size = struct.unpack_from("<II", image, at)
        if size < 8 or at + size > end:
            raise ValueError("invalid load command")
        if command == LC_SEGMENT_64:
            if segment_seen or size != 72 or image[at + 8:at + 24].rstrip(b"\0") != b"__TEXT":
                raise ValueError("unsupported segment table")
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", image, at + 24)
            maxprot, initprot, nsects, flags = struct.unpack_from("<iiII", image, at + 56)
            if (vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, flags) != (
                0x100000000, 0x4000, 0, len(image), 7, 5, 0, 0
            ):
                raise ValueError("unexpected test segment layout")
            segment_seen = True
        elif command == LC_MAIN:
            if entry is not None or size != 24:
                raise ValueError("unsupported entry-point command")
            entry, stack_size = struct.unpack_from("<QQ", image, at + 8)
            if stack_size != 0:
                raise ValueError("unexpected stack size")
        else:
            raise ValueError(f"unsupported load command 0x{command:x}")
        at += size
    if at != end or not segment_seen or entry != EXPECTED_ENTRY:
        raise ValueError("expected one __TEXT segment and LC_MAIN at offset 128")
    if image[entry:entry + 8] != struct.pack("<II", 0x52800540, 0xD65F03C0):
        raise ValueError("fixture code is not exactly MOVZ W0,#42 followed by RET X30")
    return image, entry


def interpret(image: bytes, entry: int) -> tuple[int, int]:
    regs = [0] * 31
    pc = entry
    steps = 0
    for _ in range(8):
        if pc + 4 > len(image):
            raise ValueError("program counter left the file-backed test segment")
        (instruction,) = struct.unpack_from("<I", image, pc)
        steps += 1
        if instruction == 0xD65F03C0:  # RET X30: halt at the test harness sentinel
            return regs[0] & 0xFFFFFFFF, steps
        # MOVZ Wd, #imm16, LSL #0: 0x52800000, one supported AArch64 opcode.
        if instruction & 0x7F800000 == 0x52800000:
            destination = instruction & 0x1F
            shift = ((instruction >> 21) & 0x3) * 16
            immediate = (instruction >> 5) & 0xFFFF
            if destination != 0 or shift != 0:
                raise ValueError("only MOVZ W0,#imm16 is implemented")
            regs[destination] = immediate
            pc += 4
            continue
        raise ValueError(f"unsupported ARM64 instruction 0x{instruction:08x} at file offset {pc}")
    raise ValueError("instruction limit exceeded")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    args = parser.parse_args()
    image, entry = read_fixture(args.image)
    result, steps = interpret(image, entry)
    if result != 42:
        raise SystemExit(f"test failed: expected 42, got {result}")
    print(f"MODEL_EXEC_OK result={result} steps={steps} (software interpreter, not native ARM64 execution)")


if __name__ == "__main__":
    main()
