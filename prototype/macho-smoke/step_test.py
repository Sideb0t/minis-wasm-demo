#!/usr/bin/env python3
"""Interpret the exact generated two-segment fixture; not a native CPU test."""
from __future__ import annotations

import argparse
import struct
from pathlib import Path

from make_fixture import (
    CPU_TYPE_ARM64,
    DATA_FILEOFF,
    DATA_MARKER,
    DATA_VMADDR,
    ENTRY_OFFSET,
    FIXTURE_BYTES,
    LC_MAIN,
    LC_SEGMENT_64,
    MH_EXECUTE,
    MH_MAGIC_64,
    PAGE_BYTES,
    TEXT_VMADDR,
)

CODE = struct.pack("<II", 0x52800540, 0xD65F03C0)


def read_fixture(path: Path) -> tuple[bytes, int]:
    image = path.read_bytes()
    if len(image) != FIXTURE_BYTES:
        raise ValueError("expected the exact generated two-segment smoke image")
    if struct.unpack_from("<I", image, 0)[0] != MH_MAGIC_64:
        raise ValueError("not a little-endian Mach-O 64-bit image")
    if struct.unpack_from("<I", image, 4)[0] != CPU_TYPE_ARM64:
        raise ValueError("not an ARM64 Mach-O image")
    file_type, command_count, command_bytes = struct.unpack_from("<III", image, 12)
    if file_type != MH_EXECUTE or command_count != 3 or command_bytes != 168:
        raise ValueError("unsupported Mach-O header or load-command table")

    at = 32
    end = at + command_bytes
    segments: list[tuple[bytes, tuple[int, ...]]] = []
    entry = None
    while at < end:
        command, size = struct.unpack_from("<II", image, at)
        if size < 8 or size % 8 or at + size > end:
            raise ValueError("invalid load command")
        if command == LC_SEGMENT_64:
            if size != 72 or len(segments) >= 2:
                raise ValueError("unsupported segment table")
            name = image[at + 8:at + 24]
            values = struct.unpack_from("<QQQQiiII", image, at + 24)
            segments.append((name, values))
        elif command == LC_MAIN:
            if size != 24 or entry is not None:
                raise ValueError("unsupported entry-point command")
            entry, stack_size = struct.unpack_from("<QQ", image, at + 8)
            if stack_size != 0:
                raise ValueError("unexpected requested stack size")
        else:
            raise ValueError(f"unsupported load command 0x{command:x}")
        at += size

    expected = [
        (b"__TEXT".ljust(16, b"\0"), (TEXT_VMADDR, PAGE_BYTES, 0, PAGE_BYTES, 7, 5, 0, 0)),
        (b"__DATA".ljust(16, b"\0"), (DATA_VMADDR, PAGE_BYTES, DATA_FILEOFF,
                                       len(DATA_MARKER), 3, 3, 0, 0)),
    ]
    if at != end or segments != expected or entry != ENTRY_OFFSET:
        raise ValueError("expected exact __TEXT, __DATA, and LC_MAIN layout")
    if image[entry:entry + len(CODE)] != CODE:
        raise ValueError("fixture code is not exactly MOVZ W0,#42 followed by RET X30")
    if image[DATA_FILEOFF:] != DATA_MARKER:
        raise ValueError("unexpected __DATA contents")
    if PAGE_BYTES <= len(DATA_MARKER):
        raise ValueError("fixture must include a zero-fill tail in __DATA")
    return image, entry


def interpret(image: bytes, entry: int) -> tuple[int, int]:
    regs = [0] * 31
    pc = entry
    steps = 0
    for _ in range(8):
        if pc + 4 > PAGE_BYTES:
            raise ValueError("program counter left the file-backed __TEXT segment")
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
    print(
        f"MODEL_EXEC_OK result={result} steps={steps} segments=2 "
        "(software interpreter, not native ARM64 execution)"
    )


if __name__ == "__main__":
    main()
