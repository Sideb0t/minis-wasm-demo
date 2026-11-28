#!/usr/bin/env python3
"""Generate a tiny, exact ARM64 Mach-O app + dylib bundle for QEMU tests only."""
from __future__ import annotations

import argparse
import plistlib
import struct
from pathlib import Path

MH_MAGIC_64 = 0xFEEDFACF
CPU_ARM64 = 0x0100000C
MH_EXECUTE = 2
MH_DYLIB = 6
LC_SEGMENT_64 = 0x19
LC_ID_DYLIB = 0x0D
LC_DYLD_EXPORTS_TRIE = 0x80000033
LC_MAIN = 0x80000028
LC_BUILD_VERSION = 0x32
LC_ROUTINES_64 = 0x1A
LC_LOAD_DYLIB = 0x0C

PAGE = 0x4000
MAIN_BASE = 0x100000000
DYLIB_BASE = 0x200000000
ENTRY_OFFSET = 0x200
APP_PATH_OFFSET = 0x600
APP_SYMBOL_OFFSET = 0x640
ANSWER_OFFSET = 0x400
INSTALL_NAME = b"@rpath/libAnswer.dylib"
BUNDLE_RELATIVE_PATH = b"Frameworks/libAnswer.dylib"
SYMBOL = b"_fixture_answer"


def _uleb(value: int) -> bytes:
    if value < 0:
        raise ValueError("ULEB128 input must be non-negative")
    output = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            output.append(byte | 0x80)
        else:
            output.append(byte)
            return bytes(output)


def _adr(rd: int, pc: int, target: int) -> int:
    delta = target - pc
    if not -(1 << 20) <= delta < (1 << 20):
        raise ValueError("ADR target is outside the signed 21-bit byte range")
    immediate = delta & 0x1FFFFF
    return 0x10000000 | ((immediate & 0x3) << 29) | ((immediate >> 2) << 5) | rd


def _cbz_x0(pc: int, target: int) -> int:
    delta = target - pc
    if delta % 4 or not -(1 << 20) <= delta < (1 << 20):
        raise ValueError("CBZ target is not a representable instruction address")
    return 0xB4000000 | (((delta // 4) & 0x7FFFF) << 5)


def _b(pc: int, target: int) -> int:
    delta = target - pc
    if delta % 4 or not -(1 << 27) <= delta < (1 << 27):
        raise ValueError("B target is not a representable instruction address")
    return 0x14000000 | ((delta // 4) & 0x03FFFFFF)


def app_code() -> bytes:
    """ARM64 entry calls both API slots, then calls the dlsym result."""
    instructions = [
        0xA9BE7BFD,  # stp x29, x30, [sp, #-32]!
        0x910003FD,  # mov x29, sp
        0xA90153F3,  # stp x19, x20, [sp, #16]
        0xAA0003F3,  # mov x19, x0 (test runtime API table)
        None,        # adr x0, bundle-relative dylib path
        0x52800041,  # movz w1, #2 (the only accepted test mode)
        0xF9400270,  # ldr x16, [x19, #0] (Mach-O dlopen API slot)
        0xD63F0200,  # blr x16
        None,        # cbz x0, failed
        0xAA0003F4,  # mov x20, x0 (controlled handle)
        0xAA1403E0,  # mov x0, x20
        None,        # adr x1, exported symbol name
        0xF9400670,  # ldr x16, [x19, #8] (Mach-O dlsym API slot)
        0xD63F0200,  # blr x16
        None,        # cbz x0, failed
        0xD63F0000,  # blr x0 (call only the returned export-trie address)
        None,        # b done
        0x12800000,  # failed: movn w0, #0 -> -1
        0xA94153F3,  # done: ldp x19, x20, [sp, #16]
        0xA8C27BFD,  # ldp x29, x30, [sp], #32
        0xD65F03C0,  # ret
    ]
    failed_index = 17
    done_index = 18
    instructions[4] = _adr(0, ENTRY_OFFSET + 4 * 4, APP_PATH_OFFSET)
    instructions[8] = _cbz_x0(ENTRY_OFFSET + 8 * 4, ENTRY_OFFSET + failed_index * 4)
    instructions[11] = _adr(1, ENTRY_OFFSET + 11 * 4, APP_SYMBOL_OFFSET)
    instructions[14] = _cbz_x0(ENTRY_OFFSET + 14 * 4, ENTRY_OFFSET + failed_index * 4)
    instructions[16] = _b(ENTRY_OFFSET + 16 * 4, ENTRY_OFFSET + done_index * 4)
    return struct.pack("<" + "I" * len(instructions), *instructions)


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


def _dylib_command(command: int, name: bytes) -> bytes:
    encoded = name + b"\0"
    size = (24 + len(encoded) + 7) & ~7
    return struct.pack("<IIIIII", command, size, 24, 0, 0, 0) + encoded + bytes(size - 24 - len(encoded))


def _build_version() -> bytes:
    # Platform 2 is device iOS. Version values are deliberately synthetic.
    return struct.pack("<IIIIII", LC_BUILD_VERSION, 24, 2, 0x000F0000, 0x000F0000, 0)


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


def _export_trie(*, reexport: bool = False) -> bytes:
    if reexport:
        # Re-export ordinal 1, same name. The runtime must reject this image.
        terminal = bytes((0x08, 0x01, 0x00))
    else:
        terminal = bytes((0x00,)) + _uleb(ANSWER_OFFSET)
    child = _uleb(len(terminal)) + terminal + b"\0"
    root_without_offset = b"\0\x01" + SYMBOL + b"\0"
    child_offset = len(root_without_offset) + 1
    if child_offset >= 0x80:
        raise AssertionError("fixture child offset must fit a one-byte ULEB")
    return root_without_offset + _uleb(child_offset) + child


def make_app() -> bytes:
    commands = [
        _segment("__TEXT", MAIN_BASE, PAGE, 0, PAGE, 7, 5),
        struct.pack("<IIQQ", LC_MAIN, 24, ENTRY_OFFSET, 0),
        _build_version(),
    ]
    image = bytearray(PAGE)
    header = _header(MH_EXECUTE, commands)
    image[:len(header)] = header
    code = app_code()
    image[ENTRY_OFFSET:ENTRY_OFFSET + len(code)] = code
    image[APP_PATH_OFFSET:APP_PATH_OFFSET + len(BUNDLE_RELATIVE_PATH) + 1] = BUNDLE_RELATIVE_PATH + b"\0"
    image[APP_SYMBOL_OFFSET:APP_SYMBOL_OFFSET + len(SYMBOL) + 1] = SYMBOL + b"\0"
    return bytes(image)


def make_dylib(*, reexport: bool = False) -> bytes:
    exports = _export_trie(reexport=reexport)
    commands = [
        _segment("__TEXT", DYLIB_BASE, PAGE, 0, PAGE, 7, 5),
        _segment("__LINKEDIT", DYLIB_BASE + PAGE, PAGE, PAGE, len(exports), 1, 1),
        _dylib_command(LC_ID_DYLIB, INSTALL_NAME),
        struct.pack("<IIII", LC_DYLD_EXPORTS_TRIE, 16, PAGE, len(exports)),
        _build_version(),
    ]
    image = bytearray(PAGE + len(exports))
    header = _header(MH_DYLIB, commands)
    image[:len(header)] = header
    # mov w0, #1337; ret
    struct.pack_into("<II", image, ANSWER_OFFSET, 0x5280A720, 0xD65F03C0)
    image[PAGE:] = exports
    return bytes(image)


def write_bundle(bundle: Path, *, reexport: bool = False) -> tuple[Path, Path]:
    framework_dir = bundle / "Frameworks"
    framework_dir.mkdir(parents=True, exist_ok=True)
    app_path = bundle / "SyntheticApp"
    dylib_path = framework_dir / "libAnswer.dylib"
    app_path.write_bytes(make_app())
    dylib_path.write_bytes(make_dylib(reexport=reexport))
    info = {
        "CFBundleExecutable": "SyntheticApp",
        "CFBundleIdentifier": "org.openminis.synthetic.dlopen",
        "CFBundleName": "SyntheticApp",
        "CFBundlePackageType": "APPL",
        "CFBundleShortVersionString": "1.0",
        "CFBundleVersion": "1",
        "MinimumOSVersion": "15.0",
    }
    (bundle / "Info.plist").write_bytes(plistlib.dumps(info, fmt=plistlib.FMT_BINARY))
    return app_path, dylib_path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path, help="output path for SyntheticApp.app fixture")
    parser.add_argument("--reexport", action="store_true", help="emit an intentionally unsupported re-export terminal")
    args = parser.parse_args()
    app_path, dylib_path = write_bundle(args.bundle, reexport=args.reexport)
    print(f"Wrote test-only bundle: {args.bundle} ({app_path.stat().st_size} B app, {dylib_path.stat().st_size} B dylib)")


if __name__ == "__main__":
    main()
