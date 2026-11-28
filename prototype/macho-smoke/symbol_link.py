#!/usr/bin/env python3
"""Link exactly two generated ARM64 Mach-O MH_OBJECT smoke fixtures.

This is deliberately not a general Mach-O linker: it accepts one caller object
with one undefined external `_answer` and one provider object defining that
symbol, then applies one ARM64_RELOC_BRANCH26 to a whitelisted synthetic image.
"""
from __future__ import annotations

import argparse
import struct
from pathlib import Path

from make_fixture import ENTRY_OFFSET, TEXT_VMADDR, make_fixture

MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_ARM64 = 0x0100000C
MH_OBJECT = 1
LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x2
ARM64_RELOC_BRANCH26 = 2
N_UNDF = 0x0
N_SECT = 0x0E
N_EXT = 0x01
SECTION_FLAGS = 0x80000400  # S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS
HEADER_BYTES = 32
SEGMENT_COMMAND_BYTES = 72 + 80
SYMTAB_COMMAND_BYTES = 24
COMMAND_BYTES = SEGMENT_COMMAND_BYTES + SYMTAB_COMMAND_BYTES
SECTION_FILEOFF = HEADER_BYTES + COMMAND_BYTES
SYMBOL_NAME = "_answer"
BRANCH_OPCODE = 0x14000000
BRANCH_MASK = 0xFC000000
NOP = 0xD503201F
RETURN = 0xD65F03C0
PROVIDER_CODE = struct.pack("<II", 0x52800540, RETURN)  # movz w0, #42; ret x30
CALLER_CODE = struct.pack("<II", BRANCH_OPCODE, NOP)  # b _answer; nop (tail branch)
LINKED_CODE_BYTES = len(CALLER_CODE) + len(PROVIDER_CODE)


class LinkError(ValueError):
    """The input is outside this exact synthetic linker fixture."""


def _symbol_string(name: str) -> bytes:
    try:
        encoded = name.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError("fixture symbol names must be ASCII") from exc
    if not encoded or b"\0" in encoded:
        raise ValueError("fixture symbol names must be nonempty and contain no NUL")
    return b"\0" + encoded + b"\0"


def make_object(role: str, symbol_name: str = SYMBOL_NAME) -> bytes:
    """Create the exact caller or provider MH_OBJECT used by the smoke test."""
    if role not in {"caller", "provider"}:
        raise ValueError("role must be 'caller' or 'provider'")
    string_table = _symbol_string(symbol_name)
    code = CALLER_CODE if role == "caller" else PROVIDER_CODE
    reloc_count = 1 if role == "caller" else 0
    relocation_offset = SECTION_FILEOFF + len(code) if reloc_count else 0
    relocation_bytes = b""
    if reloc_count:
        # r_address=0, symbol index=0, pcrel=1, length=2 (32-bit),
        # external=1, type=ARM64_RELOC_BRANCH26.
        relocation_info = (1 << 24) | (2 << 25) | (1 << 27) | (ARM64_RELOC_BRANCH26 << 28)
        relocation_bytes = struct.pack("<iI", 0, relocation_info)
    symbol_offset = SECTION_FILEOFF + len(code) + len(relocation_bytes)
    string_offset = symbol_offset + 16
    symbol_type = (N_EXT | N_UNDF) if role == "caller" else (N_EXT | N_SECT)
    symbol_section = 0 if role == "caller" else 1
    symbol_value = 0

    section = struct.pack(
        "<16s16sQQIIIIIIII",
        b"__text".ljust(16, b"\0"),
        b"__TEXT".ljust(16, b"\0"),
        0,
        len(code),
        SECTION_FILEOFF,
        2,  # 4-byte alignment
        relocation_offset,
        reloc_count,
        SECTION_FLAGS,
        0,
        0,
        0,
    )
    segment = struct.pack(
        "<II16sQQQQiiII",
        LC_SEGMENT_64,
        SEGMENT_COMMAND_BYTES,
        b"__TEXT".ljust(16, b"\0"),
        0,
        len(code),
        SECTION_FILEOFF,
        len(code),
        7,
        7,
        1,
        0,
    ) + section
    symtab = struct.pack(
        "<IIIIII",
        LC_SYMTAB,
        SYMTAB_COMMAND_BYTES,
        symbol_offset,
        1,
        string_offset,
        len(string_table),
    )
    header = struct.pack(
        "<IiiIIIII",
        MH_MAGIC_64,
        CPU_TYPE_ARM64,
        0,
        MH_OBJECT,
        2,
        COMMAND_BYTES,
        0,
        0,
    )
    symbol = struct.pack("<IBBHQ", 1, symbol_type, symbol_section, 0, symbol_value)
    image = header + segment + symtab + code + relocation_bytes + symbol + string_table
    if len(image) != string_offset + len(string_table):
        raise AssertionError("generated Mach-O object has an inconsistent size")
    return image


def _parse_object(data: bytes, role: str) -> dict[str, object]:
    if role not in {"caller", "provider"}:
        raise LinkError("internal error: unknown object role")
    if len(data) < HEADER_BYTES + COMMAND_BYTES:
        raise LinkError(f"{role} object is truncated")
    header = struct.unpack_from("<IiiIIIII", data, 0)
    magic, cpu, subtype, file_type, command_count, command_bytes, flags, reserved = header
    if (magic, cpu, subtype, file_type, command_count, command_bytes, flags, reserved) != (
        MH_MAGIC_64, CPU_TYPE_ARM64, 0, MH_OBJECT, 2, COMMAND_BYTES, 0, 0
    ):
        raise LinkError(f"{role} object has an unsupported Mach-O header")

    at = HEADER_BYTES
    command, size = struct.unpack_from("<II", data, at)
    if command != LC_SEGMENT_64 or size != SEGMENT_COMMAND_BYTES:
        raise LinkError(f"{role} object must contain one plain __TEXT section command")
    segment_name = data[at + 8:at + 24]
    vmaddr, vmsize, fileoff, filesize, maxprot, initprot, section_count, segment_flags = struct.unpack_from(
        "<QQQQiiII", data, at + 24
    )
    if (segment_name, vmaddr, vmsize, fileoff, filesize, maxprot, initprot,
            section_count, segment_flags) != (
        b"__TEXT".ljust(16, b"\0"), 0, 8, SECTION_FILEOFF, 8, 7, 7, 1, 0
    ):
        raise LinkError(f"{role} object has an unsupported segment layout")

    section_at = at + 72
    section = struct.unpack_from("<16s16sQQIIIIIIII", data, section_at)
    (section_name, section_segment, address, section_size, section_offset, alignment,
     relocation_offset, relocation_count, section_flags, reserved1, reserved2, reserved3) = section
    expected_relocations = 1 if role == "caller" else 0
    if (section_name, section_segment, address, section_size, section_offset, alignment,
            relocation_count, section_flags, reserved1, reserved2, reserved3) != (
        b"__text".ljust(16, b"\0"), b"__TEXT".ljust(16, b"\0"), 0, 8,
        SECTION_FILEOFF, 2, expected_relocations, SECTION_FLAGS, 0, 0, 0
    ):
        raise LinkError(f"{role} object has an unsupported __text section")
    if role == "caller" and relocation_offset != SECTION_FILEOFF + 8:
        raise LinkError("caller relocation table has an unexpected file offset")
    if role == "provider" and relocation_offset != 0:
        raise LinkError("provider must not contain relocations")

    at += size
    command, size, symoff, symbol_count, stroff, strsize = struct.unpack_from("<IIIIII", data, at)
    if (command, size, symbol_count) != (LC_SYMTAB, SYMTAB_COMMAND_BYTES, 1):
        raise LinkError(f"{role} object must contain exactly one symbol-table entry")
    expected_relocation_bytes = 8 if role == "caller" else 0
    expected_symoff = SECTION_FILEOFF + 8 + expected_relocation_bytes
    if symoff != expected_symoff or stroff != symoff + 16:
        raise LinkError(f"{role} object has an unsupported symbol-table layout")
    if stroff + strsize != len(data):
        raise LinkError(f"{role} object has trailing or truncated symbol-table data")

    code = data[SECTION_FILEOFF:SECTION_FILEOFF + 8]
    expected_code = CALLER_CODE if role == "caller" else PROVIDER_CODE
    if code != expected_code:
        raise LinkError(f"{role} object code differs from the whitelisted fixture")

    if role == "caller":
        relocation_address, relocation_info = struct.unpack_from("<iI", data, relocation_offset)
        symbol_index = relocation_info & 0x00FFFFFF
        pcrel = (relocation_info >> 24) & 1
        length = (relocation_info >> 25) & 3
        external = (relocation_info >> 27) & 1
        relocation_type = (relocation_info >> 28) & 0xF
        if (relocation_address, symbol_index, pcrel, length, external, relocation_type) != (
            0, 0, 1, 2, 1, ARM64_RELOC_BRANCH26
        ):
            raise LinkError("caller must contain one external ARM64_RELOC_BRANCH26 at __text+0")

    string_table = data[stroff:stroff + strsize]
    if len(string_table) < 3 or string_table[0] != 0 or string_table[-1] != 0:
        raise LinkError(f"{role} object has a malformed string table")
    try:
        symbol_name = string_table[1:-1].decode("ascii")
    except UnicodeDecodeError as exc:
        raise LinkError(f"{role} symbol name is not ASCII") from exc
    if not symbol_name or "\0" in symbol_name:
        raise LinkError(f"{role} object must contain one plain external symbol name")
    string_index, symbol_type, symbol_section, description, value = struct.unpack_from("<IBBHQ", data, symoff)
    expected_type = (N_EXT | N_UNDF) if role == "caller" else (N_EXT | N_SECT)
    expected_section = 0 if role == "caller" else 1
    if (string_index, symbol_type, symbol_section, description, value) != (
        1, expected_type, expected_section, 0, 0
    ):
        raise LinkError(f"{role} object has an unsupported symbol definition")
    return {"name": symbol_name, "code": code, "value": value}


def link_objects(caller_data: bytes, provider_data: bytes) -> bytes:
    """Resolve `_answer`, apply its one branch relocation, and emit a safe image."""
    caller = _parse_object(caller_data, "caller")
    provider = _parse_object(provider_data, "provider")
    caller_name = caller["name"]
    provider_name = provider["name"]
    if caller_name != provider_name:
        raise LinkError(f"undefined symbol {caller_name}: provider defines {provider_name}")
    if caller_name != SYMBOL_NAME:
        raise LinkError(f"only the synthetic {SYMBOL_NAME} symbol is supported")

    instruction = struct.unpack_from("<I", caller["code"], 0)[0]
    if instruction & BRANCH_MASK != BRANCH_OPCODE:
        raise LinkError("the relocation site is not the whitelisted ARM64 B instruction")
    site = TEXT_VMADDR + ENTRY_OFFSET
    target = TEXT_VMADDR + ENTRY_OFFSET + len(CALLER_CODE) + int(provider["value"])
    displacement = target - site
    if displacement % 4 or not -(1 << 27) <= displacement < (1 << 27):
        raise LinkError("resolved symbol is outside ARM64 BRANCH26 range")
    branch = (instruction & BRANCH_MASK) | ((displacement // 4) & 0x03FFFFFF)
    linked = bytearray(make_fixture())
    linked_code = struct.pack("<I", branch) + CALLER_CODE[4:] + PROVIDER_CODE
    linked[ENTRY_OFFSET:ENTRY_OFFSET + LINKED_CODE_BYTES] = linked_code
    return bytes(linked)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    fixtures = commands.add_parser("fixtures", help="write the two synthetic MH_OBJECT inputs")
    fixtures.add_argument("caller", type=Path)
    fixtures.add_argument("provider", type=Path)
    link = commands.add_parser("link", help="resolve the one symbol and emit the smoke MH_EXECUTE")
    link.add_argument("caller", type=Path)
    link.add_argument("provider", type=Path)
    link.add_argument("output", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "fixtures":
            args.caller.parent.mkdir(parents=True, exist_ok=True)
            args.provider.parent.mkdir(parents=True, exist_ok=True)
            args.caller.write_bytes(make_object("caller"))
            args.provider.write_bytes(make_object("provider"))
            print("MACHO_OBJECTS_WRITTEN target=arm64 objects=2 undefined=_answer defined=_answer")
        else:
            linked = link_objects(args.caller.read_bytes(), args.provider.read_bytes())
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_bytes(linked)
            branch = struct.unpack_from("<I", linked, ENTRY_OFFSET)[0]
            print(
                f"SYMBOL_LINK_OK symbol={SYMBOL_NAME} relocation=ARM64_RELOC_BRANCH26 "
                f"branch_words={branch & 0x03FFFFFF} inputs=2 output=MH_EXECUTE"
            )
    except (OSError, LinkError) as exc:
        parser.exit(1, f"symbol_link: {exc}\n")


if __name__ == "__main__":
    main()
