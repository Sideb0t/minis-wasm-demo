#!/usr/bin/env python3
"""Apply a deliberately narrow chained-dyld subset to an ARM64 Mach-O image.

This is a loader building block, not dyld: it supports only chained rebases for
one little-endian ARM64 image with file-backed fixup slots. Symbol binds,
classic dyld opcodes, compressed symbols, and unsupported pointer formats are
rejected. The caller must not execute the image unless its other compatibility
requirements are met.
"""
from __future__ import annotations

import os
import struct
from pathlib import Path

from dyld_chained import (
    ChainedFixupError,
    SegmentImage,
    apply_chained_fixups,
    decode_chained_fixups,
)

MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_ARM64 = 0x0100000C
MH_EXECUTE = 2
LC_SEGMENT_64 = 0x19
LC_DYLD_CHAINED_FIXUPS = 0x80000034
MAX_COMMANDS = 8192
MAX_COMMAND_BYTES = 4 * 1024 * 1024
MAX_REBASE_IMAGE_BYTES = 64 * 1024 * 1024


class DyldRuntimeError(ValueError):
    """Malformed or unsupported dyld metadata in the selected Mach-O image."""


def apply_chained_rebases(image: bytes) -> tuple[bytes, int]:
    """Return a patched image and number of applied rebases.

    Only DYLD_CHAINED_PTR_64_OFFSET / DYLD_CHAINED_IMPORT / uncompressed-symbol
    metadata accepted by ``dyld_chained`` is parsed. Bind records are rejected;
    this function has no symbol resolver. Successful fixups are applied to
    file-backed segment data and the fixup load command is neutralized so the
    narrow native entry runner does not mistake the already-patched image for
    an image requiring the host's dyld.
    """
    if len(image) < 32 or len(image) > MAX_REBASE_IMAGE_BYTES:
        raise DyldRuntimeError("chained-fixup images must be between 32 bytes and 64 MiB")
    if struct.unpack_from("<I", image, 0)[0] != MH_MAGIC_64:
        raise DyldRuntimeError("chained rebases require a little-endian 64-bit Mach-O image")
    _magic, cpu_type, _subtype, file_type, command_count, command_bytes, _flags, _reserved = struct.unpack_from(
        "<IiiIIIII", image, 0
    )
    if cpu_type != CPU_TYPE_ARM64 or file_type != MH_EXECUTE:
        raise DyldRuntimeError("chained-rebase integration accepts only ARM64 MH_EXECUTE images")
    if command_count > MAX_COMMANDS or command_bytes > MAX_COMMAND_BYTES:
        raise DyldRuntimeError("Mach-O load-command table is too large")
    command_start = 32
    command_end = command_start + command_bytes
    if command_end > len(image):
        raise DyldRuntimeError("Mach-O load-command table extends beyond the image")

    segments: list[SegmentImage] = []
    segment_file_offsets: list[int] = []
    linkedit_ranges: list[tuple[int, int]] = []
    fixup_commands: list[tuple[int, int, int]] = []
    cursor = command_start
    for _ in range(command_count):
        if cursor + 8 > command_end:
            raise DyldRuntimeError("Mach-O load-command table is truncated")
        command, command_size = struct.unpack_from("<II", image, cursor)
        if command_size < 8 or command_size % 8 or command_size > command_end - cursor:
            raise DyldRuntimeError("Mach-O contains an invalid load-command size")
        if command == LC_SEGMENT_64:
            if command_size < 72:
                raise DyldRuntimeError("Mach-O LC_SEGMENT_64 command is truncated")
            name = image[cursor + 8:cursor + 24].split(b"\0", 1)[0].decode("ascii", "replace")
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", image, cursor + 24)
            section_count = struct.unpack_from("<I", image, cursor + 64)[0]
            if 72 + section_count * 80 > command_size:
                raise DyldRuntimeError("Mach-O segment section table is truncated")
            if filesize > vmsize or fileoff > len(image) or filesize > len(image) - fileoff:
                raise DyldRuntimeError("Mach-O segment file or virtual range is invalid")
            segments.append(SegmentImage(name, vmaddr, vmsize, bytearray(image[fileoff:fileoff + filesize])))
            segment_file_offsets.append(fileoff)
            if name == "__LINKEDIT":
                linkedit_ranges.append((fileoff, fileoff + filesize))
        elif command == LC_DYLD_CHAINED_FIXUPS:
            if command_size < 16:
                raise DyldRuntimeError("LC_DYLD_CHAINED_FIXUPS command is truncated")
            data_offset, data_size = struct.unpack_from("<II", image, cursor + 8)
            if data_offset > len(image) or data_size > len(image) - data_offset:
                raise DyldRuntimeError("chained-fixups blob extends beyond the Mach-O image")
            fixup_commands.append((cursor, data_offset, data_size))
        cursor += command_size
    if cursor != command_end:
        raise DyldRuntimeError("Mach-O load-command sizes do not match sizeofcmds")
    if not fixup_commands:
        return image, 0
    if len(fixup_commands) != 1:
        raise DyldRuntimeError("duplicate LC_DYLD_CHAINED_FIXUPS commands are not supported")
    command_offset, blob_offset, blob_size = fixup_commands[0]
    if blob_size == 0:
        return image, 0
    if not segments:
        raise DyldRuntimeError("chained fixups require at least one Mach-O segment")
    blob_end = blob_offset + blob_size
    if not any(blob_offset >= start and blob_end <= end for start, end in linkedit_ranges):
        raise DyldRuntimeError("chained-fixups blob is not contained in a file-backed __LINKEDIT segment")

    image_bases = [segment.vmaddr for segment in segments if segment.vmsize and segment.name != "__PAGEZERO"]
    if not image_bases:
        raise DyldRuntimeError("could not determine the Mach-O preferred image base")
    image_base = min(image_bases)
    blob = image[blob_offset:blob_offset + blob_size]
    try:
        decoded = decode_chained_fixups(blob, segments, image_base)
        if any(record.kind != "rebase" for record in decoded):
            raise DyldRuntimeError("chained symbol binds require dyld symbol resolution and are not supported")
        applied = apply_chained_fixups(blob, segments, image_base, {})
    except ChainedFixupError as exc:
        raise DyldRuntimeError(str(exc)) from exc

    patched = bytearray(image)
    patched_file_ranges: list[tuple[int, int]] = []
    for item in applied:
        record = item.fixup
        file_offset = segment_file_offsets[record.segment_index] + record.offset
        if file_offset > len(patched) or 8 > len(patched) - file_offset:
            raise DyldRuntimeError("a chained rebase slot is not backed by file data")
        current_range = (file_offset, file_offset + 8)
        if any(current_range[0] < end and start < current_range[1] for start, end in patched_file_ranges):
            raise DyldRuntimeError("chained rebase slots alias overlapping file ranges")
        patched_file_ranges.append(current_range)
        struct.pack_into("<Q", patched, file_offset, item.value)

    # The app image now contains resolved rebase values; clear only the metadata
    # payload reference so the downstream minimal loader does not expect dyld.
    struct.pack_into("<II", patched, command_offset + 8, 0, 0)
    return bytes(patched), len(applied)


def apply_chained_rebases_to_file(path: str | os.PathLike[str]) -> int:
    """Patch an extracted executable in place; return the number of rebases."""
    image_path = Path(path)
    try:
        file_size = image_path.stat().st_size
        if file_size < 32 or file_size > MAX_REBASE_IMAGE_BYTES:
            raise DyldRuntimeError("chained-fixup images must be between 32 bytes and 64 MiB")
        image = image_path.read_bytes()
        prepared, count = apply_chained_rebases(image)
        if count:
            image_path.chmod(0o600)
            image_path.write_bytes(prepared)
            image_path.chmod(0o500)
        return count
    except OSError as exc:
        raise DyldRuntimeError(f"could not prepare the Mach-O image for execution: {exc}") from exc
