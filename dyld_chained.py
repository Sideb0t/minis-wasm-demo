#!/usr/bin/env python3
"""Narrow, bounds-checked decoder and patcher for chained dyld fixups.

Supports only fixups_version=0, DYLD_CHAINED_PTR_64_OFFSET,
DYLD_CHAINED_IMPORT, and uncompressed symbols. Multi-start pages, arm64e,
compressed symbols, other import layouts, and nonzero rebase high8 values are
rejected. It patches supplied buffers only; it never maps or executes Mach-O
code and is not a general dyld implementation.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Mapping, Sequence


DYLD_CHAINED_PTR_64_OFFSET = 6
DYLD_CHAINED_IMPORT = 1
DYLD_CHAINED_PTR_START_NONE = 0xFFFF
DYLD_CHAINED_PTR_START_MULTI = 0x8000
MAX_FIXUPS = 100_000
UINT64_MAX = (1 << 64) - 1


class ChainedFixupError(ValueError):
    """Malformed or unsupported chained-fixup metadata."""


@dataclass
class SegmentImage:
    """One Mach-O segment in a test image layout.

    ``data`` contains its currently materialized bytes and may be shorter than
    ``vmsize`` when the remaining tail is zero-fill. Applying fixups requires a
    mutable ``bytearray`` covering each fixup slot.
    """

    name: str
    vmaddr: int
    vmsize: int
    data: bytes | bytearray


@dataclass(frozen=True)
class DecodedFixup:
    segment_index: int
    segment_name: str
    offset: int
    vm_address: int
    kind: str
    raw_value: int
    next_delta_bytes: int
    target_offset: int | None = None
    symbol: str | None = None
    library_ordinal: int | None = None
    weak_import: bool = False
    addend: int = 0


@dataclass(frozen=True)
class AppliedFixup:
    fixup: DecodedFixup
    value: int


@dataclass(frozen=True)
class _Import:
    library_ordinal: int
    weak: bool
    name: str


def _need(data: bytes | bytearray, offset: int, size: int, label: str) -> None:
    if offset < 0 or size < 0 or offset > len(data) or size > len(data) - offset:
        raise ChainedFixupError(f"{label} is outside the chained-fixups blob or segment data")


def _u16(data: bytes | bytearray, offset: int, label: str) -> int:
    _need(data, offset, 2, label)
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes | bytearray, offset: int, label: str) -> int:
    _need(data, offset, 4, label)
    return struct.unpack_from("<I", data, offset)[0]


def _u64(data: bytes | bytearray, offset: int, label: str) -> int:
    _need(data, offset, 8, label)
    return struct.unpack_from("<Q", data, offset)[0]


def _parse_imports(blob: bytes, imports_offset: int, imports_count: int,
                   imports_format: int, symbols_offset: int) -> list[_Import]:
    if imports_format != DYLD_CHAINED_IMPORT:
        raise ChainedFixupError(
            f"unsupported chained import format {imports_format}; only format 1 is implemented"
        )
    if imports_count > len(blob) // 4:
        raise ChainedFixupError("chained import count exceeds the blob size")
    if imports_count == 0:
        return []
    if imports_offset < 28 or symbols_offset < 28:
        raise ChainedFixupError("chained imports or symbols overlap the fixups header")
    _need(blob, imports_offset, imports_count * 4, "chained imports table")
    if imports_offset + imports_count * 4 > symbols_offset:
        raise ChainedFixupError("chained imports table overlaps the symbol strings")
    imports: list[_Import] = []
    for index in range(imports_count):
        word = _u32(blob, imports_offset + index * 4, "chained import entry")
        ordinal_raw = word & 0xFF
        ordinal = ordinal_raw if ordinal_raw <= 0xF0 else ordinal_raw - 0x100
        weak = bool((word >> 8) & 1)
        name_offset = word >> 9
        name_at = symbols_offset + name_offset
        _need(blob, name_at, 1, "chained import symbol name")
        end = blob.find(b"\0", name_at)
        if end < 0:
            raise ChainedFixupError("chained import symbol name is not NUL-terminated")
        if end == name_at:
            raise ChainedFixupError("chained import symbol name is empty")
        try:
            name = blob[name_at:end].decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ChainedFixupError("chained import symbol name is not valid UTF-8") from exc
        imports.append(_Import(ordinal, weak, name))
    return imports


def decode_chained_fixups(blob: bytes, segments: Sequence[SegmentImage],
                          image_base: int) -> list[DecodedFixup]:
    """Decode supported chained pointers without modifying segment bytes.

    ``segments`` must be in Mach-O load-command order. File-backed bytes may be
    supplied as immutable ``bytes``; zero-fill tails need not be allocated unless
    a chain actually points into them. The decoder is analysis-only and does not
    resolve symbols or execute code.
    """
    if len(blob) < 28:
        raise ChainedFixupError("chained-fixups header is truncated")
    version, starts_offset, imports_offset, symbols_offset, imports_count, imports_format, symbols_format = (
        struct.unpack_from("<7I", blob, 0)
    )
    if version != 0:
        raise ChainedFixupError(f"unsupported chained-fixups version {version}")
    if image_base < 0 or image_base > UINT64_MAX:
        raise ChainedFixupError("image base is outside the 64-bit address range")
    if symbols_format != 0:
        raise ChainedFixupError(
            f"unsupported chained symbol format {symbols_format}; only uncompressed symbols are implemented"
        )
    if starts_offset < 28:
        raise ChainedFixupError("chained starts table overlaps the fixups header")
    imports = _parse_imports(blob, imports_offset, imports_count, imports_format, symbols_offset)

    segment_count = _u32(blob, starts_offset, "chained starts-in-image segment count")
    if segment_count != len(segments):
        raise ChainedFixupError(
            f"chained starts describe {segment_count} segments, but {len(segments)} were supplied"
        )
    table_size = 4 + 4 * segment_count
    _need(blob, starts_offset, table_size, "chained starts-in-image table")

    for segment in segments:
        if (
            segment.vmaddr < 0
            or segment.vmsize < 0
            or segment.vmaddr > UINT64_MAX
            or segment.vmsize > UINT64_MAX - segment.vmaddr
            or len(segment.data) > segment.vmsize
        ):
            raise ChainedFixupError("invalid segment address, virtual size, or materialized data length")

    records: list[DecodedFixup] = []
    visited: set[tuple[int, int]] = set()
    for segment_index, segment in enumerate(segments):
        relative = _u32(blob, starts_offset + 4 + segment_index * 4,
                        "chained segment-start offset")
        if relative == 0:
            continue
        if relative < table_size:
            raise ChainedFixupError("chained segment-start record overlaps its offset table")
        record_at = starts_offset + relative
        record_size = _u32(blob, record_at, "chained starts-in-segment size")
        if record_size < 22:
            raise ChainedFixupError("chained starts-in-segment record is too short")
        _need(blob, record_at, record_size, "chained starts-in-segment record")
        page_size = _u16(blob, record_at + 4, "chained page size")
        pointer_format = _u16(blob, record_at + 6, "chained pointer format")
        segment_offset = _u64(blob, record_at + 8, "chained segment offset")
        page_count = _u16(blob, record_at + 20, "chained page count")
        page_table_size = 22 + 2 * page_count
        if page_table_size > record_size:
            raise ChainedFixupError("chained page-start table exceeds its segment record")
        if pointer_format != DYLD_CHAINED_PTR_64_OFFSET:
            raise ChainedFixupError(
                f"unsupported chained pointer format {pointer_format}; only DYLD_CHAINED_PTR_64_OFFSET (6) is implemented"
            )
        if page_size not in (0x1000, 0x4000):
            raise ChainedFixupError(f"unsupported chained page size 0x{page_size:x}")
        if segment.vmaddr < image_base or segment.vmaddr - image_base != segment_offset:
            raise ChainedFixupError("chained segment offset does not match the supplied image layout")
        max_pages = (segment.vmsize + page_size - 1) // page_size
        if page_count > max_pages:
            raise ChainedFixupError("chained page count exceeds the segment virtual size")

        for page_index in range(page_count):
            start = _u16(blob, record_at + 22 + 2 * page_index, "chained page start")
            if start == DYLD_CHAINED_PTR_START_NONE:
                continue
            if start & DYLD_CHAINED_PTR_START_MULTI:
                raise ChainedFixupError("multi-start chained pages are not supported")
            if start >= page_size:
                raise ChainedFixupError("chained page start is outside its page")
            cursor = start
            page_limit = min(page_size, segment.vmsize - page_index * page_size)
            while True:
                if cursor + 8 > page_limit:
                    raise ChainedFixupError("chained pointer crosses its page or segment boundary")
                slot_offset = page_index * page_size + cursor
                _need(segment.data, slot_offset, 8, "chained pointer slot")
                raw = _u64(segment.data, slot_offset, "chained pointer slot")
                is_bind = bool(raw >> 63)
                next_count = (raw >> 51) & 0xFFF
                next_delta = next_count * 4
                location = (segment_index, slot_offset)
                if (
                    location in visited
                    or (segment_index, slot_offset - 4) in visited
                    or (segment_index, slot_offset + 4) in visited
                ):
                    raise ChainedFixupError("chained pointer slots are duplicated or overlap")
                visited.add(location)

                common = {
                    "segment_index": segment_index,
                    "segment_name": segment.name,
                    "offset": slot_offset,
                    "vm_address": segment.vmaddr + slot_offset,
                    "raw_value": raw,
                    "next_delta_bytes": next_delta,
                }
                if is_bind:
                    ordinal = raw & 0xFFFFFF
                    addend = (raw >> 24) & 0xFF
                    reserved = (raw >> 32) & 0x7FFFF
                    if reserved:
                        raise ChainedFixupError("64-bit chained bind has nonzero reserved bits")
                    if ordinal >= len(imports):
                        raise ChainedFixupError("64-bit chained bind ordinal is outside the imports table")
                    imported = imports[ordinal]
                    records.append(DecodedFixup(
                        **common,
                        kind="bind",
                        symbol=imported.name,
                        library_ordinal=imported.library_ordinal,
                        weak_import=imported.weak,
                        addend=addend,
                    ))
                else:
                    target = raw & ((1 << 36) - 1)
                    high8 = (raw >> 36) & 0xFF
                    reserved = (raw >> 44) & 0x7F
                    if reserved:
                        raise ChainedFixupError("64-bit chained rebase has nonzero reserved bits")
                    if high8:
                        raise ChainedFixupError("nonzero rebase high8 is not supported")
                    if image_base + target > UINT64_MAX:
                        raise ChainedFixupError("64-bit chained rebase target overflows")
                    records.append(DecodedFixup(
                        **common,
                        kind="rebase",
                        target_offset=target,
                    ))
                if len(records) > MAX_FIXUPS:
                    raise ChainedFixupError("chained-fixup count exceeds the safety limit")
                if next_count == 0:
                    break
                next_cursor = cursor + next_delta
                if next_cursor <= cursor or next_cursor + 8 > page_limit:
                    raise ChainedFixupError("chained pointer next delta leaves its page or segment")
                cursor = next_cursor

    return records


def apply_chained_fixups(blob: bytes, segments: Sequence[SegmentImage], image_base: int,
                         symbol_addresses: Mapping[str | tuple[int, str], int]) -> list[AppliedFixup]:
    """Apply the supported rebases and symbol binds to a synthetic mutable layout.

    All records, symbol lookups, destination mutability, and values are validated
    before any bytes are changed. Addresses may use a symbol-name key for a
    single-provider fixture or an ``(ordinal, symbol)`` key for distinct imports.
    This is a test-layout operation only; it is not a Mach-O loader and must not
    be used to launch untrusted app code.
    """
    records = decode_chained_fixups(blob, segments, image_base)
    bind_ordinals_by_symbol: dict[str, set[int]] = {}
    for record in records:
        if record.kind == "bind" and record.symbol is not None and record.library_ordinal is not None:
            bind_ordinals_by_symbol.setdefault(record.symbol, set()).add(record.library_ordinal)
    patches: list[tuple[DecodedFixup, bytearray, int, int]] = []
    for fixup in records:
        segment = segments[fixup.segment_index]
        if not isinstance(segment.data, bytearray):
            raise ChainedFixupError("applying chained fixups requires mutable bytearray segment data")
        if fixup.kind == "rebase":
            assert fixup.target_offset is not None
            value = image_base + fixup.target_offset
        else:
            assert fixup.symbol is not None
            ordinal_key = (fixup.library_ordinal, fixup.symbol)
            if ordinal_key in symbol_addresses:
                symbol_address = symbol_addresses[ordinal_key]
            elif fixup.symbol in symbol_addresses and len(bind_ordinals_by_symbol[fixup.symbol]) == 1:
                # Name-only maps remain convenient for single-provider fixtures.
                symbol_address = symbol_addresses[fixup.symbol]
            elif fixup.symbol in symbol_addresses:
                raise ChainedFixupError(
                    f"symbol {fixup.symbol!r} has multiple library ordinals; provide an ordinal-keyed test address"
                )
            else:
                raise ChainedFixupError(f"no test address supplied for imported symbol {fixup.symbol!r}")
            if not isinstance(symbol_address, int) or isinstance(symbol_address, bool):
                raise ChainedFixupError("test symbol addresses must be integers")
            value = symbol_address + fixup.addend
        if value < 0 or value > UINT64_MAX:
            raise ChainedFixupError("resolved chained-fixup value is outside the 64-bit address range")
        patches.append((fixup, segment.data, fixup.offset, value))

    applied: list[AppliedFixup] = []
    for fixup, data, offset, value in patches:
        struct.pack_into("<Q", data, offset, value)
        applied.append(AppliedFixup(fixup, value))
    return applied
