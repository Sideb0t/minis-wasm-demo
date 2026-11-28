#!/usr/bin/env python3
"""Read-only parser for the Mach-O dyld export trie format.

This decodes export metadata only. It does not map an image, calculate final
addresses, resolve imports, or implement dyld.
"""
from __future__ import annotations

from typing import Any

MAX_EXPORT_TRIE_BYTES = 8 * 1024 * 1024
MAX_EXPORTS = 100_000
MAX_TRIE_NODES = 200_000
MAX_TRIE_DEPTH = 128
MAX_SYMBOL_NAME_BYTES = 4_096

EXPORT_SYMBOL_FLAGS_KIND_MASK = 0x03
EXPORT_SYMBOL_FLAGS_KIND_REGULAR = 0x00
EXPORT_SYMBOL_FLAGS_KIND_THREAD_LOCAL = 0x01
EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE = 0x02
EXPORT_SYMBOL_FLAGS_WEAK_DEFINITION = 0x04
EXPORT_SYMBOL_FLAGS_REEXPORT = 0x08
EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER = 0x10
EXPORT_SYMBOL_FLAGS_KNOWN_MASK = 0x1F

_KIND_NAMES = {
    EXPORT_SYMBOL_FLAGS_KIND_REGULAR: "regular",
    EXPORT_SYMBOL_FLAGS_KIND_THREAD_LOCAL: "thread-local",
    EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE: "absolute",
}


class ExportTrieError(ValueError):
    """Malformed or unsupported export-trie data."""


def _uleb128(data: bytes, offset: int, end: int, label: str) -> tuple[int, int]:
    value = 0
    cursor = offset
    for index in range(10):
        if cursor >= end:
            raise ExportTrieError(f"{label} ULEB128 is truncated")
        byte = data[cursor]
        cursor += 1
        payload = byte & 0x7F
        if index == 9 and payload > 1:
            raise ExportTrieError(f"{label} ULEB128 exceeds 64 bits")
        value |= payload << (index * 7)
        if byte < 0x80:
            return value, cursor
    raise ExportTrieError(f"{label} ULEB128 is longer than 10 bytes")


def _cstring(data: bytes, offset: int, end: int, label: str,
             max_bytes: int = MAX_SYMBOL_NAME_BYTES) -> tuple[str, int]:
    if offset < 0 or offset >= end or end > len(data):
        raise ExportTrieError(f"{label} string starts outside its containing range")
    terminator = data.find(b"\0", offset, end)
    if terminator < 0:
        raise ExportTrieError(f"{label} string is not NUL-terminated")
    raw = data[offset:terminator]
    if len(raw) > max_bytes:
        raise ExportTrieError(f"{label} string exceeds the {max_bytes}-byte limit")
    try:
        value = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ExportTrieError(f"{label} string is not valid UTF-8") from exc
    return value, terminator + 1


def _terminal(data: bytes, start: int, end: int, symbol: str) -> dict[str, Any]:
    if not symbol:
        raise ExportTrieError("an export terminal has an empty symbol name")
    flags, cursor = _uleb128(data, start, end, "export flags")
    if flags & ~EXPORT_SYMBOL_FLAGS_KNOWN_MASK:
        raise ExportTrieError("export terminal contains unknown flag bits")
    kind_value = flags & EXPORT_SYMBOL_FLAGS_KIND_MASK
    if kind_value not in _KIND_NAMES:
        raise ExportTrieError("export terminal has an invalid symbol kind")
    is_reexport = bool(flags & EXPORT_SYMBOL_FLAGS_REEXPORT)
    has_resolver = bool(flags & EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER)
    if is_reexport and has_resolver:
        raise ExportTrieError("a re-export cannot also declare a stub resolver")

    record: dict[str, Any] = {
        "name": symbol,
        "flags": flags,
        "kind": _KIND_NAMES[kind_value],
        "weak_definition": bool(flags & EXPORT_SYMBOL_FLAGS_WEAK_DEFINITION),
        "reexport": is_reexport,
    }
    if is_reexport:
        ordinal, cursor = _uleb128(data, cursor, end, "re-export library ordinal")
        imported_name, cursor = _cstring(data, cursor, end, "re-export imported name")
        if cursor != end:
            raise ExportTrieError("re-export terminal contains trailing bytes")
        record["library_ordinal"] = ordinal
        record["imported_name"] = imported_name or symbol
    else:
        address, cursor = _uleb128(data, cursor, end, "export address")
        record["address"] = address
        if has_resolver:
            resolver, cursor = _uleb128(data, cursor, end, "export resolver offset")
            record["resolver_offset"] = resolver
        if cursor != end:
            raise ExportTrieError("export terminal contains trailing bytes")
    return record


def decode_exports_trie(blob: bytes, *, max_exports: int = MAX_EXPORTS) -> list[dict[str, Any]]:
    """Decode a bounded export trie into records sorted by exported symbol name."""
    if not isinstance(blob, bytes):
        raise ExportTrieError("export-trie input must be bytes")
    if len(blob) > MAX_EXPORT_TRIE_BYTES:
        raise ExportTrieError(f"export trie exceeds the {MAX_EXPORT_TRIE_BYTES}-byte size limit")
    if not blob:
        raise ExportTrieError("export trie is empty")
    if max_exports < 0:
        raise ExportTrieError("maximum export count cannot be negative")

    exports: list[dict[str, Any]] = []
    names: set[str] = set()
    active_offsets: set[int] = set()
    node_visits = 0

    def walk(node_offset: int, prefix: str, depth: int) -> None:
        nonlocal node_visits
        if depth > MAX_TRIE_DEPTH:
            raise ExportTrieError(f"export-trie depth exceeds {MAX_TRIE_DEPTH}")
        if node_offset < 0 or node_offset >= len(blob):
            raise ExportTrieError("export-trie child offset is outside the blob")
        if node_offset in active_offsets:
            raise ExportTrieError("export trie contains a node cycle")
        node_visits += 1
        if node_visits > MAX_TRIE_NODES:
            raise ExportTrieError(f"export-trie node count exceeds {MAX_TRIE_NODES}")

        active_offsets.add(node_offset)
        terminal_size, cursor = _uleb128(blob, node_offset, len(blob), "terminal size")
        if terminal_size > len(blob) - cursor:
            raise ExportTrieError("export terminal extends beyond the trie blob")
        terminal_end = cursor + terminal_size
        if terminal_size:
            if len(prefix.encode("utf-8")) > MAX_SYMBOL_NAME_BYTES:
                raise ExportTrieError("export symbol name exceeds the configured limit")
            record = _terminal(blob, cursor, terminal_end, prefix)
            if record["name"] in names:
                raise ExportTrieError("export trie declares a duplicate symbol name")
            if len(exports) >= max_exports:
                raise ExportTrieError(f"export count exceeds the configured limit of {max_exports}")
            names.add(record["name"])
            exports.append(record)

        if terminal_end >= len(blob):
            raise ExportTrieError("export-trie node is missing its child count")
        child_count = blob[terminal_end]
        cursor = terminal_end + 1
        for _ in range(child_count):
            edge, cursor = _cstring(blob, cursor, len(blob), "export-trie edge")
            if not edge:
                raise ExportTrieError("export-trie child edge is empty")
            joined = prefix + edge
            if len(joined.encode("utf-8")) > MAX_SYMBOL_NAME_BYTES:
                raise ExportTrieError("export symbol name exceeds the configured limit")
            child_offset, cursor = _uleb128(blob, cursor, len(blob), "child node offset")
            walk(child_offset, joined, depth + 1)
        active_offsets.remove(node_offset)

    walk(0, "", 0)
    exports.sort(key=lambda item: item["name"])
    return exports
