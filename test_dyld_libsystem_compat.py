#!/usr/bin/env python3
"""Synthetic tests for the analysis-only libSystem compatibility policy."""
from __future__ import annotations

import struct
import unittest
from dataclasses import replace

from dyld_chained import SegmentImage, apply_chained_fixups, decode_chained_fixups
from dyld_libsystem_compat import (
    LIBSYSTEM_INSTALL_NAME,
    LIBSYSTEM_RUNTIME_REQUIREMENTS,
    LIBSYSTEM_TO_LINUX_LIBC,
    LibSystemCompatibilityError,
    classify_libsystem_symbol,
    resolve_libsystem_imports,
)
from dyld_symbol_resolver import ImageSymbolTable

IMAGE_BASE = 0x100000000
PAGE_SIZE = 0x1000


def _synthetic_chain(symbols: tuple[str, ...]):
    """Build a two-segment, one-page chain with ordinal-1 imports."""
    starts_offset = 28
    segment_record_offset = 12
    segment_record = struct.pack(
        "<IHHQIHH",
        24,             # record size: 22-byte header + one 16-bit page start
        PAGE_SIZE,
        6,              # DYLD_CHAINED_PTR_64_OFFSET
        PAGE_SIZE,      # __DATA relative to image base
        0,
        1,              # page count
        0,              # first pointer at page offset zero
    )
    starts = struct.pack("<III", 2, 0, segment_record_offset) + segment_record
    imports_offset = starts_offset + len(starts)
    symbols_offset = imports_offset + 4 * len(symbols)
    string_table = bytearray()
    import_records = bytearray()
    for symbol in symbols:
        name_offset = len(string_table)
        encoded = symbol.encode("utf-8") + b"\0"
        if name_offset >= (1 << 23):
            raise AssertionError("fixture symbol offset would overflow import name-offset bits")
        import_records += struct.pack("<I", 1 | (name_offset << 9))
        string_table += encoded

    blob = struct.pack(
        "<7I", 0, starts_offset, imports_offset, symbols_offset, len(symbols), 1, 0
    ) + starts + import_records + string_table
    data = bytearray(PAGE_SIZE)
    for index in range(len(symbols)):
        next_count = 2 if index + 1 < len(symbols) else 0  # 8-byte stride / 4
        raw = (1 << 63) | (next_count << 51) | index
        struct.pack_into("<Q", data, index * 8, raw)
    segments = [
        SegmentImage("__TEXT", IMAGE_BASE, PAGE_SIZE, bytearray(PAGE_SIZE)),
        SegmentImage("__DATA", IMAGE_BASE + PAGE_SIZE, PAGE_SIZE, data),
    ]
    return blob, segments


def _root(dependency: str = LIBSYSTEM_INSTALL_NAME) -> ImageSymbolTable:
    return ImageSymbolTable("@main", IMAGE_BASE, PAGE_SIZE * 2, (dependency,), ())


class LibSystemCompatibilityTests(unittest.TestCase):
    def test_exact_standard_c_allowlist_and_linux_symbol_spellings(self):
        expected = {
            "_abort": "abort",
            "_fclose": "fclose",
            "_fgets": "fgets",
            "_fopen": "fopen",
            "_getenv": "getenv",
            "_remove": "remove",
            "_snprintf": "snprintf",
            "_strlen": "strlen",
        }
        self.assertEqual(LIBSYSTEM_TO_LINUX_LIBC, expected)
        self.assertEqual(
            {symbol for symbol in expected if classify_libsystem_symbol(symbol) == "linux-libc-standard-c"},
            set(expected),
        )
        self.assertEqual(
            {symbol for symbol in LIBSYSTEM_RUNTIME_REQUIREMENTS
             if classify_libsystem_symbol(symbol) == "runtime-bridge-required"},
            set(LIBSYSTEM_RUNTIME_REQUIREMENTS),
        )
        self.assertEqual(classify_libsystem_symbol("_unreviewed"), "unknown-or-unreviewed")

    def test_resolves_and_patches_all_eight_synthetic_imports(self):
        symbols = tuple(LIBSYSTEM_TO_LINUX_LIBC)
        blob, segments = _synthetic_chain(symbols)
        fixups = decode_chained_fixups(blob, segments, IMAGE_BASE)
        fake_addresses = {
            linux_name: 0x700000000 + index * 0x100
            for index, linux_name in enumerate(LIBSYSTEM_TO_LINUX_LIBC.values())
        }

        resolved = resolve_libsystem_imports(fixups, _root(), fake_addresses)
        expected = {
            (1, macho_name): fake_addresses[linux_name]
            for macho_name, linux_name in LIBSYSTEM_TO_LINUX_LIBC.items()
        }
        self.assertEqual(resolved, expected)

        applied = apply_chained_fixups(blob, segments, IMAGE_BASE, resolved)
        self.assertEqual([item.value for item in applied], list(expected.values()))
        self.assertEqual(
            [struct.unpack_from("<Q", segments[1].data, index * 8)[0]
             for index in range(len(symbols))],
            list(expected.values()),
        )

    def test_loader_and_stack_protector_symbols_fail_closed(self):
        for symbol in LIBSYSTEM_RUNTIME_REQUIREMENTS:
            with self.subTest(symbol=symbol):
                blob, segments = _synthetic_chain((symbol,))
                fixups = decode_chained_fixups(blob, segments, IMAGE_BASE)
                with self.assertRaisesRegex(LibSystemCompatibilityError, "requires"):
                    resolve_libsystem_imports(fixups, _root(), {})

    def test_unknown_symbol_fails_closed(self):
        blob, segments = _synthetic_chain(("_not_reviewed",))
        fixups = decode_chained_fixups(blob, segments, IMAGE_BASE)
        with self.assertRaisesRegex(LibSystemCompatibilityError, "unknown or outside"):
            resolve_libsystem_imports(fixups, _root(), {})

    def test_import_from_another_dependency_is_not_mapped_to_linux_libc(self):
        blob, segments = _synthetic_chain(("_strlen",))
        fixups = decode_chained_fixups(blob, segments, IMAGE_BASE)
        self.assertEqual(
            resolve_libsystem_imports(fixups, _root("@rpath/libother.dylib"), {"strlen": 0x1234}),
            {},
        )

    def test_missing_or_invalid_injected_address_fails(self):
        blob, segments = _synthetic_chain(("_strlen",))
        fixups = decode_chained_fixups(blob, segments, IMAGE_BASE)
        for addresses in ({}, {"strlen": True}, {"strlen": -1}, {"strlen": 1 << 64}):
            with self.subTest(addresses=addresses):
                with self.assertRaises(LibSystemCompatibilityError):
                    resolve_libsystem_imports(fixups, _root(), addresses)

    def test_weak_imports_are_not_assumed_to_have_linux_equivalents(self):
        blob, segments = _synthetic_chain(("_strlen",))
        fixups = decode_chained_fixups(blob, segments, IMAGE_BASE)
        weak = [replace(fixups[0], weak_import=True)]
        with self.assertRaisesRegex(LibSystemCompatibilityError, "weak"):
            resolve_libsystem_imports(weak, _root(), {"strlen": 0x1234})

    def test_nonzero_addends_and_out_of_range_ordinals_fail(self):
        blob, segments = _synthetic_chain(("_strlen",))
        fixups = decode_chained_fixups(blob, segments, IMAGE_BASE)
        original = fixups[0]
        nonzero_addend = [replace(original, addend=1)]
        with self.assertRaisesRegex(LibSystemCompatibilityError, "zero-addend"):
            resolve_libsystem_imports(nonzero_addend, _root(), {"strlen": 0x1234})
        bad_ordinal = [replace(original, library_ordinal=2)]
        with self.assertRaisesRegex(LibSystemCompatibilityError, "outside"):
            resolve_libsystem_imports(bad_ordinal, _root(), {"strlen": 0x1234})


if __name__ == "__main__":
    unittest.main(verbosity=2)
