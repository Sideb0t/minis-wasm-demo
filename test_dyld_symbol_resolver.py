#!/usr/bin/env python3
"""Synthetic tests for bounded local chained-symbol resolution."""
from __future__ import annotations

import struct
import unittest

from dyld_chained import (
    ChainedFixupError,
    DecodedFixup,
    SegmentImage,
    apply_chained_fixups,
    decode_chained_fixups,
)
from dyld_exports import decode_exports_trie
from dyld_symbol_resolver import (
    ImageSymbolTable,
    SymbolResolutionError,
    resolve_chained_imports,
)

IMAGE_BASE = 0x100000000
PAGE_SIZE = 0x1000


def _uleb(value: int) -> bytes:
    encoded = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        encoded.append(byte | 0x80 if value else byte)
        if not value:
            return bytes(encoded)


def _one_export(name: str, address: int, flags: int = 0) -> bytes:
    edge = name.encode("utf-8")
    prefix = b"\x00\x01" + edge + b"\x00"
    child_offset = len(prefix)
    while True:
        root = prefix + _uleb(child_offset)
        if len(root) == child_offset:
            break
        child_offset = len(root)
    terminal = _uleb(flags) + _uleb(address)
    return root + _uleb(len(terminal)) + terminal + b"\x00"


def _bind(ordinal: int, symbol: str, *, weak: bool = False) -> DecodedFixup:
    return DecodedFixup(
        segment_index=1,
        segment_name="__DATA",
        offset=0,
        vm_address=IMAGE_BASE + PAGE_SIZE,
        kind="bind",
        raw_value=1 << 63,
        next_delta_bytes=0,
        symbol=symbol,
        library_ordinal=ordinal,
        weak_import=weak,
    )


def _exports(*records):
    return tuple(records)


def _two_import_blob() -> bytes:
    starts_offset = 28
    starts_table_size = 12
    segment_record_offset = starts_table_size
    segment_record = struct.pack(
        "<IHHQIHH",
        24,
        PAGE_SIZE,
        6,
        PAGE_SIZE,
        0,
        1,
        0,
    )
    starts = struct.pack("<III", 2, 0, segment_record_offset) + segment_record
    imports_offset = starts_offset + len(starts)
    symbols_offset = imports_offset + 8
    names = b"answer\0answer\0"
    imports = struct.pack("<II", 1, 2 | (7 << 9))
    header = struct.pack(
        "<7I", 0, starts_offset, imports_offset, symbols_offset, 2, 1, 0
    )
    return header + starts + imports + names


def _two_bind_segments() -> list[SegmentImage]:
    text = bytearray(PAGE_SIZE)
    data = bytearray(PAGE_SIZE)
    struct.pack_into("<Q", data, 0, (1 << 63) | (2 << 51))
    struct.pack_into("<Q", data, 8, (1 << 63) | 1)
    return [
        SegmentImage("__TEXT", IMAGE_BASE, PAGE_SIZE, text),
        SegmentImage("__DATA", IMAGE_BASE + PAGE_SIZE, PAGE_SIZE, data),
    ]


def _provider(name: str, base: int, records, dependencies=()) -> ImageSymbolTable:
    return ImageSymbolTable(name, base, 0x4000, tuple(dependencies), tuple(records))


class LocalSymbolResolutionTests(unittest.TestCase):
    def test_resolves_export_trie_address_through_positive_library_ordinal(self):
        exports = decode_exports_trie(_one_export("answer", 0x234))
        root = ImageSymbolTable(
            "@main",
            IMAGE_BASE,
            0x8000,
            ("@rpath/libanswer.dylib",),
            (),
        )
        provider = _provider("@rpath/libanswer.dylib", 0x200000000, exports)

        result = resolve_chained_imports(
            [_bind(1, "answer")], root, {provider.install_name: provider}
        )

        self.assertEqual(result, {(1, "answer"): 0x200000234})

    def test_ordinal_zero_resolves_from_the_root_image(self):
        root = ImageSymbolTable(
            "@main",
            IMAGE_BASE,
            0x8000,
            (),
            _exports({"name": "self_symbol", "kind": "regular", "address": 0x80}),
        )
        self.assertEqual(
            resolve_chained_imports([_bind(0, "self_symbol")], root, {}),
            {(0, "self_symbol"): IMAGE_BASE + 0x80},
        )

    def test_duplicate_symbol_names_resolve_by_ordinal_and_patch_two_bind_slots(self):
        blob = _two_import_blob()
        segments = _two_bind_segments()
        fixups = decode_chained_fixups(blob, segments, IMAGE_BASE)
        root = ImageSymbolTable(
            "@main",
            IMAGE_BASE,
            0x8000,
            ("@rpath/libone.dylib", "@rpath/libtwo.dylib"),
            (),
        )
        one = _provider(
            "@rpath/libone.dylib",
            0x200000000,
            _exports({"name": "answer", "kind": "regular", "address": 0x100}),
        )
        two = _provider(
            "@rpath/libtwo.dylib",
            0x300000000,
            _exports({"name": "answer", "kind": "regular", "address": 0x200}),
        )

        addresses = resolve_chained_imports(
            fixups, root, {one.install_name: one, two.install_name: two}
        )
        applied = apply_chained_fixups(blob, segments, IMAGE_BASE, addresses)

        self.assertEqual(addresses, {
            (1, "answer"): 0x200000100,
            (2, "answer"): 0x300000200,
        })
        self.assertEqual([item.value for item in applied], [0x200000100, 0x300000200])
        self.assertEqual(struct.unpack_from("<Q", segments[1].data, 0)[0], 0x200000100)
        self.assertEqual(struct.unpack_from("<Q", segments[1].data, 8)[0], 0x300000200)

    def test_follows_reexport_ordinal_to_the_final_local_provider(self):
        root = ImageSymbolTable(
            "@main", IMAGE_BASE, 0x8000, ("@rpath/libforward.dylib",), ()
        )
        forwarding = _provider(
            "@rpath/libforward.dylib",
            0x200000000,
            _exports({
                "name": "public_answer",
                "reexport": True,
                "library_ordinal": 1,
                "imported_name": "_answer_impl",
            }),
            dependencies=("@rpath/libimpl.dylib",),
        )
        implementation = _provider(
            "@rpath/libimpl.dylib",
            0x300000000,
            _exports({"name": "_answer_impl", "kind": "regular", "address": 0x88}),
        )

        result = resolve_chained_imports(
            [_bind(1, "public_answer")],
            root,
            {forwarding.install_name: forwarding, implementation.install_name: implementation},
        )

        self.assertEqual(result, {(1, "public_answer"): 0x300000088})

    def test_absolute_exports_are_not_based_again(self):
        root = ImageSymbolTable("@main", IMAGE_BASE, 0x8000, ("libabs",), ())
        provider = _provider(
            "libabs", 0x200000000,
            _exports({"name": "absolute", "kind": "absolute", "address": 0x70001234}),
        )
        self.assertEqual(
            resolve_chained_imports([_bind(1, "absolute")], root, {"libabs": provider}),
            {(1, "absolute"): 0x70001234},
        )

    def test_missing_weak_import_resolves_to_zero_but_strong_import_fails(self):
        root = ImageSymbolTable("@main", IMAGE_BASE, 0x8000, ("libmissing",), ())
        self.assertEqual(
            resolve_chained_imports([_bind(1, "optional", weak=True)], root, {}),
            {(1, "optional"): 0},
        )
        with self.assertRaisesRegex(SymbolResolutionError, "not loaded"):
            resolve_chained_imports([_bind(1, "required")], root, {})

    def test_unsupported_ordinals_thread_local_and_out_of_image_exports_fail_closed(self):
        root = ImageSymbolTable("@main", IMAGE_BASE, 0x8000, (), ())
        with self.assertRaisesRegex(SymbolResolutionError, "special library ordinal"):
            resolve_chained_imports([_bind(-2, "flat")], root, {})

        tls = _provider(
            "libtls", 0x200000000,
            _exports({"name": "tls", "kind": "thread-local", "address": 0x40}),
        )
        root_with_dep = ImageSymbolTable("@main", IMAGE_BASE, 0x8000, ("libtls",), ())
        with self.assertRaisesRegex(SymbolResolutionError, "thread-local"):
            resolve_chained_imports([_bind(1, "tls")], root_with_dep, {"libtls": tls})

        bad = _provider(
            "libbad", 0x200000000,
            _exports({"name": "outside", "kind": "regular", "address": 0x4000}),
        )
        with self.assertRaisesRegex(SymbolResolutionError, "outside its image"):
            resolve_chained_imports([_bind(1, "outside")],
                                    ImageSymbolTable("@main", IMAGE_BASE, 0x8000, ("libbad",), ()),
                                    {"libbad": bad})

    def test_reexport_cycle_is_rejected(self):
        root = ImageSymbolTable("@main", IMAGE_BASE, 0x8000, ("libcycle",), ())
        cycle = _provider(
            "libcycle", 0x200000000,
            _exports({"name": "loop", "reexport": True, "library_ordinal": 1, "imported_name": "loop"}),
            dependencies=("libcycle",),
        )
        with self.assertRaisesRegex(SymbolResolutionError, "cycle"):
            resolve_chained_imports([_bind(1, "loop")], root, {"libcycle": cycle})

    def test_bind_patcher_accepts_only_explicitly_ordinal_keyed_addresses(self):
        blob = _two_import_blob()
        segments = _two_bind_segments()
        fixups = decode_chained_fixups(blob, segments, IMAGE_BASE)
        before = bytes(segments[1].data)

        with self.assertRaisesRegex(ChainedFixupError, "multiple library ordinals"):
            apply_chained_fixups(blob, segments, IMAGE_BASE, {"answer": 0x200000100})
        self.assertEqual(bytes(segments[1].data), before)


if __name__ == "__main__":
    unittest.main(verbosity=2)
