#!/usr/bin/env python3
"""Synthetic tests for the narrow chained-fixup software model."""
from __future__ import annotations

import struct
import unittest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from dyld_chained import (
    ChainedFixupError,
    SegmentImage,
    apply_chained_fixups,
    decode_chained_fixups,
)

IMAGE_BASE = 0x100000000
PAGE_SIZE = 0x1000


def make_blob(*, pointer_format: int = 6, imports_format: int = 1,
              symbols_format: int = 0, page_start: int = 0,
              import_name: bytes = b"answer\0") -> bytes:
    """Build one two-segment starts table, one import, and one symbol string."""
    starts_offset = 28
    starts_table_size = 4 + 2 * 4
    segment_record_offset = starts_table_size
    segment_record_at = starts_offset + segment_record_offset
    segment_record_size = 24
    imports_offset = segment_record_at + segment_record_size
    symbols_offset = imports_offset + 4
    import_word = 0  # lib ordinal 0, not weak, name offset 0
    starts = struct.pack("<III", 2, 0, segment_record_offset)
    segment_record = struct.pack(
        "<IHHQIHH",
        segment_record_size,
        PAGE_SIZE,
        pointer_format,
        PAGE_SIZE,  # segment offset relative to IMAGE_BASE
        0,          # max_valid_pointer
        1,          # page_count
        page_start,
    )
    import_table = struct.pack("<I", import_word)
    header = struct.pack(
        "<7I",
        0, starts_offset, imports_offset, symbols_offset,
        1, imports_format, symbols_format,
    )
    return header + starts + segment_record + import_table + import_name


def make_layout(*, mutable: bool = True) -> list[SegmentImage]:
    data = bytearray(PAGE_SIZE)
    bind_word = (1 << 63) | (2 << 51) | (5 << 24) | 0
    rebase_word = 0x1200
    struct.pack_into("<Q", data, 0, bind_word)
    struct.pack_into("<Q", data, 8, rebase_word)
    if not mutable:
        data = bytes(data)
    return [
        SegmentImage("__TEXT", IMAGE_BASE, PAGE_SIZE, bytearray(PAGE_SIZE)),
        SegmentImage("__DATA", IMAGE_BASE + PAGE_SIZE, PAGE_SIZE, data),
    ]


class ChainedFixupTests(unittest.TestCase):
    def test_decodes_without_mutating_and_applies_bind_and_rebase(self):
        blob = make_blob()
        segments = make_layout()
        original_data = bytes(segments[1].data)

        decoded = decode_chained_fixups(blob, segments, IMAGE_BASE)
        self.assertEqual([fixup.kind for fixup in decoded], ["bind", "rebase"])
        self.assertEqual(decoded[0].symbol, "answer")
        self.assertEqual(decoded[0].library_ordinal, 0)
        self.assertEqual(decoded[0].addend, 5)
        self.assertEqual(decoded[0].next_delta_bytes, 8)
        self.assertEqual(decoded[1].target_offset, 0x1200)
        self.assertEqual(bytes(segments[1].data), original_data)

        applied = apply_chained_fixups(blob, segments, IMAGE_BASE, {"answer": 0x70000000})
        self.assertEqual([item.value for item in applied], [0x70000005, IMAGE_BASE + 0x1200])
        self.assertEqual(struct.unpack_from("<Q", segments[1].data, 0)[0], 0x70000005)
        self.assertEqual(struct.unpack_from("<Q", segments[1].data, 8)[0], IMAGE_BASE + 0x1200)

    def test_rejects_truncated_header(self):
        with self.assertRaisesRegex(ChainedFixupError, "header is truncated"):
            decode_chained_fixups(b"\0" * 27, make_layout(), IMAGE_BASE)

    def test_rejects_unsupported_pointer_import_and_symbol_formats(self):
        with self.assertRaisesRegex(ChainedFixupError, "pointer format 2"):
            decode_chained_fixups(make_blob(pointer_format=2), make_layout(), IMAGE_BASE)
        with self.assertRaisesRegex(ChainedFixupError, "import format 2"):
            decode_chained_fixups(make_blob(imports_format=2), make_layout(), IMAGE_BASE)
        with self.assertRaisesRegex(ChainedFixupError, "symbol format 1"):
            decode_chained_fixups(make_blob(symbols_format=1), make_layout(), IMAGE_BASE)

    def test_rejects_multi_start_page(self):
        blob = make_blob(page_start=0x8000)
        with self.assertRaisesRegex(ChainedFixupError, "multi-start"):
            decode_chained_fixups(blob, make_layout(), IMAGE_BASE)

    def test_rejects_pointer_chain_delta_outside_page(self):
        segments = make_layout()
        bad_bind = (1 << 63) | (0xFFF << 51)
        struct.pack_into("<Q", segments[1].data, 0, bad_bind)
        with self.assertRaisesRegex(ChainedFixupError, "next delta"):
            decode_chained_fixups(make_blob(), segments, IMAGE_BASE)

    def test_rejects_overlapping_slots_and_nonzero_rebase_high8(self):
        segments = make_layout()
        overlapping_bind = (1 << 63) | (1 << 51)
        struct.pack_into("<Q", segments[1].data, 0, overlapping_bind)
        with self.assertRaisesRegex(ChainedFixupError, "overlap"):
            decode_chained_fixups(make_blob(), segments, IMAGE_BASE)

        segments = make_layout()
        struct.pack_into("<Q", segments[1].data, 0, (1 << 63) | (2 << 51))
        struct.pack_into("<Q", segments[1].data, 8, 0x12 << 36 | 0x1200)
        with self.assertRaisesRegex(ChainedFixupError, "high8"):
            decode_chained_fixups(make_blob(), segments, IMAGE_BASE)

    def test_rejects_pointer_slot_not_materialized(self):
        segments = make_layout()
        segments[1].data = bytearray(4)
        with self.assertRaisesRegex(ChainedFixupError, "pointer slot"):
            decode_chained_fixups(make_blob(), segments, IMAGE_BASE)

    def test_rejects_out_of_range_import_ordinal_and_reserved_bits(self):
        segments = make_layout()
        struct.pack_into("<Q", segments[1].data, 0, (1 << 63) | (1 << 51) | 1)
        with self.assertRaisesRegex(ChainedFixupError, "ordinal"):
            decode_chained_fixups(make_blob(), segments, IMAGE_BASE)

        segments = make_layout()
        reserved_bind = (1 << 63) | (1 << 32)
        struct.pack_into("<Q", segments[1].data, 0, reserved_bind)
        with self.assertRaisesRegex(ChainedFixupError, "reserved bits"):
            decode_chained_fixups(make_blob(), segments, IMAGE_BASE)

    def test_rejects_import_name_without_terminator(self):
        blob = make_blob(import_name=b"answer")
        with self.assertRaisesRegex(ChainedFixupError, "not NUL-terminated"):
            decode_chained_fixups(blob, make_layout(), IMAGE_BASE)

    def test_apply_validates_all_symbols_before_writing(self):
        segments = make_layout()
        before = bytes(segments[1].data)
        with self.assertRaisesRegex(ChainedFixupError, "no test address"):
            apply_chained_fixups(make_blob(), segments, IMAGE_BASE, {})
        self.assertEqual(bytes(segments[1].data), before)

    def test_apply_requires_mutable_storage_and_valid_segment_offset(self):
        with self.assertRaisesRegex(ChainedFixupError, "mutable bytearray"):
            apply_chained_fixups(make_blob(), make_layout(mutable=False), IMAGE_BASE, {"answer": 1})
        segments = make_layout()
        segments[1].vmaddr += PAGE_SIZE
        with self.assertRaisesRegex(ChainedFixupError, "segment offset"):
            decode_chained_fixups(make_blob(), segments, IMAGE_BASE)


if __name__ == "__main__":
    unittest.main(verbosity=2)
