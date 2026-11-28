#!/usr/bin/env python3
"""Bounds and record tests for the read-only Mach-O export-trie parser."""
from __future__ import annotations

import unittest

from dyld_exports import ExportTrieError, decode_exports_trie


def _uleb(value: int) -> bytes:
    encoded = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            encoded.append(byte | 0x80)
        else:
            encoded.append(byte)
            return bytes(encoded)


def _one_export(name: str, terminal_payload: bytes) -> bytes:
    edge = name.encode("utf-8")
    root_prefix = b"\x00\x01" + edge + b"\x00"
    child_offset = len(root_prefix)
    while True:
        root = root_prefix + _uleb(child_offset)
        if len(root) == child_offset:
            break
        child_offset = len(root)
    leaf = _uleb(len(terminal_payload)) + terminal_payload + b"\x00"
    return root + leaf


class ExportTrieTests(unittest.TestCase):
    def test_decodes_regular_export_and_address(self):
        blob = _one_export("_answer", _uleb(0) + _uleb(0x1234))
        self.assertEqual(decode_exports_trie(blob), [{
            "name": "_answer",
            "flags": 0,
            "kind": "regular",
            "weak_definition": False,
            "reexport": False,
            "address": 0x1234,
        }])

    def test_decodes_weak_stub_and_resolver_export(self):
        flags = 0x04 | 0x10
        blob = _one_export("_call", _uleb(flags) + _uleb(0x20) + _uleb(0x88))
        record = decode_exports_trie(blob)[0]
        self.assertEqual(record["name"], "_call")
        self.assertTrue(record["weak_definition"])
        self.assertEqual(record["address"], 0x20)
        self.assertEqual(record["resolver_offset"], 0x88)

    def test_decodes_reexport_ordinal_and_imported_name(self):
        payload = _uleb(0x08) + _uleb(3) + b"_target\0"
        record = decode_exports_trie(_one_export("_alias", payload))[0]
        self.assertTrue(record["reexport"])
        self.assertEqual(record["kind"], "regular")
        self.assertEqual(record["library_ordinal"], 3)
        self.assertEqual(record["imported_name"], "_target")

    def test_empty_trie_is_valid(self):
        self.assertEqual(decode_exports_trie(b"\x00\x00"), [])

    def test_rejects_missing_child_count_and_truncated_terminal(self):
        with self.assertRaisesRegex(ExportTrieError, "child count"):
            decode_exports_trie(b"\x00")
        with self.assertRaisesRegex(ExportTrieError, "extends beyond"):
            decode_exports_trie(b"\x05\x00")

    def test_rejects_cyclic_child_offsets_and_unterminated_edges(self):
        with self.assertRaisesRegex(ExportTrieError, "cycle"):
            decode_exports_trie(b"\x00\x01a\x00\x00")
        with self.assertRaisesRegex(ExportTrieError, "NUL-terminated"):
            decode_exports_trie(b"\x00\x01a\x01")

    def test_rejects_overlong_uleb_and_export_count_limit(self):
        with self.assertRaisesRegex(ExportTrieError, "longer than 10 bytes"):
            decode_exports_trie(b"\x80" * 10 + b"\x00")
        with self.assertRaisesRegex(ExportTrieError, "count exceeds"):
            decode_exports_trie(_one_export("_one", _uleb(0) + _uleb(1)), max_exports=0)

    def test_rejects_unknown_flags_and_invalid_symbol_kind(self):
        with self.assertRaisesRegex(ExportTrieError, "unknown flag bits"):
            decode_exports_trie(_one_export("_bad", _uleb(0x20) + _uleb(1)))
        with self.assertRaisesRegex(ExportTrieError, "invalid symbol kind"):
            decode_exports_trie(_one_export("_bad", _uleb(3) + _uleb(1)))


if __name__ == "__main__":
    unittest.main(verbosity=2)
