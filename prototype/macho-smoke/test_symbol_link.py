#!/usr/bin/env python3
"""Unit tests for the deliberately narrow two-object Mach-O linker."""
import struct
import unittest

from make_fixture import ENTRY_OFFSET
from symbol_link import (
    CALLER_CODE,
    LINKED_CODE_BYTES,
    LinkError,
    PROVIDER_CODE,
    make_object,
    link_objects,
)


class SymbolLinkTests(unittest.TestCase):
    def test_resolves_external_and_applies_branch26_relocation(self):
        caller = make_object("caller")
        provider = make_object("provider")

        linked = link_objects(caller, provider)

        branch, caller_padding, provider_value, provider_return = struct.unpack_from(
            "<IIII", linked, ENTRY_OFFSET
        )
        self.assertEqual(branch, 0x14000002)  # B two 4-byte instructions ahead.
        self.assertEqual(caller_padding, struct.unpack_from("<I", CALLER_CODE, 4)[0])
        self.assertEqual(provider_value, struct.unpack_from("<I", PROVIDER_CODE, 0)[0])
        self.assertEqual(provider_return, struct.unpack_from("<I", PROVIDER_CODE, 4)[0])
        self.assertEqual(LINKED_CODE_BYTES, 16)

    def test_unresolved_external_symbol_is_rejected(self):
        with self.assertRaisesRegex(LinkError, "undefined symbol _answer"):
            link_objects(make_object("caller"), make_object("provider", "_different"))

    def test_wrong_relocation_type_is_rejected(self):
        caller = bytearray(make_object("caller"))
        relocation_info_offset = 32 + 152 + 24 + 8 + 4
        info = struct.unpack_from("<I", caller, relocation_info_offset)[0]
        info = (info & 0x0FFFFFFF) | (1 << 28)  # Not ARM64_RELOC_BRANCH26.
        struct.pack_into("<I", caller, relocation_info_offset, info)
        with self.assertRaisesRegex(LinkError, "ARM64_RELOC_BRANCH26"):
            link_objects(bytes(caller), make_object("provider"))

    def test_non_whitelisted_caller_code_is_rejected(self):
        caller = bytearray(make_object("caller"))
        caller[32 + 152 + 24] ^= 0x04
        with self.assertRaisesRegex(LinkError, "whitelisted fixture"):
            link_objects(bytes(caller), make_object("provider"))

    def test_wrong_cpu_object_is_rejected(self):
        caller = bytearray(make_object("caller"))
        struct.pack_into("<i", caller, 4, 0x01000007)  # x86_64 instead of arm64.
        with self.assertRaisesRegex(LinkError, "unsupported Mach-O header"):
            link_objects(bytes(caller), make_object("provider"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
