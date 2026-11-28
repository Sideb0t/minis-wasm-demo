#!/usr/bin/env python3
"""Tests for the narrow runtime integration of chained dyld rebases."""
from __future__ import annotations

import struct
import os
import tempfile
import unittest
import zipfile
from pathlib import Path
import sys
from unittest.mock import patch

from app_runner import run_ipa
from dyld_runtime import DyldRuntimeError, apply_chained_rebases
from sandbox import ExecutionStatus

FIXTURE_DIR = Path(__file__).resolve().parent / "prototype" / "macho-smoke"
sys.path.insert(0, str(FIXTURE_DIR))
from make_minimal_app import make_executable, make_ipa  # noqa: E402

LC_DYLD_CHAINED_FIXUPS = 0x80000034
DATA_FILEOFF = 0x4000
IMAGE_BASE = 0x100000000
FIXUPS_COMMAND_OFFSET = 32 + 192 + 72


def _chained_blob(*, bind: bool = False) -> bytes:
    starts_offset = 28
    starts_table_size = 16
    segment_record_offset = starts_table_size
    segment_record = struct.pack(
        "<IHHQIHH",
        24,       # starts-in-segment record size
        0x4000,   # chain page size
        6,        # DYLD_CHAINED_PTR_64_OFFSET
        0x4000,   # DATA vmaddr - IMAGE_BASE
        0,
        1,        # page count
        0,        # page start
    )
    starts = struct.pack("<IIII", 3, 0, segment_record_offset, 0) + segment_record
    if bind:
        imports_offset = starts_offset + len(starts)
        symbols_offset = imports_offset + 4
        imports_count = 1
        imports = struct.pack("<I", 0) + b"answer\0"
    else:
        imports_offset = 0
        symbols_offset = 0
        imports_count = 0
        imports = b""
    header = struct.pack(
        "<7I", 0, starts_offset, imports_offset, symbols_offset,
        imports_count, 1, 0,
    )
    return header + starts + imports


def _image(*, bind: bool = False) -> bytes:
    image = bytearray(make_executable())
    entry_code = bytes(image[256:264])
    struct.pack_into("<Q", image, 32 + 144 + 8, 512)  # LC_MAIN follows two segment commands
    if bind:
        # A DYLD_CHAINED_PTR_64 bind with import ordinal 0 and no next link.
        struct.pack_into("<Q", image, DATA_FILEOFF, 1 << 63)
    else:
        # A rebase to image_base + 0x1200.
        struct.pack_into("<Q", image, DATA_FILEOFF, 0x1200)
    blob = _chained_blob(bind=bind)
    blob_offset = 0x5000
    image.extend(b"\0" * (blob_offset - len(image)))
    linkedit_command = struct.pack(
        "<II16sQQQQiiII",
        0x19, 72, b"__LINKEDIT".ljust(16, b"\0"),
        IMAGE_BASE + 0x8000, 0x4000, blob_offset, len(blob), 1, 1, 0, 0,
    )
    command_offset = 32 + 192  # two segments, LC_MAIN, LC_BUILD_VERSION
    image[command_offset:command_offset + len(linkedit_command)] = linkedit_command
    fixups_command_offset = command_offset + len(linkedit_command)
    struct.pack_into(
        "<IIII", image, fixups_command_offset,
        LC_DYLD_CHAINED_FIXUPS, 16, blob_offset, len(blob),
    )
    struct.pack_into("<II", image, 16, 6, 280)  # ncmds, sizeofcmds
    image.extend(blob)
    image[512:520] = entry_code
    return bytes(image)


class ChainedRebaseRuntimeTests(unittest.TestCase):
    def test_applies_supported_rebase_and_neutralizes_fixup_command(self):
        source = _image()
        prepared, count = apply_chained_rebases(source)
        self.assertEqual(count, 1)
        self.assertEqual(struct.unpack_from("<Q", prepared, DATA_FILEOFF)[0], IMAGE_BASE + 0x1200)
        self.assertEqual(struct.unpack_from("<II", prepared, FIXUPS_COMMAND_OFFSET + 8), (0, 0))
        # The preparation operation is pure; the original image remains unchanged.
        self.assertEqual(struct.unpack_from("<Q", source, DATA_FILEOFF)[0], 0x1200)

    def test_rejects_symbol_bind_without_mutating_input(self):
        source = _image(bind=True)
        with self.assertRaisesRegex(DyldRuntimeError, "symbol binds require dyld"):
            apply_chained_rebases(source)
        self.assertEqual(struct.unpack_from("<Q", source, DATA_FILEOFF)[0], 1 << 63)

    def test_rejects_out_of_bounds_fixup_blob(self):
        source = bytearray(_image())
        struct.pack_into("<II", source, FIXUPS_COMMAND_OFFSET + 8, len(source) - 4, 16)
        with self.assertRaisesRegex(DyldRuntimeError, "extends beyond"):
            apply_chained_rebases(bytes(source))

    def test_no_fixup_command_is_a_no_op(self):
        source = make_executable()
        prepared, count = apply_chained_rebases(source)
        self.assertEqual(prepared, source)
        self.assertEqual(count, 0)

    def test_runner_applies_rebases_before_starting_executor(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ipa_path = root / "chained-rebase.ipa"
            make_ipa(ipa_path)
            with zipfile.ZipFile(ipa_path, "r") as source:
                members = {name: source.read(name) for name in source.namelist()}
            members["Payload/MiniSmoke.app/MiniSmoke"] = _image()
            with zipfile.ZipFile(ipa_path, "w", compression=zipfile.ZIP_DEFLATED) as target:
                for name, payload in members.items():
                    target.writestr(name, payload)

            helper = root / "inspect-prepared-image"
            helper.write_text("test-only fake helper\n", encoding="utf-8")
            helper.chmod(0o755)

            class FakeProcess:
                pid = 12345

                @staticmethod
                def wait(timeout=None):
                    return 0

            staged = {}
            real_stage = __import__("sandbox").stage_jail_files

            def stage_and_inspect(helper_path, image_path, jail_root, uid, gid):
                staged["root"] = Path(jail_root)
                return real_stage(helper_path, image_path, jail_root, uid, gid)

            def fake_popen(command, **kwargs):
                image = (staged["root"] / "app.macho").read_bytes()
                self.assertEqual(struct.unpack_from("<Q", image, DATA_FILEOFF)[0], IMAGE_BASE + 0x1200)
                self.assertEqual(struct.unpack_from("<II", image, FIXUPS_COMMAND_OFFSET + 8), (0, 0))
                os.write(kwargs["pass_fds"][0], b"MACHO_APP_EXECUTED return=42\n")
                return FakeProcess()

            status = ExecutionStatus(True, "preflight passed", os.getuid(), os.getgid())
            with patch("app_runner.get_execution_status", return_value=status), \
                 patch("app_runner.platform.machine", return_value="aarch64"), \
                 patch("app_runner.make_preexec_fn", return_value=lambda: None), \
                 patch("app_runner.stage_jail_files", side_effect=stage_and_inspect), \
                 patch("app_runner.subprocess.Popen", side_effect=fake_popen), \
                 patch("app_runner.APP_EXECUTABLE", helper):
                result = run_ipa(ipa_path, "chained-rebase.ipa")

        self.assertEqual(result["return_value"], 42)
        self.assertIn("no Darwin or UIKit", result["execution_scope"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
