#!/usr/bin/env python3
"""End-to-end QEMU tests for the isolated test-only Mach-O dlopen/dlsym fixture."""
from __future__ import annotations

import os
import importlib.util
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PROTO = ROOT / "prototype" / "macho-dlopen"
_GENERATOR_SPEC = importlib.util.spec_from_file_location(
    "macho_dlopen_fixture_generator", PROTO / "make_fixture.py"
)
if _GENERATOR_SPEC is None or _GENERATOR_SPEC.loader is None:
    raise ImportError("could not load the Mach-O dlopen fixture generator")
_GENERATOR = importlib.util.module_from_spec(_GENERATOR_SPEC)
_GENERATOR_SPEC.loader.exec_module(_GENERATOR)
DYLIB_BASE = _GENERATOR.DYLIB_BASE
LC_LOAD_DYLIB = _GENERATOR.LC_LOAD_DYLIB
LC_SEGMENT_64 = _GENERATOR.LC_SEGMENT_64
LC_ROUTINES_64 = _GENERATOR.LC_ROUTINES_64
SYMBOL = _GENERATOR.SYMBOL
make_dylib = _GENERATOR.make_dylib
write_bundle = _GENERATOR.write_bundle

TEST_PATH = "Frameworks/libAnswer.dylib"
TEST_MODE = "2"


def _command_offset(image: bytes | bytearray, command_id: int) -> int:
    command_count = struct.unpack_from("<I", image, 16)[0]
    cursor = 32
    for _ in range(command_count):
        found, command_size = struct.unpack_from("<II", image, cursor)
        if found == command_id:
            return cursor
        cursor += command_size
    raise AssertionError(f"Mach-O command {command_id:#x} not found")


def _append_load_command(image: bytes, command: bytes) -> bytes:
    if len(command) % 8:
        raise AssertionError("fixture load command must be 8-byte aligned")
    mutated = bytearray(image)
    count, size = struct.unpack_from("<II", mutated, 16)
    end = 32 + size
    if end + len(command) >= 0x400:
        raise AssertionError("fixture header has no room before its code area")
    mutated[end:end + len(command)] = command
    struct.pack_into("<II", mutated, 16, count + 1, size + len(command))
    return bytes(mutated)


def _dylib_command(name: bytes) -> bytes:
    encoded = name + b"\0"
    size = (24 + len(encoded) + 7) & ~7
    return struct.pack("<IIIIII", LC_LOAD_DYLIB, size, 24, 0, 0, 0) + encoded + bytes(size - 24 - len(encoded))


def _routines_64_command() -> bytes:
    # LC_ROUTINES_64 with zeroed routine addresses; the loader must reject the
    # command rather than ever invoking a constructor.
    return struct.pack("<II8Q", LC_ROUTINES_64, 72, *([0] * 8))


def _with_mod_init_func_section(image: bytes) -> bytes:
    mutated = bytearray(image)
    segment_at = _command_offset(mutated, LC_SEGMENT_64)
    command_count, command_bytes = struct.unpack_from("<II", mutated, 16)
    old_end = 32 + command_bytes
    tail = bytes(mutated[segment_at + 72:old_end])
    new_end = old_end + 80
    if new_end >= 0x400:
        raise AssertionError("fixture header has no room for the constructor section")
    mutated[segment_at + 152:segment_at + 152 + len(tail)] = tail
    section = struct.pack(
        "<16s16sQQIIIIIIII",
        b"__mod_init_func\0".ljust(16, b"\0"),
        b"__TEXT\0".ljust(16, b"\0"),
        DYLIB_BASE + 0x800,
        8,
        0x800,
        3,
        0,
        0,
        0x9,  # S_MOD_INIT_FUNC_POINTERS
        0,
        0,
        0,
    )
    mutated[segment_at + 72:segment_at + 152] = section
    struct.pack_into("<I", mutated, segment_at + 4, 152)
    struct.pack_into("<I", mutated, segment_at + 64, 1)
    struct.pack_into("<II", mutated, 16, command_count, command_bytes + 80)
    return bytes(mutated)


class MachODlopenDlsymQemuTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.compiler = shutil.which(os.environ.get("AARCH64_CC", "aarch64-linux-gnu-gcc"))
        cls.qemu = shutil.which(os.environ.get("QEMU_AARCH64", "qemu-aarch64"))
        if cls.compiler is None or cls.qemu is None:
            raise unittest.SkipTest("AArch64 cross-compiler or qemu-aarch64 is unavailable")
        cls.temporary = tempfile.TemporaryDirectory(prefix="macho-dlopen-qemu-")
        cls.temp_root = Path(cls.temporary.name)
        cls.runner = cls.temp_root / "macho_dlopen_fixture.aarch64"
        source = PROTO / "macho_dlopen_fixture.c"
        command = [
            cls.compiler,
            "-static",
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-O2",
            "-fno-stack-protector",
            "-DOPEN_MINIS_QEMU_FIXTURE_ONLY=1",
            str(source),
            "-o",
            str(cls.runner),
        ]
        compiled = subprocess.run(command, cwd=ROOT, check=False, capture_output=True,
                                  text=True, timeout=60)
        if compiled.returncode != 0:
            raise AssertionError(
                "test-only AArch64 Mach-O runtime failed to compile:\n"
                f"stdout={compiled.stdout}\nstderr={compiled.stderr}"
            )
        elf_header = cls.runner.read_bytes()[:20]
        if elf_header[:4] != b"\x7fELF" or struct.unpack_from("<H", elf_header, 18)[0] != 183:
            raise AssertionError("test runner is not a statically built EM_AARCH64 ELF")

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, "temporary"):
            cls.temporary.cleanup()

    def _bundle(self, name: str, *, reexport: bool = False) -> tuple[Path, Path, Path]:
        bundle = self.temp_root / f"{self.id().rsplit('.', 1)[-1]}-{name}.app"
        if bundle.exists():
            shutil.rmtree(bundle)
        app_path, dylib_path = write_bundle(bundle, reexport=reexport)
        return bundle, app_path, dylib_path

    def _qemu(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [self.qemu, "-cpu", "max", str(self.runner), *arguments],
            check=False,
            capture_output=True,
            text=True,
            timeout=20,
        )

    def _probe(self, bundle: Path, path: str = TEST_PATH,
               symbol: str = SYMBOL.decode("ascii"), flags: str = TEST_MODE):
        return self._qemu("--probe", str(bundle), path, symbol, flags)

    def test_arm64_app_really_calls_macho_dlopen_dlsym_and_export_under_qemu(self):
        bundle, app_path, _ = self._bundle("success")
        result = self._qemu(str(app_path), str(bundle))
        self.assertEqual(
            result.returncode,
            0,
            msg=f"QEMU fixture failed: stdout={result.stdout!r}, stderr={result.stderr!r}",
        )
        self.assertIn(
            "MACHO_DLOPEN_DLSYM_FIXTURE_OK result=1337 handle=controlled "
            "symbol=_fixture_answer export-trie=1",
            result.stdout,
        )

    def test_dlopen_requires_one_exact_bundle_relative_path_and_mode(self):
        bundle, _, _ = self._bundle("path")
        cases = [
            ("../Frameworks/libAnswer.dylib", TEST_MODE),
            (str(bundle / "Frameworks" / "libAnswer.dylib"), TEST_MODE),
            (TEST_PATH, "0"),
            ("@rpath/libAnswer.dylib", TEST_MODE),
        ]
        for path, mode in cases:
            with self.subTest(path=path, mode=mode):
                result = self._probe(bundle, path=path, flags=mode)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("MACHO_DLOPEN_REJECT_OK", result.stdout)

    def test_dlsym_only_returns_an_export_trie_symbol_and_rejects_forged_handle(self):
        bundle, _, _ = self._bundle("symbol")
        missing = self._probe(bundle, symbol="_not_exported")
        self.assertEqual(missing.returncode, 0, missing.stderr)
        self.assertIn("MACHO_DLSYM_REJECT_OK", missing.stdout)

        invalid = self._qemu("--probe-invalid-handle", str(bundle))
        self.assertEqual(invalid.returncode, 0, invalid.stderr)
        self.assertIn("MACHO_DLSYM_INVALID_HANDLE_REJECT_OK", invalid.stdout)

        exported = self._probe(bundle)
        self.assertEqual(exported.returncode, 0, exported.stderr)
        self.assertIn("MACHO_DLSYM_EXPORT_OK", exported.stdout)

    def test_dlopen_fails_closed_for_unknown_format_dependency_cycles_constructors_and_reexports(self):
        base_bundle, _, base_dylib = self._bundle("mutations-base")
        original = base_dylib.read_bytes()
        variants: list[tuple[str, bytes]] = []

        wrong_magic = bytearray(original)
        wrong_magic[0] ^= 1
        variants.append(("unknown-format", bytes(wrong_magic)))

        variants.append(("dependency", _append_load_command(
            original, _dylib_command(b"@rpath/libDependency.dylib"))))
        # A direct self-reference is a cyclic dependency; every dependency is
        # refused before a graph or dependency loader can be entered.
        variants.append(("cyclic-dependency", _append_load_command(
            original, _dylib_command(b"@rpath/libAnswer.dylib"))))
        variants.append(("constructor", _append_load_command(
            original, _routines_64_command())))
        variants.append(("constructor-section", _with_mod_init_func_section(original)))

        cyclic_trie = bytearray(original)
        trie_command = _command_offset(cyclic_trie, 0x80000033)
        trie_offset = struct.unpack_from("<I", cyclic_trie, trie_command + 8)[0]
        child_offset_at = trie_offset + 2 + len(SYMBOL) + 1
        cyclic_trie[child_offset_at] = 0
        variants.append(("cyclic-export-trie", bytes(cyclic_trie)))

        reexport_bundle, _, reexport_dylib = self._bundle("reexport", reexport=True)
        variants.append(("re-export", reexport_dylib.read_bytes()))

        for label, variant in variants:
            with self.subTest(case=label):
                bundle = self.temp_root / f"negative-{label}.app"
                framework_dir = bundle / "Frameworks"
                framework_dir.mkdir(parents=True, exist_ok=True)
                (bundle / "Info.plist").write_bytes((base_bundle / "Info.plist").read_bytes())
                (framework_dir / "libAnswer.dylib").write_bytes(variant)
                result = self._probe(bundle)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("MACHO_DLOPEN_REJECT_OK", result.stdout)


if __name__ == "__main__":
    unittest.main()
