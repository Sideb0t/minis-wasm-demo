#!/usr/bin/env python3
"""End-to-end test of the isolated test-only libc bridge on Linux/AArch64 QEMU."""
from __future__ import annotations

import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BRIDGE_DIR = ROOT / "prototype" / "libsystem-bridge"
sys.path.insert(0, str(ROOT))
from dyld_libsystem_compat import LIBSYSTEM_RUNTIME_REQUIREMENTS, LIBSYSTEM_TO_LINUX_LIBC  # noqa: E402


class LibSystemArm64BridgeTests(unittest.TestCase):
    def test_generated_arm64_fixture_calls_explicit_libc_function_pointers(self):
        compiler = shutil.which(os.environ.get("AARCH64_CC", "aarch64-linux-gnu-gcc"))
        qemu = shutil.which(os.environ.get("QEMU_AARCH64", "qemu-aarch64"))
        if compiler is None or qemu is None:
            self.skipTest("AArch64 cross-compiler or qemu-aarch64 is unavailable")

        with tempfile.TemporaryDirectory(prefix="libsystem-bridge-qemu-") as temporary:
            directory = Path(temporary)
            generated_source = directory / "generated_arm64_fixture.c"
            executable = directory / "libsystem_bridge.aarch64"
            generator = BRIDGE_DIR / "make_fixture.py"
            generate = [sys.executable, str(generator), str(generated_source)]
            for symbol in LIBSYSTEM_TO_LINUX_LIBC:
                generate.extend(("--supported", symbol))
            for symbol in LIBSYSTEM_RUNTIME_REQUIREMENTS:
                generate.extend(("--runtime-required", symbol))
            subprocess.run(generate, check=True, capture_output=True, text=True, timeout=10)

            compile_command = [
                compiler,
                "-static",
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-O2",
                "-fno-stack-protector",
                "-I",
                str(BRIDGE_DIR),
                str(BRIDGE_DIR / "libsystem_bridge.c"),
                str(generated_source),
                "-o",
                str(executable),
            ]
            compiled = subprocess.run(
                compile_command, check=False, capture_output=True, text=True, timeout=30
            )
            self.assertEqual(
                compiled.returncode,
                0,
                msg=f"AArch64 fixture compile failed:\n{compiled.stdout}\n{compiled.stderr}",
            )

            elf_header = executable.read_bytes()[:20]
            self.assertGreaterEqual(len(elf_header), 20)
            self.assertEqual(elf_header[:4], b"\x7fELF", "generated fixture is not ELF")
            self.assertEqual(struct.unpack_from("<H", elf_header, 18)[0], 183,
                             "generated fixture is not EM_AARCH64")

            result = subprocess.run(
                [qemu, "-cpu", "max", str(executable)],
                check=False,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(
                result.returncode,
                0,
                msg=(
                    "AArch64 fixture failed under QEMU; exit status "
                    f"{result.returncode}, stdout={result.stdout!r}, stderr={result.stderr!r}"
                ),
            )
