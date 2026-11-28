#!/usr/bin/env python3
"""Build the tiny browser WASM module and optional native Mach-O app runner."""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent

# Sections encode: one (i32, i32) -> i32 type, one function, an "add" export,
# and a body that loads both arguments, adds them, and returns the result.
WASM = bytes.fromhex(
    "0061736d01000000"  # magic + version
    "01070160027f7f017f"  # type section
    "03020100"  # function section
    "070701036164640000"  # export section: function 0 as "add"
    "0a09010700200020016a0b"  # code section
)

wasm_path = ROOT / "demo.wasm"
wasm_path.write_bytes(WASM)
print(f"Built {wasm_path.name} ({len(WASM)} bytes)")

compiler = os.environ.get("CC", "cc")
if shutil.which(compiler):
    source = ROOT / "prototype" / "macho-smoke" / "app_macho_exec.c"
    output = ROOT / "app_macho_exec"
    try:
        subprocess.run(
            [compiler, "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2", "-static", str(source), "-o", str(output)],
            check=True,
        )
    except subprocess.CalledProcessError as exc:
        raise SystemExit(f"Failed to build the constrained Mach-O runner with {compiler} (exit {exc.returncode}).") from exc
    output.chmod(0o755)
    print(f"Built {output.name}; execution is available only on Linux/AArch64")
else:
    print(f"C compiler {compiler!r} not found; IPA launch support is unavailable until a compiler is installed.")
