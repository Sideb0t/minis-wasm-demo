#!/usr/bin/env python3
"""Write a minimal WebAssembly module exporting add(i32, i32) -> i32."""
from pathlib import Path

# Sections encode: one (i32, i32) -> i32 type, one function, an "add" export,
# and a body that loads both arguments, adds them, and returns the result.
WASM = bytes.fromhex(
    "0061736d01000000"  # magic + version
    "01070160027f7f017f"  # type section
    "03020100"  # function section
    "070701036164640000"  # export section: function 0 as "add"
    "0a09010700200020016a0b"  # code section
)

output = Path(__file__).resolve().parent / "demo.wasm"
output.write_bytes(WASM)
print(f"Built {output.name} ({len(WASM)} bytes)")
