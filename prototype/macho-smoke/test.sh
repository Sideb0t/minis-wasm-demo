#!/bin/sh
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
BUILD="$HERE/build"
CC=${CC:-cc}
AARCH64_CC=${AARCH64_CC:-aarch64-linux-gnu-gcc}
QEMU_AARCH64=${QEMU_AARCH64:-qemu-aarch64}
mkdir -p "$BUILD"

python3 "$HERE/make_fixture.py" "$BUILD/two-segment.macho"
python3 "$HERE/test_symbol_link.py"
python3 "$HERE/test_chained_fixups.py"
"$CC" -std=c11 -Wall -Wextra -Werror -O2 "$HERE/macho_loader.c" -o "$BUILD/macho_loader"
"$BUILD/macho_loader" "$BUILD/two-segment.macho"
python3 "$HERE/step_test.py" "$BUILD/two-segment.macho"
python3 "$HERE/symbol_link.py" fixtures "$BUILD/caller.o" "$BUILD/provider.o"
python3 "$HERE/symbol_link.py" link "$BUILD/caller.o" "$BUILD/provider.o" "$BUILD/linked-symbol.macho"
"$BUILD/macho_loader" "$BUILD/linked-symbol.macho"

python3 - "$BUILD/two-segment.macho" "$BUILD/modified-code.macho" \
  "$BUILD/overlapping-segments.macho" "$BUILD/entry-in-data.macho" \
  "$BUILD/linked-symbol.macho" "$BUILD/modified-linked-code.macho" <<'PY'
import struct
import sys
from pathlib import Path

original = bytearray(Path(sys.argv[1]).read_bytes())
modified = bytearray(original)
modified[256] ^= 1
Path(sys.argv[2]).write_bytes(modified)

overlap = bytearray(original)
# The __DATA vmaddr field is 32-byte Mach-O header + 72-byte __TEXT command + 24.
struct.pack_into("<Q", overlap, 32 + 72 + 24, 0x100000000)
Path(sys.argv[3]).write_bytes(overlap)

entry_in_data = bytearray(original)
# LC_MAIN follows the two 72-byte segment commands; its entryoff is at +8.
struct.pack_into("<Q", entry_in_data, 32 + 144 + 8, 0x4000)
Path(sys.argv[4]).write_bytes(entry_in_data)

modified_link = bytearray(Path(sys.argv[5]).read_bytes())
modified_link[256] ^= 0x04
Path(sys.argv[6]).write_bytes(modified_link)
PY

expect_host_reject() {
  label=$1
  path=$2
  if "$BUILD/macho_loader" "$path" >/dev/null 2>&1; then
    echo "FAIL: host loader accepted $label" >&2
    exit 1
  fi
  if python3 "$HERE/step_test.py" "$path" >/dev/null 2>&1; then
    echo "FAIL: fixture interpreter accepted $label" >&2
    exit 1
  fi
  echo "REJECT_OK host refused $label"
}

expect_host_reject "modified instructions" "$BUILD/modified-code.macho"
expect_host_reject "overlapping virtual segments" "$BUILD/overlapping-segments.macho"
expect_host_reject "LC_MAIN entry in __DATA" "$BUILD/entry-in-data.macho"
expect_host_reject "modified linked branch" "$BUILD/modified-linked-code.macho"

if command -v "$AARCH64_CC" >/dev/null 2>&1 && command -v "$QEMU_AARCH64" >/dev/null 2>&1; then
  "$AARCH64_CC" -static -std=c11 -Wall -Wextra -Werror -O2 \
    "$HERE/macho_loader.c" -o "$BUILD/macho_loader.aarch64"
  echo "AARCH64_QEMU_USER_START (Linux/AArch64 process emulated on this host)"
  "$QEMU_AARCH64" -cpu max "$BUILD/macho_loader.aarch64" "$BUILD/two-segment.macho"
  "$QEMU_AARCH64" -cpu max "$BUILD/macho_loader.aarch64" "$BUILD/linked-symbol.macho"
  for bad in "$BUILD/modified-code.macho" "$BUILD/overlapping-segments.macho" \
    "$BUILD/entry-in-data.macho" "$BUILD/modified-linked-code.macho"; do
    if "$QEMU_AARCH64" -cpu max "$BUILD/macho_loader.aarch64" "$bad" >/dev/null 2>&1; then
      echo "FAIL: AArch64 loader accepted $(basename "$bad")" >&2
      exit 1
    fi
  done
  echo "AARCH64_REJECT_OK malformed variants refused before execution"
else
  echo "AARCH64_QEMU_USER_SKIPPED (install cross-GCC and qemu-user to enable)"
fi

echo "REJECT_OK modified code, linked branch, overlapping segments, and invalid entry were refused"
