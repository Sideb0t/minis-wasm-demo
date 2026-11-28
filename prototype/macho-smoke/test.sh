#!/bin/sh
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
BUILD="$HERE/build"
CC=${CC:-cc}
AARCH64_CC=${AARCH64_CC:-aarch64-linux-gnu-gcc}
QEMU_AARCH64=${QEMU_AARCH64:-qemu-aarch64}
mkdir -p "$BUILD"

python3 "$HERE/make_fixture.py" "$BUILD/return42.macho"
"$CC" -std=c11 -Wall -Wextra -Werror -O2 "$HERE/macho_loader.c" -o "$BUILD/macho_loader"
"$BUILD/macho_loader" "$BUILD/return42.macho"
python3 "$HERE/step_test.py" "$BUILD/return42.macho"

python3 - "$BUILD/return42.macho" "$BUILD/modified.macho" <<'PY'
import sys
from pathlib import Path
source = bytearray(Path(sys.argv[1]).read_bytes())
source[128] ^= 1
Path(sys.argv[2]).write_bytes(source)
PY

if "$BUILD/macho_loader" "$BUILD/modified.macho" >/dev/null 2>&1; then
  echo "FAIL: host loader accepted modified code" >&2
  exit 1
fi
if python3 "$HERE/step_test.py" "$BUILD/modified.macho" >/dev/null 2>&1; then
  echo "FAIL: instruction test accepted modified code" >&2
  exit 1
fi

if command -v "$AARCH64_CC" >/dev/null 2>&1 && command -v "$QEMU_AARCH64" >/dev/null 2>&1; then
  "$AARCH64_CC" -static -std=c11 -Wall -Wextra -Werror -O2 \
    "$HERE/macho_loader.c" -o "$BUILD/macho_loader.aarch64"
  echo "AARCH64_QEMU_USER_START (Linux/AArch64 process emulated on this host)"
  "$QEMU_AARCH64" -cpu max "$BUILD/macho_loader.aarch64" "$BUILD/return42.macho"
  if "$QEMU_AARCH64" -cpu max "$BUILD/macho_loader.aarch64" "$BUILD/modified.macho" >/dev/null 2>&1; then
    echo "FAIL: AArch64 loader accepted modified code" >&2
    exit 1
  fi
  echo "AARCH64_REJECT_OK modified code refused before execution"
else
  echo "AARCH64_QEMU_USER_SKIPPED (install cross-GCC and qemu-user to enable)"
fi

echo "REJECT_OK modified code refused by host parser and instruction test"
