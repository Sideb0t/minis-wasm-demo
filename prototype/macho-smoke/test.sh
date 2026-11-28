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
  PYTHONPATH="$HERE/../..${PYTHONPATH:+:$PYTHONPATH}" python3 -m unittest -v test_dyld_libsystem_bridge
  PYTHONPATH="$HERE/../..${PYTHONPATH:+:$PYTHONPATH}" python3 -m unittest -v test_dyld_macho_dlopen
  "$AARCH64_CC" -static -std=c11 -Wall -Wextra -Werror -O2 \
    "$HERE/macho_loader.c" -o "$BUILD/macho_loader.aarch64"
  echo "AARCH64_QEMU_USER_START (Linux/AArch64 process emulated on this host)"
  "$QEMU_AARCH64" -cpu max "$BUILD/macho_loader.aarch64" "$BUILD/two-segment.macho"
  "$QEMU_AARCH64" -cpu max "$BUILD/macho_loader.aarch64" "$BUILD/linked-symbol.macho"
  "$AARCH64_CC" -static -std=c11 -Wall -Wextra -Werror -O2 \
    -DOPEN_MINIS_QEMU_FIXTURE_ONLY=1 \
    "$HERE/app_macho_exec.c" -o "$BUILD/app_macho_exec.pair-fixture.aarch64"
  python3 "$HERE/run_synthetic_pair_qemu.py" \
    "$BUILD/app_macho_exec.pair-fixture.aarch64" "$QEMU_AARCH64"
  python3 "$HERE/make_minimal_app.py" "$BUILD/minimal-app.ipa"
  python3 - "$BUILD/minimal-app.ipa" "$BUILD/minimal-app.macho" <<'PY'
import sys
import zipfile

with zipfile.ZipFile(sys.argv[1], "r") as archive:
    with archive.open("Payload/MiniSmoke.app/MiniSmoke") as source, open(sys.argv[2], "wb") as target:
        target.write(source.read())
PY
  "$AARCH64_CC" -static -std=c11 -Wall -Wextra -Werror -O2 \
    "$HERE/app_macho_exec.c" -o "$BUILD/app_macho_exec.production.aarch64"
  "$QEMU_AARCH64" -cpu max "$BUILD/app_macho_exec.production.aarch64" --sandbox-policy-version \
    | grep -F "APP_MACHO_EXEC_SANDBOX=seccomp-deny-default-v1" >/dev/null
  if "$QEMU_AARCH64" -cpu max "$BUILD/app_macho_exec.production.aarch64" \
      "$BUILD/minimal-app.macho" "Mini Smoke" 3 4 5 \
      3>"$BUILD/production-direct-result.txt" \
      >"$BUILD/production-direct-stdout.txt" 2>"$BUILD/production-direct-stderr.txt"; then
    echo "FAIL: production helper accepted an unsandboxed direct invocation" >&2
    exit 1
  fi
  if ! grep -E "production helper (could not verify its Linux capability sets|requires (a dropped, single-identity sandbox account|empty Linux capability sets|PR_SET_NO_NEW_PRIVS from its sandbox launcher|the sandbox parent-death signal|the configured hard and soft resource limits|an inherited root-supervisor launch socket))" \
      "$BUILD/production-direct-stderr.txt" >/dev/null; then
    cat "$BUILD/production-direct-stderr.txt" >&2
    echo "FAIL: production helper did not report the expected sandbox guard" >&2
    exit 1
  fi
  echo "AARCH64_PRODUCTION_HELPER_FAIL_CLOSED_OK unsandboxed direct invocation refused"
  python3 "$HERE/make_synthetic_dylib_pair.py" "$BUILD/pair-inputs"
  if "$QEMU_AARCH64" -cpu max "$BUILD/app_macho_exec.production.aarch64" \
      "$BUILD/pair-inputs/synthetic-main.macho" "Synthetic Pair" 3 \
      /embedded.dylib 4 5 \
      3>"$BUILD/production-pair-direct-result.txt" \
      >"$BUILD/production-pair-direct-stdout.txt" \
      2>"$BUILD/production-pair-direct-stderr.txt"; then
    echo "FAIL: production helper accepted an unsandboxed dylib image-set invocation" >&2
    exit 1
  fi
  if ! grep -E "production helper (could not verify its Linux capability sets|requires (a dropped, single-identity sandbox account|empty Linux capability sets|PR_SET_NO_NEW_PRIVS from its sandbox launcher|the sandbox parent-death signal|the configured hard and soft resource limits|an inherited root-supervisor launch socket))" \
      "$BUILD/production-pair-direct-stderr.txt" >/dev/null; then
    cat "$BUILD/production-pair-direct-stderr.txt" >&2
    echo "FAIL: unsandboxed image-set invocation did not stop at the production sandbox guard" >&2
    exit 1
  fi
  echo "AARCH64_PRODUCTION_PAIR_HELPER_FAIL_CLOSED_OK unsandboxed image-set invocation refused"
  "$AARCH64_CC" -static -std=c11 -Wall -Wextra -Werror -O2 -DOPEN_MINIS_QEMU_FIXTURE_ONLY=1 \
    "$HERE/app_macho_exec.c" -o "$BUILD/app_macho_exec.aarch64"
  "$QEMU_AARCH64" -cpu max "$BUILD/app_macho_exec.aarch64" --sandbox-policy-version \
    | grep -F "APP_MACHO_EXEC_SANDBOX=unsupported" >/dev/null
  "$QEMU_AARCH64" -cpu max "$BUILD/app_macho_exec.aarch64" \
    "$BUILD/minimal-app.macho" "Mini Smoke" 3 3>"$BUILD/app-result.txt"
  app_result=$(cat "$BUILD/app-result.txt")
  echo "$app_result"
  echo "$app_result" | grep -F "MACHO_APP_EXECUTED return=42" >/dev/null
  python3 - "$BUILD/chained-rebase.macho" "$HERE/../.." <<'PY'
import sys
from pathlib import Path

sys.path.insert(0, str(Path(sys.argv[2]).resolve()))
from test_dyld_runtime import _image
from dyld_runtime import apply_chained_rebases

prepared, count = apply_chained_rebases(_image())
if count != 1:
    raise SystemExit(f"expected one chained rebase, got {count}")
Path(sys.argv[1]).write_bytes(prepared)
PY
  "$QEMU_AARCH64" -cpu max "$BUILD/app_macho_exec.aarch64" \
    "$BUILD/chained-rebase.macho" "Mini Smoke" 3 3>"$BUILD/chained-rebase-result.txt"
  rebase_result=$(cat "$BUILD/chained-rebase-result.txt")
  echo "$rebase_result"
  echo "$rebase_result" | grep -F "MACHO_APP_EXECUTED return=42" >/dev/null
  echo "AARCH64_QEMU_CHAINED_REBASE_OK prepared image was mapped and entered"
  python3 - "$BUILD/minimal-app.macho" "$BUILD" <<'PY'
import struct
import sys
from pathlib import Path

source = Path(sys.argv[1]).read_bytes()
directory = Path(sys.argv[2])

image = bytearray(source)
# LC_BUILD_VERSION follows two segments (72 bytes each) and LC_MAIN (24 bytes).
struct.pack_into("<I", image, 32 + 72 + 72 + 24 + 8, 7)  # iOS Simulator, not device iOS
directory.joinpath("wrong-platform.macho").write_bytes(image)

image = bytearray(source)
struct.pack_into("<Q", image, 32 + 144 + 8, 0x4000)  # entry into __DATA
directory.joinpath("entry-in-data-app.macho").write_bytes(image)

image = bytearray(source)
struct.pack_into("<Q", image, 32 + 72 + 24, 0x100000000)  # overlap __TEXT
directory.joinpath("overlapping-app.macho").write_bytes(image)

image = bytearray(source)
struct.pack_into("<I", image, 32 + 60, 7)  # __TEXT initprot = RWX
directory.joinpath("writable-executable-app.macho").write_bytes(image)

image = bytearray(source)
struct.pack_into("<II", image, 32 + 192, 0x0C, 32)  # LC_LOAD_DYLIB
struct.pack_into("<I", image, 32 + 192 + 8, 24)
image[32 + 192 + 24:32 + 192 + 26] = b"x\0"
struct.pack_into("<II", image, 16, 5, 224)  # command count and command bytes
directory.joinpath("dynamic-dependency-app.macho").write_bytes(image)
PY
  for bad in "$BUILD/wrong-platform.macho" "$BUILD/entry-in-data-app.macho" \
      "$BUILD/overlapping-app.macho" "$BUILD/writable-executable-app.macho" \
      "$BUILD/dynamic-dependency-app.macho"; do
    if "$QEMU_AARCH64" -cpu max "$BUILD/app_macho_exec.aarch64" "$bad" "Mini Smoke" 3 3>/dev/null >/dev/null 2>&1; then
      echo "FAIL: app executor accepted $(basename "$bad")" >&2
      exit 1
    fi
  done
  echo "AARCH64_QEMU_APP_EXEC_OK .app entry returned 42; unsupported platform, entry, overlap, W+X, and dylib cases rejected"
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
