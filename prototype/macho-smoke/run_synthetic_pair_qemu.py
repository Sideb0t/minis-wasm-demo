#!/usr/bin/env python3
"""Run the exact synthetic dylib pair and fail-closed mutations under QEMU."""
from __future__ import annotations

import argparse
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT))

from make_synthetic_dylib_pair import (  # noqa: E402
    DYLIB_BASE,
    INSTALL_NAME,
    MAIN_BASE,
    MAIN_LINKEDIT_OFFSET,
    PAGE,
    make_pair,
)
from dyld_loader_model import load_synthetic_images  # noqa: E402

EXPECTED = "SYNTHETIC_DYLIB_CALL_OK return=42 ordinal=1 symbol=answer fixture-only=1"


def _run(qemu: str, runner: Path, main_path: Path, dylib_path: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [qemu, "-cpu", "max", str(runner), str(main_path), str(dylib_path)],
        check=False,
        capture_output=True,
        text=True,
        timeout=15,
    )


def _expect_rejected(label: str, qemu: str, runner: Path, main: bytes, dylib: bytes,
                     directory: Path) -> None:
    main_path = directory / f"bad-{label}-main.macho"
    dylib_path = directory / f"bad-{label}-libAnswer.dylib"
    main_path.write_bytes(main)
    dylib_path.write_bytes(dylib)
    result = _run(qemu, runner, main_path, dylib_path)
    if result.returncode == 0:
        raise AssertionError(f"runner accepted mutated fixture {label}: {result.stdout!r}")
    if "exact synthetic" not in result.stderr:
        raise AssertionError(f"unexpected rejection for {label}: {result.stderr!r}")
    print(f"SYNTHETIC_PAIR_REJECT_OK case={label}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runner", type=Path)
    parser.add_argument("qemu", help="qemu-aarch64 executable")
    args = parser.parse_args()
    if not args.runner.is_file():
        raise SystemExit(f"runner does not exist: {args.runner}")

    main_image, dylib_image = make_pair()
    # Check the existing bytearray-only model resolves the same ordinal to the
    # same export before exercising actual ARM64 instructions under QEMU.
    loaded = load_synthetic_images(
        main_image,
        {INSTALL_NAME.decode("ascii"): dylib_image},
        {"@main": MAIN_BASE, INSTALL_NAME.decode("ascii"): DYLIB_BASE},
    )
    resolved = int.from_bytes(loaded["@main"].segment("__DATA").data[:8], "little")
    expected_address = DYLIB_BASE + 0x400
    if resolved != expected_address:
        raise AssertionError(f"bytearray model resolved {resolved:#x}, expected {expected_address:#x}")

    with tempfile.TemporaryDirectory(prefix="synthetic-dylib-qemu-") as temp:
        directory = Path(temp)
        main_path = directory / "synthetic-main.macho"
        dylib_path = directory / "libAnswer.dylib"
        main_path.write_bytes(main_image)
        dylib_path.write_bytes(dylib_image)
        result = _run(args.qemu, args.runner, main_path, dylib_path)
        if result.returncode != 0 or EXPECTED not in result.stdout:
            raise AssertionError(
                "synthetic ARM64 pair did not return 42 under QEMU; "
                f"status={result.returncode}, stdout={result.stdout!r}, stderr={result.stderr!r}"
            )
        print("BYTEARRAY_MODEL_BIND_OK ordinal=1 symbol=answer address=0x200000400")
        print(result.stdout.strip())

        bad_main = bytearray(main_image)
        bad_main[0x300] ^= 0x01
        _expect_rejected("main-code", args.qemu, args.runner, bytes(bad_main), dylib_image, directory)

        bad_main = bytearray(main_image)
        struct.pack_into("<I", bad_main, MAIN_LINKEDIT_OFFSET + 68, 2)
        _expect_rejected("library-ordinal", args.qemu, args.runner, bytes(bad_main), dylib_image, directory)

        bad_main = bytearray(main_image)
        bad_main[MAIN_LINKEDIT_OFFSET + 72] ^= 0x01
        _expect_rejected("import-symbol", args.qemu, args.runner, bytes(bad_main), dylib_image, directory)

        bad_main = bytearray(main_image)
        struct.pack_into("<Q", bad_main, PAGE, 0)
        _expect_rejected("bind-pointer", args.qemu, args.runner, bytes(bad_main), dylib_image, directory)

        bad_dylib = bytearray(dylib_image)
        bad_dylib[0x400] ^= 0x01
        _expect_rejected("export-code", args.qemu, args.runner, main_image, bytes(bad_dylib), directory)

        bad_dylib = bytearray(dylib_image)
        install_id_name_offset = 32 + 2 * 72 + 24
        bad_dylib[install_id_name_offset] = ord("X")
        _expect_rejected("install-name", args.qemu, args.runner, main_image, bytes(bad_dylib), directory)

        bad_dylib = bytearray(dylib_image)
        bad_dylib[PAGE + 2] ^= 0x01
        _expect_rejected("export-trie", args.qemu, args.runner, main_image, bytes(bad_dylib), directory)

    print("SYNTHETIC_PAIR_QEMU_REGRESSIONS_OK mutations=7")


if __name__ == "__main__":
    main()
