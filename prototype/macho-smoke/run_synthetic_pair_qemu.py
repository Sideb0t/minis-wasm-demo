#!/usr/bin/env python3
"""Exercise app_macho_exec's bounded image-set loader on synthetic fixtures under QEMU."""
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
    ENTRY_OFFSET,
    INSTALL_NAME,
    LC_BUILD_VERSION,
    LC_ID_DYLIB,
    LC_LOAD_DYLIB,
    MAIN_BASE,
    MAIN_LINKEDIT_OFFSET,
    PAGE,
    make_pair,
)
from dyld_loader_model import load_synthetic_images  # noqa: E402

EXPECTED_RESULT = "MACHO_APP_EXECUTED return=42"


def _command_offset(image: bytes | bytearray, command_id: int) -> int:
    command_count = struct.unpack_from("<I", image, 16)[0]
    cursor = 32
    for _ in range(command_count):
        found_id, command_size = struct.unpack_from("<II", image, cursor)
        if found_id == command_id:
            return cursor
        cursor += command_size
    raise AssertionError(f"load command {command_id:#x} not found")


def _append_build_version(image: bytes, platform: int) -> bytes:
    mutated = bytearray(image)
    command_count, command_bytes = struct.unpack_from("<II", mutated, 16)
    command_at = 32 + command_bytes
    if command_at + 24 > ENTRY_OFFSET:
        raise AssertionError("synthetic header has no room for an appended platform command")
    struct.pack_into("<IIIIII", mutated, command_at,
                     LC_BUILD_VERSION, 24, platform, 0x000D0000, 0x000D0000, 0)
    struct.pack_into("<II", mutated, 16, command_count + 1, command_bytes + 24)
    return bytes(mutated)


def _run(qemu: str, runner: Path, main_path: Path,
         dylib_path: Path | None) -> tuple[subprocess.CompletedProcess[str], str]:
    with tempfile.TemporaryFile() as result_file:
        fd = result_file.fileno()
        command = [qemu, "-cpu", "max", str(runner), str(main_path), "Synthetic Pair", str(fd)]
        if dylib_path is not None:
            command.append(str(dylib_path))
        result = subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
            timeout=15,
            pass_fds=(fd,),
        )
        result_file.seek(0)
        return result, result_file.read().decode("utf-8", "replace")


def _expect_rejected(label: str, qemu: str, runner: Path, main: bytes, dylib: bytes,
                     directory: Path) -> None:
    main_path = directory / f"bad-{label}-main.macho"
    dylib_path = directory / f"bad-{label}-embedded.dylib"
    main_path.write_bytes(main)
    dylib_path.write_bytes(dylib)
    result, channel = _run(qemu, runner, main_path, dylib_path)
    if result.returncode == 0 or channel:
        raise AssertionError(
            f"app_macho_exec entered a mutated fixture {label}: "
            f"status={result.returncode}, channel={channel!r}, stderr={result.stderr!r}"
        )
    print(f"APP_MACHO_EXEC_PAIR_REJECT_OK case={label}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runner", type=Path, help="fixture-mode build of app_macho_exec.c")
    parser.add_argument("qemu", help="qemu-aarch64 executable")
    args = parser.parse_args()
    if not args.runner.is_file():
        raise SystemExit(f"runner does not exist: {args.runner}")

    main_image, dylib_image = make_pair()
    # The Python model remains a cross-check, but native execution below uses
    # the same app_macho_exec.c implementation built for the production helper.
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
        dylib_path = directory / "embedded.dylib"
        main_path.write_bytes(main_image)
        dylib_path.write_bytes(dylib_image)
        result, channel = _run(args.qemu, args.runner, main_path, dylib_path)
        if result.returncode != 0 or channel.strip() != EXPECTED_RESULT:
            raise AssertionError(
                "app_macho_exec did not map and execute the synthetic ARM64 image set; "
                f"status={result.returncode}, result={channel!r}, "
                f"stdout={result.stdout!r}, stderr={result.stderr!r}"
            )
        print("BYTEARRAY_MODEL_BIND_OK ordinal=1 symbol=answer address=0x200000400")
        print("APP_MACHO_EXEC_SYNTHETIC_PAIR_OK return=42 ordinal=1 symbol=answer fixture-only=1")

        missing, missing_channel = _run(args.qemu, args.runner, main_path, None)
        if missing.returncode == 0 or missing_channel:
            raise AssertionError("app_macho_exec accepted a dependency without its explicit dylib")
        print("APP_MACHO_EXEC_PAIR_REJECT_OK case=missing-dylib")

        bad_main = bytearray(main_image)
        struct.pack_into("<I", bad_main, MAIN_LINKEDIT_OFFSET + 68, 2)
        _expect_rejected("library-ordinal", args.qemu, args.runner, bytes(bad_main), dylib_image, directory)

        bad_main = bytearray(main_image)
        bad_main[MAIN_LINKEDIT_OFFSET + 72] ^= 0x01
        _expect_rejected("import-symbol", args.qemu, args.runner, bytes(bad_main), dylib_image, directory)

        bad_main = bytearray(main_image)
        struct.pack_into("<Q", bad_main, PAGE, 0)
        _expect_rejected("bind-pointer", args.qemu, args.runner, bytes(bad_main), dylib_image, directory)

        bad_main = bytearray(main_image)
        struct.pack_into("<H", bad_main, MAIN_LINKEDIT_OFFSET + 66, 0x8000)
        _expect_rejected("multi-start-page", args.qemu, args.runner, bytes(bad_main), dylib_image, directory)

        bad_dylib = bytearray(dylib_image)
        install_id_name_offset = 32 + 2 * 72 + 24
        bad_dylib[install_id_name_offset] = ord("X")
        _expect_rejected("install-name", args.qemu, args.runner, main_image, bytes(bad_dylib), directory)

        bad_dylib = bytearray(dylib_image)
        bad_dylib[PAGE + 2] ^= 0x01
        _expect_rejected("export-trie", args.qemu, args.runner, main_image, bytes(bad_dylib), directory)

        bad_main = bytearray(main_image)
        load_command = _command_offset(bad_main, LC_LOAD_DYLIB)
        struct.pack_into("<I", bad_main, load_command + 4, 16)
        _expect_rejected("short-load-dylib-command", args.qemu, args.runner,
                         bytes(bad_main), dylib_image, directory)

        bad_dylib = bytearray(dylib_image)
        id_command = _command_offset(bad_dylib, LC_ID_DYLIB)
        struct.pack_into("<I", bad_dylib, id_command + 4, 16)
        _expect_rejected("short-id-dylib-command", args.qemu, args.runner,
                         main_image, bytes(bad_dylib), directory)

        _expect_rejected("duplicate-platform", args.qemu, args.runner,
                         _append_build_version(main_image, 2), dylib_image, directory)
        _expect_rejected("conflicting-platform-declarations", args.qemu, args.runner,
                         _append_build_version(main_image, 1), dylib_image, directory)

        bad_main = bytearray(main_image)
        platform_command = _command_offset(bad_main, LC_BUILD_VERSION)
        struct.pack_into("<I", bad_main, platform_command + 8, 1)
        _expect_rejected("unsupported-platform", args.qemu, args.runner,
                         bytes(bad_main), dylib_image, directory)

        bad_main = bytearray(main_image)
        struct.pack_into("<Q", bad_main, 32 + 40, 1)       # __TEXT fileoff
        struct.pack_into("<Q", bad_main, 32 + 48, PAGE - 1)  # keep its file range contiguous
        _expect_rejected("unaligned-vm-entry", args.qemu, args.runner,
                         bytes(bad_main), dylib_image, directory)

    print("APP_MACHO_EXEC_PAIR_REGRESSIONS_OK rejected=12 plus missing-dylib")


if __name__ == "__main__":
    main()
