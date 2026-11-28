#!/usr/bin/env python3
"""Unprivileged child entrypoint for all untrusted IPA/ZIP/Mach-O processing."""
from __future__ import annotations

import argparse
import fcntl
import json
import os
import stat
import sys
from pathlib import Path
from typing import Any

# The parent invokes this absolute, trusted script with Python -I -S.
PROJECT_ROOT = str(Path(__file__).resolve().parent)
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from dyld_runtime import DyldRuntimeError, apply_chained_rebases
from dyld_loader_model import MAX_IMAGE_FILE_BYTES, SyntheticDyldLoadError, load_synthetic_images
from ipa_analyzer import AnalysisError, analyze_ipa
from ipa_limits import MAX_IPA_BYTES, MAX_WORKER_OUTPUT_BYTES


def _validate_single_dylib_bind(main_stream, dylib_stream, report: dict[str, Any]) -> None:
    """Require exactly one strong ordinal-1 bind to one regular in-image export."""
    artifact = (report.get("execution_artifacts") or {}).get("dylib")
    if artifact is None:
        return
    main_stream.flush()
    dylib_stream.flush()
    main_stream.seek(0)
    dylib_stream.seek(0)
    main_image = main_stream.read(MAX_IMAGE_FILE_BYTES + 1)
    dylib_image = dylib_stream.read(MAX_IMAGE_FILE_BYTES + 1)
    if len(main_image) > MAX_IMAGE_FILE_BYTES or len(dylib_image) > MAX_IMAGE_FILE_BYTES:
        raise AnalysisError("The constrained image-set validator accepts at most 64 MiB per Mach-O image.")
    install_name = artifact.get("install_name")
    try:
        loaded = load_synthetic_images(main_image, {install_name: dylib_image})
    except (SyntheticDyldLoadError, TypeError, ValueError) as exc:
        raise AnalysisError(f"The single-dylib image set failed constrained dyld validation: {exc}") from exc
    binds = loaded["@main"].applied_fixups
    if (
        len(binds) != 1
        or binds[0].fixup.kind != "bind"
        or binds[0].fixup.library_ordinal != 1
        or binds[0].fixup.weak_import
        or binds[0].fixup.addend != 0
    ):
        raise AnalysisError("The supported dylib case requires exactly one strong, zero-addend chained bind at ordinal 1.")
    symbol = binds[0].fixup.symbol
    exports = [item for item in loaded[install_name].symbol_table.exports if item.get("name") == symbol]
    if len(exports) != 1 or exports[0].get("reexport") or exports[0].get("kind") != "regular":
        raise AnalysisError("The ordinal-1 dylib must provide the imported symbol as one regular export, not a re-export.")
    main_stream.seek(0)
    dylib_stream.seek(0)


def _emit(value: dict[str, Any], exit_code: int = 0) -> int:
    payload = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(payload) > MAX_WORKER_OUTPUT_BYTES:
        payload = json.dumps(
            {"error": f"IPA analysis report exceeds the {MAX_WORKER_OUTPUT_BYTES}-byte worker output limit."},
            separators=(",", ":"),
        ).encode("utf-8")
        exit_code = 2
    sys.stdout.buffer.write(payload)
    sys.stdout.buffer.flush()
    return exit_code


def main() -> int:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--ipa-fd", type=int, required=True)
    parser.add_argument("--display-name", default="upload.ipa")
    parser.add_argument("--extract-fd", type=int)
    parser.add_argument("--dylib-fd", type=int)
    args = parser.parse_args()

    input_stream = None
    extract_stream = None
    dylib_stream = None
    try:
        input_metadata = os.fstat(args.ipa_fd)
        input_flags = fcntl.fcntl(args.ipa_fd, fcntl.F_GETFL)
        if (input_flags & os.O_ACCMODE) != os.O_RDONLY:
            raise AnalysisError("The worker input descriptor must be read-only.")
        if not stat.S_ISREG(input_metadata.st_mode) or input_metadata.st_size <= 0 or input_metadata.st_size > MAX_IPA_BYTES:
            raise AnalysisError("The worker input must be a non-empty regular IPA file within the 512 MiB limit.")
        input_stream = os.fdopen(os.dup(args.ipa_fd), "rb")

        if args.extract_fd is not None:
            output_metadata = os.fstat(args.extract_fd)
            output_flags = fcntl.fcntl(args.extract_fd, fcntl.F_GETFL)
            if not stat.S_ISREG(output_metadata.st_mode):
                raise AnalysisError("The worker extraction descriptor is not a regular file.")
            if (output_flags & os.O_ACCMODE) == os.O_RDONLY:
                raise AnalysisError("The worker extraction descriptor is read-only.")
            os.ftruncate(args.extract_fd, 0)
            os.lseek(args.extract_fd, 0, os.SEEK_SET)
            extract_stream = os.fdopen(os.dup(args.extract_fd), "w+b")

        if args.dylib_fd is not None:
            if args.dylib_fd in (args.ipa_fd, args.extract_fd):
                raise AnalysisError("The worker dylib descriptor must be separate from all other descriptors.")
            output_metadata = os.fstat(args.dylib_fd)
            output_flags = fcntl.fcntl(args.dylib_fd, fcntl.F_GETFL)
            if not stat.S_ISREG(output_metadata.st_mode):
                raise AnalysisError("The worker dylib descriptor is not a regular file.")
            if (output_flags & os.O_ACCMODE) == os.O_RDONLY:
                raise AnalysisError("The worker dylib descriptor is read-only.")
            os.ftruncate(args.dylib_fd, 0)
            os.lseek(args.dylib_fd, 0, os.SEEK_SET)
            dylib_stream = os.fdopen(os.dup(args.dylib_fd), "w+b")

        report = analyze_ipa(
            input_stream,
            display_filename=args.display_name[:255],
            extract_main_to=extract_stream,
            extract_dylib_to=dylib_stream,
        )
        if extract_stream is not None:
            extract_stream.flush()
            main_binary = report.get("components", {}).get("bundle_details", [{}])[0].get("binary") or {}
            slices = main_binary.get("architectures") or []
            fixups = slices[0].get("dyld_fixups") or {} if slices else {}
            staged_dylib = (report.get("execution_artifacts") or {}).get("dylib")
            if not staged_dylib and any(item.get("size_bytes", 0) for item in fixups.get("chained", [])):
                extract_stream.seek(0)
                image = extract_stream.read(64 * 1024 * 1024 + 1)
                prepared, _rebase_count = apply_chained_rebases(image)
                extract_stream.seek(0)
                extract_stream.truncate(0)
                extract_stream.write(prepared)
                extract_stream.flush()
        if dylib_stream is not None:
            dylib_stream.flush()
        if extract_stream is not None and dylib_stream is not None:
            _validate_single_dylib_bind(extract_stream, dylib_stream, report)
        return _emit({"report": report})
    except (AnalysisError, DyldRuntimeError, OSError, ValueError, RuntimeError, OverflowError) as exc:
        return _emit({"error": str(exc)[:2_000]}, 2)
    finally:
        if extract_stream is not None:
            extract_stream.close()
        if dylib_stream is not None:
            dylib_stream.close()
        if input_stream is not None:
            input_stream.close()


if __name__ == "__main__":
    raise SystemExit(main())
