"""Supervisor-side IPC for the isolated IPA analysis worker.

This module handles only bounded file descriptors and a capped JSON response. It
never imports the ZIP/Mach-O parser or examines IPA bytes itself.
"""
from __future__ import annotations

import json
import fcntl
import os
import signal
import stat
import subprocess
import sys
import tempfile
from pathlib import Path, PurePosixPath
from typing import Any, BinaryIO

from ipa_limits import (
    MAX_ARCHIVE_ENTRY_BYTES,
    MAX_IPA_BYTES,
    MAX_WORKER_OUTPUT_BYTES,
    MAX_WORKER_WALL_SECONDS,
)
from sandbox import ExecutionStatus, get_ipa_worker_status, make_ipa_worker_preexec_fn

WORKER_SCRIPT = Path(__file__).resolve().with_name("ipa_worker.py")


class IPAWorkerError(ValueError):
    """The worker rejected malformed input or returned an invalid response."""


class IPAWorkerUnavailable(IPAWorkerError):
    """The required unprivileged worker boundary is unavailable."""


def _read_capped(file_obj: BinaryIO, maximum: int) -> bytes:
    file_obj.flush()
    size = os.fstat(file_obj.fileno()).st_size
    if size > maximum:
        raise IPAWorkerError(f"IPA worker output exceeds the {maximum}-byte safety limit.")
    file_obj.seek(0)
    payload = file_obj.read(maximum + 1)
    if len(payload) > maximum:
        raise IPAWorkerError(f"IPA worker output exceeds the {maximum}-byte safety limit.")
    return payload


def analyze_ipa_in_worker(
    path: str | os.PathLike[str],
    display_filename: str | None = None,
    extract_main_to: BinaryIO | None = None,
    extract_dylib_to: BinaryIO | None = None,
    *,
    worker_status: ExecutionStatus | None = None,
) -> dict[str, Any]:
    """Run all archive and Mach-O parsing in a bounded, non-root child process."""
    status = worker_status or get_ipa_worker_status()
    if not status.available or status.uid is None or status.gid is None:
        raise IPAWorkerUnavailable(status.reason or "The isolated IPA worker is unavailable.")

    input_fd = None
    try:
        input_fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        input_stat = os.fstat(input_fd)
        if not stat.S_ISREG(input_stat.st_mode):
            raise IPAWorkerError("The IPA worker accepts only a regular upload file.")
        if input_stat.st_size <= 0:
            raise IPAWorkerError("The selected file is empty.")
        if input_stat.st_size > MAX_IPA_BYTES:
            raise IPAWorkerError(f"IPA is larger than the {MAX_IPA_BYTES // (1024 * 1024)} MiB safety limit.")

        raw_display_name = (display_filename or Path(path).name or "upload.ipa").replace("\\", "/")
        display_name = "".join(
            character for character in PurePosixPath(raw_display_name).name if character.isprintable()
        )[:255] or "upload.ipa"
        pass_fds = [input_fd]
        command = [
            sys.executable,
            "-I",
            "-S",
            str(WORKER_SCRIPT),
            "--ipa-fd",
            str(input_fd),
            "--display-name",
            display_name,
        ]
        if extract_main_to is not None:
            extract_fd = extract_main_to.fileno()
            extract_stat = os.fstat(extract_fd)
            if not stat.S_ISREG(extract_stat.st_mode):
                raise IPAWorkerError("The extraction target must be a regular temporary file.")
            extract_main_to.seek(0)
            extract_main_to.truncate(0)
            pass_fds.append(extract_fd)
            command.extend(("--extract-fd", str(extract_fd)))
        if extract_dylib_to is not None:
            dylib_fd = extract_dylib_to.fileno()
            if dylib_fd in pass_fds:
                raise IPAWorkerError("Worker output descriptors must be distinct.")
            dylib_stat = os.fstat(dylib_fd)
            dylib_flags = fcntl.fcntl(dylib_fd, fcntl.F_GETFL)
            if not stat.S_ISREG(dylib_stat.st_mode):
                raise IPAWorkerError("The dylib extraction target must be a regular temporary file.")
            if (dylib_flags & os.O_ACCMODE) == os.O_RDONLY:
                raise IPAWorkerError("The dylib extraction target is read-only.")
            extract_dylib_to.seek(0)
            extract_dylib_to.truncate(0)
            pass_fds.append(dylib_fd)
            command.extend(("--dylib-fd", str(dylib_fd)))

        with tempfile.TemporaryFile() as stdout_file, tempfile.TemporaryFile() as stderr_file:
            try:
                process = subprocess.Popen(
                    command,
                    stdin=subprocess.DEVNULL,
                    stdout=stdout_file,
                    stderr=stderr_file,
                    env={"PATH": os.defpath, "LC_ALL": "C"},
                    close_fds=True,
                    pass_fds=tuple(pass_fds),
                    start_new_session=True,
                    preexec_fn=make_ipa_worker_preexec_fn(status.uid, status.gid),
                )
                try:
                    return_code = process.wait(timeout=MAX_WORKER_WALL_SECONDS)
                except subprocess.TimeoutExpired as exc:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    process.wait()
                    raise IPAWorkerError(
                        f"IPA parsing exceeded the {MAX_WORKER_WALL_SECONDS}-second worker time limit."
                    ) from exc
            except IPAWorkerError:
                raise
            except (OSError, subprocess.SubprocessError) as exc:
                raise IPAWorkerUnavailable(f"Could not start the isolated IPA worker: {exc}") from exc

            payload = _read_capped(stdout_file, MAX_WORKER_OUTPUT_BYTES)
            stderr = _read_capped(stderr_file, 64 * 1024).decode("utf-8", "replace")
            try:
                response = json.loads(payload)
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise IPAWorkerError("The IPA worker returned an invalid response.") from exc
            if return_code != 0:
                message = response.get("error") if isinstance(response, dict) else None
                detail = message or stderr.strip() or f"worker exited with status {return_code}"
                raise IPAWorkerError(str(detail)[:2_000])
            report = response.get("report") if isinstance(response, dict) else None
            if not isinstance(report, dict):
                raise IPAWorkerError("The IPA worker returned no valid inspection report.")

        if extract_main_to is not None:
            extracted_size = os.fstat(extract_main_to.fileno()).st_size
            if extracted_size <= 0 or extracted_size > MAX_ARCHIVE_ENTRY_BYTES:
                raise IPAWorkerError("The worker returned an empty or oversized main executable.")
            extract_main_to.seek(0)
        if extract_dylib_to is not None:
            dylib_size = os.fstat(extract_dylib_to.fileno()).st_size
            artifacts = report.get("execution_artifacts") or {}
            staged = artifacts.get("dylib")
            if staged is None:
                if dylib_size != 0:
                    raise IPAWorkerError("The worker returned unreported dylib bytes.")
            elif (
                not isinstance(staged, dict)
                or not isinstance(staged.get("size_bytes"), int)
                or staged["size_bytes"] <= 0
                or staged["size_bytes"] > MAX_ARCHIVE_ENTRY_BYTES
                or staged["size_bytes"] != dylib_size
                or not isinstance(staged.get("sha256"), str)
                or len(staged["sha256"]) != 64
            ):
                raise IPAWorkerError("The worker returned an invalid or oversized staged dylib.")
            extract_dylib_to.seek(0)
        return report
    finally:
        if input_fd is not None:
            os.close(input_fd)
