#!/usr/bin/env python3
"""Run a tiny iOS ARM64 Mach-O subset only inside a fail-closed OS sandbox."""
from __future__ import annotations

import os
import platform
import re
import socket
import signal
import subprocess
import tempfile
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any

from dyld_runtime import DyldRuntimeError, apply_chained_rebases_to_file
from ipa_analyzer import AnalysisError, MAX_IPA_BYTES, analyze_ipa
from sandbox import get_execution_status, make_preexec_fn, stage_jail_files

ROOT = Path(__file__).resolve().parent
APP_EXECUTABLE = Path(os.environ.get("OPEN_MINIS_NATIVE_HELPER", str(ROOT / "app_macho_exec")))
MAX_APP_MEMBERS = 50_000
MAX_OUTPUT_BYTES = 64 * 1024
APP_RUN_TIMEOUT_SECONDS = 5


class AppExecutionError(ValueError):
    """The selected IPA is malformed or outside the supported execution subset."""


class AppExecutionUnavailable(AppExecutionError):
    """The host or build does not provide the constrained app executor."""


def _check_supported_report(report: dict[str, Any]) -> tuple[str, str]:
    app = report.get("app") or {}
    binary = report.get("main_executable") or {}
    if binary.get("format") != "Mach-O" or binary.get("architectures") != ["arm64"]:
        raise AppExecutionError("Only a thin, 64-bit ARM64 iOS app executable is supported.")
    platforms = binary.get("platforms") or []
    if not platforms or any(value not in ("iOS", "iOS (legacy version command)") for value in platforms):
        raise AppExecutionError("Only device iOS binaries are supported; simulator and unknown platform builds are rejected.")
    if binary.get("encrypted") is True:
        raise AppExecutionError("The selected executable is encrypted and cannot be loaded.")

    bundles = (report.get("components") or {}).get("bundle_details") or []
    if not bundles or not isinstance(bundles[0].get("binary"), dict):
        raise AppExecutionError("The app's main Mach-O executable could not be inspected.")
    slice_info = (bundles[0]["binary"].get("architectures") or [None])[0]
    if not isinstance(slice_info, dict) or slice_info.get("file_type") != "executable":
        raise AppExecutionError("The app's main binary is not an MH_EXECUTE executable.")
    if slice_info.get("dependencies"):
        raise AppExecutionError("This prototype does not load dylibs or system frameworks; the app must have no dynamic dependencies.")

    fixups = slice_info.get("dyld_fixups") or {}
    if len(fixups.get("chained", [])) > 1:
        raise AppExecutionError("Multiple chained dyld fixup commands are not supported.")
    for record in fixups.get("classic_dyld_info", []):
        if any(record.get(kind, {}).get("size_bytes", 0) for kind in ("rebase", "bind", "weak_bind", "lazy_bind")):
            raise AppExecutionError("Classic dyld rebase/bind streams are not integrated into the executor yet.")

    executable_path = bundles[0].get("executable_path")
    if not isinstance(executable_path, str):
        raise AppExecutionError("CFBundleExecutable is missing or invalid.")
    archive_path = PurePosixPath(executable_path)
    if archive_path.is_absolute() or ".." in archive_path.parts or "\\" in executable_path:
        raise AppExecutionError("The app's executable path is unsafe.")
    if len(archive_path.parts) < 3 or not archive_path.parts[1].endswith(".app"):
        raise AppExecutionError("The executable is not inside the main .app bundle.")
    raw_name = str(app.get("display_name") or archive_path.parts[1][:-4])
    name = "".join(character for character in raw_name if character.isprintable())[:128]
    return executable_path, name or "iOS app"


def _read_limited(file_obj: Any) -> str:
    file_obj.flush()
    file_obj.seek(0)
    payload = file_obj.read(MAX_OUTPUT_BYTES + 1)
    if len(payload) > MAX_OUTPUT_BYTES:
        payload = payload[:MAX_OUTPUT_BYTES] + b"\n[output truncated]"
    return payload.decode("utf-8", "replace")


def run_ipa(path: str | os.PathLike[str], display_filename: str | None = None) -> dict[str, Any]:
    """Run only when every mandatory sandbox preflight and child setup succeeds."""
    sandbox_status = get_execution_status(APP_EXECUTABLE)
    if not sandbox_status.available:
        raise AppExecutionUnavailable(sandbox_status.reason)
    machine = platform.machine().lower()
    if machine not in ("aarch64", "arm64"):
        raise AppExecutionUnavailable("Execution requires the target itself to be Linux/AArch64; x86_64 QEMU tests are not an iOS runtime.")
    if not APP_EXECUTABLE.is_file() or not os.access(APP_EXECUTABLE, os.X_OK):
        raise AppExecutionUnavailable("The native app executor is not built. Run python3 build_wasm.py with a C compiler installed.")

    try:
        report = analyze_ipa(path, display_filename=display_filename)
    except AnalysisError as exc:
        raise AppExecutionError(str(exc)) from exc
    executable_path, app_name = _check_supported_report(report)
    bundle_details = (report.get("components") or {}).get("bundle_details") or []
    main_binary = bundle_details[0].get("binary") if bundle_details else None
    main_slices = (main_binary or {}).get("architectures") or []
    fixups = main_slices[0].get("dyld_fixups") or {} if main_slices else {}

    try:
        with zipfile.ZipFile(path, "r") as archive:
            infos = archive.infolist()
            if len(infos) > MAX_APP_MEMBERS:
                raise AppExecutionError(f"IPA contains more than {MAX_APP_MEMBERS} archive entries.")
            matching = [info for info in infos if info.filename == executable_path]
            if len(matching) != 1:
                raise AppExecutionError("The main app executable is missing or duplicated in the IPA.")
            member = matching[0]
            if member.file_size <= 0 or member.file_size > MAX_IPA_BYTES:
                raise AppExecutionError("The main app executable is empty or exceeds the 512 MiB size limit.")
            with tempfile.TemporaryDirectory(prefix="open-minis-app-source-") as source_directory:
                source_image = Path(source_directory) / "app.macho"
                written = 0
                with archive.open(member, "r") as source, source_image.open("xb") as target:
                    while True:
                        block = source.read(64 * 1024)
                        if not block:
                            break
                        written += len(block)
                        if written > MAX_IPA_BYTES:
                            raise AppExecutionError("The decompressed executable exceeds the 512 MiB size limit.")
                        target.write(block)
                if written != member.file_size:
                    raise AppExecutionError("The app executable was truncated while reading the IPA.")
                chained_records = fixups.get("chained", [])
                if any(item.get("size_bytes", 0) for item in chained_records):
                    try:
                        apply_chained_rebases_to_file(source_image)
                    except DyldRuntimeError as exc:
                        raise AppExecutionError(f"Unsupported chained dyld fixups: {exc}") from exc

                with tempfile.TemporaryDirectory(prefix="open-minis-jail-") as jail_directory:
                    try:
                        stage_jail_files(
                            APP_EXECUTABLE,
                            source_image,
                            jail_directory,
                            sandbox_status.uid,
                            sandbox_status.gid,
                        )
                    except OSError as exc:
                        raise AppExecutionUnavailable(f"Could not stage the read-only native jail: {exc}") from exc
                    command = ["/app_macho_exec", "/app.macho", app_name]
                    environment = {"LC_ALL": "C"}
                    with tempfile.TemporaryFile() as stdout_file, tempfile.TemporaryFile() as stderr_file, \
                         tempfile.TemporaryFile() as result_file:
                        supervisor_socket = launch_socket = None
                        jail_root_fd = None
                        try:
                            supervisor_socket, launch_socket = socket.socketpair(
                                socket.AF_UNIX, socket.SOCK_SEQPACKET
                            )
                            jail_root_fd = os.open(jail_directory, os.O_RDONLY | os.O_DIRECTORY)
                            command.extend((
                                str(result_file.fileno()), str(launch_socket.fileno()), str(jail_root_fd)
                            ))
                            process = subprocess.Popen(
                                command,
                                stdin=subprocess.DEVNULL,
                                stdout=stdout_file,
                                stderr=stderr_file,
                                env=environment,
                                close_fds=True,
                                pass_fds=(result_file.fileno(), launch_socket.fileno(), jail_root_fd),
                                start_new_session=True,
                                preexec_fn=make_preexec_fn(
                                    jail_directory, sandbox_status.uid, sandbox_status.gid
                                ),
                            )
                            launch_socket.close()
                            try:
                                return_code = process.wait(timeout=APP_RUN_TIMEOUT_SECONDS)
                            except subprocess.TimeoutExpired as exc:
                                try:
                                    os.killpg(process.pid, signal.SIGKILL)
                                except ProcessLookupError:
                                    pass
                                process.wait()
                                raise AppExecutionError("The app did not return within the 5-second execution limit.") from exc
                        except AppExecutionError:
                            raise
                        except (OSError, subprocess.SubprocessError) as exc:
                            raise AppExecutionUnavailable(f"Native sandbox setup or helper start failed closed: {exc}") from exc
                        finally:
                            if launch_socket is not None:
                                launch_socket.close()
                            if supervisor_socket is not None:
                                supervisor_socket.close()
                            if jail_root_fd is not None:
                                os.close(jail_root_fd)
                        stdout = _read_limited(stdout_file)
                        stderr = _read_limited(stderr_file)
                        result_channel = _read_limited(result_file)

                    if return_code != 0:
                        detail = stderr.strip() or f"native executor exited with status {return_code}"
                        raise AppExecutionError(detail)
                    match = re.fullmatch(r"MACHO_APP_EXECUTED return=(-?\d+)\n?", result_channel)
                    if not match:
                        raise AppExecutionError("The native executor returned without a recognized app result.")
                    return {
                        "app": report["app"],
                        "return_value": int(match.group(1)),
                        "stdout": stdout.strip(),
                        "stderr": stderr.strip(),
                        "execution_scope": "thin dependency-free ARM64 iOS MH_EXECUTE only; Linux chroot, unprivileged UID, resource limits, and deny-by-default seccomp; no Darwin or UIKit",
                    }
    except AppExecutionError:
        raise
    except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
        raise AppExecutionError(f"Could not read or run the IPA: {exc}") from exc
