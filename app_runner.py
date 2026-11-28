#!/usr/bin/env python3
"""Run a tiny iOS ARM64 Mach-O subset only inside a fail-closed OS sandbox."""
from __future__ import annotations

import os
import platform
import re
import hashlib
import stat
import socket
import signal
import subprocess
import tempfile
from pathlib import Path, PurePosixPath
from typing import Any

from ipa_limits import MAX_IPA_BYTES
from ipa_worker_client import IPAWorkerError, IPAWorkerUnavailable, analyze_ipa_in_worker
from sandbox import ExecutionStatus, get_execution_status, make_preexec_fn, stage_jail_files

ROOT = Path(__file__).resolve().parent
APP_EXECUTABLE = Path(os.environ.get("OPEN_MINIS_NATIVE_HELPER", str(ROOT / "app_macho_exec")))
RUNNER_POPEN = subprocess.Popen
MAX_OUTPUT_BYTES = 64 * 1024
APP_RUN_TIMEOUT_SECONDS = 5
SUPPORTED_DYLIB_RPATH = "@executable_path/Frameworks"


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
    dependencies = slice_info.get("dependencies") or []
    artifact = (report.get("execution_artifacts") or {}).get("dylib")
    if not dependencies:
        if artifact is not None:
            raise AppExecutionError("The worker returned a dylib that the main executable does not request.")
    else:
        if len(dependencies) != 1 or dependencies[0].get("kind") != "load":
            raise AppExecutionError("Only one regular bundled MH_DYLIB dependency is supported.")
        if not isinstance(artifact, dict):
            raise AppExecutionError("The single bundled MH_DYLIB was not staged by the isolated worker.")
        install_name = dependencies[0].get("install_name")
        dylib_path = artifact.get("path")
        bundle_root = bundles[0].get("bundle_path")
        dylib_name = install_name[len("@rpath/"):] if isinstance(install_name, str) and install_name.startswith("@rpath/") else ""
        expected_path = f"{bundle_root}/Frameworks/{dylib_name}" if isinstance(bundle_root, str) else ""
        if (
            not dylib_name.startswith("lib")
            or not dylib_name.endswith(".dylib")
            or PurePosixPath(dylib_name).name != dylib_name
            or dylib_path != expected_path
            or artifact.get("install_name") != install_name
            or artifact.get("architecture") != "arm64"
            or not isinstance(artifact.get("size_bytes"), int)
            or artifact["size_bytes"] <= 0
            or not isinstance(artifact.get("sha256"), str)
            or re.fullmatch(r"[0-9a-f]{64}", artifact["sha256"]) is None
            or slice_info.get("rpaths") != [SUPPORTED_DYLIB_RPATH]
        ):
            raise AppExecutionError("The staged dylib does not match the exact app Frameworks path, @rpath install ID, and arm64 contract.")
        fixups = slice_info.get("dyld_fixups") or {}
        if len(fixups.get("chained", [])) != 1 or not fixups["chained"][0].get("size_bytes", 0):
            raise AppExecutionError("The single-dylib path requires one non-empty chained-fixups command.")
        if any(
            record.get(kind, {}).get("size_bytes", 0)
            for record in fixups.get("classic_dyld_info", [])
            for kind in ("rebase", "bind", "weak_bind", "lazy_bind")
        ):
            raise AppExecutionError("Classic dyld streams are not integrated into the executor.")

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


def _verify_staged_dylib(report: dict[str, Any], path: Path) -> bool:
    artifact = (report.get("execution_artifacts") or {}).get("dylib")
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode):
        raise AppExecutionError("The worker dylib output is not a regular file.")
    if artifact is None:
        if metadata.st_size != 0:
            raise AppExecutionError("The worker returned dylib bytes without staging metadata.")
        return False
    if metadata.st_size != artifact.get("size_bytes"):
        raise AppExecutionError("The staged dylib size differs from the isolated worker report.")
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    if digest.hexdigest() != artifact.get("sha256"):
        raise AppExecutionError("The staged dylib hash differs from the isolated worker report.")
    return True


def run_ipa(
    path: str | os.PathLike[str],
    display_filename: str | None = None,
    worker_status: ExecutionStatus | None = None,
) -> dict[str, Any]:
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
        with tempfile.TemporaryDirectory(prefix="open-minis-app-source-") as source_directory:
            source_image = Path(source_directory) / "app.macho"
            source_dylib = Path(source_directory) / "embedded.dylib"
            with source_image.open("w+b") as image_file:
                with source_dylib.open("w+b") as dylib_file:
                    os.chown(source_image, sandbox_status.uid, sandbox_status.gid)
                    os.chown(source_dylib, sandbox_status.uid, sandbox_status.gid)
                    try:
                        report = analyze_ipa_in_worker(
                            path,
                            display_filename=display_filename,
                            extract_main_to=image_file,
                            extract_dylib_to=dylib_file,
                            worker_status=worker_status,
                        )
                    except IPAWorkerUnavailable as exc:
                        raise AppExecutionUnavailable(str(exc)) from exc
                    except IPAWorkerError as exc:
                        raise AppExecutionError(str(exc)) from exc
                    dylib_file.flush()
            source_image.chmod(0o500)
            source_dylib.chmod(0o500)
            _executable_path, app_name = _check_supported_report(report)
            has_dylib = _verify_staged_dylib(report, source_dylib)

            with tempfile.TemporaryDirectory(prefix="open-minis-jail-") as jail_directory:
                try:
                    stage_args = (
                        APP_EXECUTABLE,
                        source_image,
                        jail_directory,
                        sandbox_status.uid,
                        sandbox_status.gid,
                    )
                    if has_dylib:
                        stage_jail_files(*stage_args, source_dylib)
                    else:
                        stage_jail_files(*stage_args)
                except OSError as exc:
                    raise AppExecutionUnavailable(f"Could not stage the read-only native jail: {exc}") from exc
                command = ["/app_macho_exec", "/app.macho", app_name]
                if has_dylib:
                    command.append("/embedded.dylib")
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
                        process = RUNNER_POPEN(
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
                    "execution_scope": "thin ARM64 device-iOS MH_EXECUTE with no dependency or one explicitly staged MH_DYLIB; one constrained ordinal-1 regular export only; Linux jail and deny-by-default seccomp; no Darwin or UIKit; synthetic support is not general iOS app compatibility",
                }
    except AppExecutionError:
        raise
    except (OSError, RuntimeError) as exc:
        raise AppExecutionError(f"Could not read or run the IPA: {exc}") from exc
