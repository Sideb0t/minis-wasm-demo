#!/usr/bin/env python3
"""Fail-closed Linux sandbox setup for the experimental native Mach-O runner.

Native execution is opt-in. The runtime is considered available only when a
static AArch64 helper is present, the server can drop to the dedicated nobody
account, and a subprocess successfully exercises the namespace/chroot,
no_new_privs, and seccomp primitives required by the launch path.
"""
from __future__ import annotations

from dataclasses import dataclass
import ctypes
import os
from pathlib import Path
import platform
import pwd
import resource
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
from typing import Callable

from ipa_limits import MAX_ARCHIVE_ENTRY_BYTES, MAX_WORKER_OUTPUT_BYTES

ENABLE_ENV = "OPEN_MINIS_ENABLE_NATIVE_EXECUTION"
HELPER_POLICY_MARKER = b"APP_MACHO_EXEC_SANDBOX=seccomp-deny-default-v1"
UNSAFE_RUNTIME_ENVIRONMENT = (
    "PYTHONPATH", "PYTHONHOME", "PYTHONUSERBASE", "PYTHONSTARTUP",
    "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT",
    "TMPDIR", "TEMP", "TMP",
)
SUPERVISOR_MODULES = (
    "server.py", "app_runner.py", "sandbox.py", "ipa_analyzer.py", "ipa_worker.py",
    "ipa_worker_client.py", "ipa_limits.py",
    "dependency_graph.py", "dyld_exports.py", "dyld_runtime.py", "dyld_chained.py",
    "dyld_loader_model.py", "dyld_symbol_resolver.py",
)
APP_SANDBOX_ROOT = "/"
MAX_OUTPUT_BYTES = 64 * 1024

# Linux namespace and mount flags (from linux/sched.h and sys/mount.h).
CLONE_NEWNS = 0x00020000
CLONE_NEWUTS = 0x04000000
CLONE_NEWIPC = 0x08000000
CLONE_NEWNET = 0x40000000
MS_PRIVATE = 1 << 18
MS_REC = 16384

# Linux prctl/seccomp constants.
PR_SET_PDEATHSIG = 1
PR_SET_KEEPCAPS = 8
PR_SET_NO_NEW_PRIVS = 38
PR_CAP_AMBIENT = 47
PR_CAP_AMBIENT_CLEAR_ALL = 4
PR_SET_SECCOMP = 22
SECCOMP_MODE_FILTER = 2
SECCOMP_RET_ALLOW = 0x7FFF0000


@dataclass(frozen=True)
class ExecutionStatus:
    available: bool
    reason: str
    uid: int | None = None
    gid: int | None = None


def execution_enabled() -> bool:
    """Require a deliberately explicit environment opt-in; default is off."""
    return os.environ.get(ENABLE_ENV) == "1"


def _libc():
    return ctypes.CDLL(None, use_errno=True)


def _raise_errno(operation: str) -> None:
    error_number = ctypes.get_errno()
    raise OSError(error_number, f"{operation}: {os.strerror(error_number)}")


def _unshare_and_make_mounts_private() -> None:
    libc = _libc()
    flags = CLONE_NEWNS | CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS
    if libc.unshare(ctypes.c_int(flags)) != 0:
        _raise_errno("unshare mount/network/IPC/UTS namespaces")
    mount = libc.mount
    mount.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
                      ctypes.c_ulong, ctypes.c_void_p]
    mount.restype = ctypes.c_int
    if mount(None, b"/", None, ctypes.c_ulong(MS_REC | MS_PRIVATE), None) != 0:
        _raise_errno("make sandbox mount propagation private")


def _verify_private_namespaces(supervisor_pid: int) -> None:
    """Attest that this exact child differs from its supervisor in each namespace."""
    for namespace in ("mnt", "net", "ipc", "uts"):
        child = os.stat(f"/proc/self/ns/{namespace}")
        supervisor = os.stat(f"/proc/{supervisor_pid}/ns/{namespace}")
        if (child.st_dev, child.st_ino) == (supervisor.st_dev, supervisor.st_ino):
            raise PermissionError(f"child did not enter a private {namespace} namespace")


def _prctl(option: int, arg2: int, operation: str) -> None:
    libc = _libc()
    if libc.prctl(ctypes.c_int(option), ctypes.c_ulong(arg2), ctypes.c_ulong(0),
                  ctypes.c_ulong(0), ctypes.c_ulong(0)) != 0:
        _raise_errno(operation)


def _apply_resource_limits() -> None:
    """Set hard as well as soft limits; any unsupported mandatory limit fails."""
    limits = (
        (resource.RLIMIT_CORE, 0),
        (resource.RLIMIT_CPU, 3),
        (resource.RLIMIT_AS, 768 * 1024 * 1024),
        (resource.RLIMIT_DATA, 768 * 1024 * 1024),
        (resource.RLIMIT_FSIZE, MAX_OUTPUT_BYTES),
        (resource.RLIMIT_NOFILE, 32),
        (resource.RLIMIT_STACK, 16 * 1024 * 1024),
    )
    for limit, maximum in limits:
        resource.setrlimit(limit, (maximum, maximum))
    if hasattr(resource, "RLIMIT_NPROC"):
        resource.setrlimit(resource.RLIMIT_NPROC, (8, 8))
    if hasattr(resource, "RLIMIT_MEMLOCK"):
        resource.setrlimit(resource.RLIMIT_MEMLOCK, (0, 0))


def _drop_to_identity(uid: int, gid: int) -> None:
    if os.geteuid() != 0:
        raise PermissionError("the server must be root to drop into the dedicated sandbox account")
    _prctl(PR_SET_KEEPCAPS, 0, "disable retained capabilities")
    _prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, "clear ambient capabilities")
    os.setgroups([])
    os.setgid(gid)
    os.setuid(uid)
    if (os.getuid(), os.geteuid(), os.getgid(), os.getegid()) != (uid, uid, gid, gid):
        raise PermissionError("failed to drop all real/effective UID and GID values")
    if os.getgroups():
        raise PermissionError("supplementary groups were not cleared")


def _set_no_new_privs_and_probe_seccomp() -> None:
    """Exercise kernel seccomp support in a disposable preflight process."""
    _prctl(PR_SET_NO_NEW_PRIVS, 1, "set PR_SET_NO_NEW_PRIVS")

    class SockFilter(ctypes.Structure):
        _fields_ = [("code", ctypes.c_ushort), ("jt", ctypes.c_ubyte),
                    ("jf", ctypes.c_ubyte), ("k", ctypes.c_uint32)]

    class SockFprog(ctypes.Structure):
        _fields_ = [("length", ctypes.c_ushort),
                    ("filters", ctypes.POINTER(SockFilter))]

    # A one-instruction allow-all filter is used only in this disposable probe;
    # the native C helper installs its own deny-by-default filter before entry.
    instructions = (SockFilter * 1)(SockFilter(0x06, 0, 0, SECCOMP_RET_ALLOW))
    program = SockFprog(1, ctypes.cast(instructions, ctypes.POINTER(SockFilter)))
    libc = _libc()
    if libc.prctl(ctypes.c_int(PR_SET_SECCOMP), ctypes.c_ulong(SECCOMP_MODE_FILTER),
                  ctypes.byref(program), ctypes.c_ulong(0), ctypes.c_ulong(0)) != 0:
        _raise_errno("install seccomp filter in sandbox probe")


def _preflight_child(uid: int, gid: int, probe_root: str) -> int:
    """Probe mandatory setup in a child; its parent owns probe-root cleanup."""
    try:
        if os.geteuid() != 0:
            raise PermissionError("root is required to create the isolated namespaces and chroot")
        _unshare_and_make_mounts_private()
        _verify_private_namespaces(os.getppid())
        os.chroot(probe_root)
        os.chdir("/")
        _apply_resource_limits()
        _drop_to_identity(uid, gid)
        _prctl(PR_SET_NO_NEW_PRIVS, 1, "set PR_SET_NO_NEW_PRIVS")
        _set_no_new_privs_and_probe_seccomp()
        return 0
    except Exception as exc:
        message = f"sandbox probe failed: {type(exc).__name__}: {exc}"
        os.write(2, message.encode("utf-8", "replace")[:512] + b"\n")
        return 1


def _run_sandbox_probe(uid: int, gid: int) -> tuple[bool, str]:
    try:
        with tempfile.TemporaryDirectory(prefix="open-minis-sandbox-probe-") as probe_root:
            completed = subprocess.run(
                [sys.executable, "-I", "-S", str(Path(__file__).resolve()),
                 "--probe", str(uid), str(gid), probe_root],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env={"PATH": os.defpath, "LC_ALL": "C"},
                close_fds=True,
                timeout=4,
                check=False,
            )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"could not complete the sandbox capability probe: {exc}"
    if completed.returncode == 0:
        return True, ""
    detail = completed.stderr.decode("utf-8", "replace").strip()
    return False, detail[:240] or f"sandbox capability probe exited with {completed.returncode}"


def _is_static_aarch64_elf(path: str | os.PathLike[str]) -> bool:
    """Accept only a little-endian ELF64 AArch64 helper without PT_INTERP."""
    try:
        data = Path(path).read_bytes()
        if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
            return False
        if struct.unpack_from("<H", data, 18)[0] != 183:  # EM_AARCH64
            return False
        phoff = struct.unpack_from("<Q", data, 32)[0]
        phentsize, phnum = struct.unpack_from("<HH", data, 54)
        if phentsize < 56 or phnum > 256 or phoff > len(data):
            return False
        if phoff + phentsize * phnum > len(data):
            return False
        return all(struct.unpack_from("<I", data, phoff + index * phentsize)[0] != 3
                   for index in range(phnum))  # PT_INTERP
    except (OSError, struct.error, OverflowError):
        return False


def _path_is_root_trusted(path: str | os.PathLike[str]) -> bool:
    """Require a file and every containing directory to be root-controlled."""
    try:
        candidate = Path(path).absolute()
        resolved = candidate.resolve(strict=True)
        if candidate != resolved or not stat.S_ISREG(resolved.lstat().st_mode):
            return False
        current = resolved
        while True:
            metadata = current.lstat()
            if metadata.st_uid != 0 or metadata.st_mode & 0o022:
                return False
            if current == current.parent:
                break
            current = current.parent
        return True
    except (OSError, RuntimeError):
        return False


def _root_runtime_environment_is_clean() -> bool:
    return not any(name in os.environ for name in UNSAFE_RUNTIME_ENVIRONMENT)


def _runtime_is_sanitized() -> bool:
    flags = sys.flags
    if not (flags.isolated and flags.no_site and flags.no_user_site and flags.ignore_environment):
        return False
    if not _root_runtime_environment_is_clean():
        return False
    try:
        interpreter = Path(sys.executable).resolve(strict=True)
    except (OSError, RuntimeError):
        return False
    return _path_is_root_trusted(interpreter)


def _supervisor_sources_are_root_trusted() -> bool:
    project_root = Path(__file__).resolve().parent
    return all(_path_is_root_trusted(project_root / name) for name in SUPERVISOR_MODULES)


def root_supervisor_preflight_ready() -> bool:
    """Refuse to serve as root unless Python and project code are root-controlled."""
    return _runtime_is_sanitized() and _supervisor_sources_are_root_trusted()


def _helper_has_seccomp_profile(path: str | os.PathLike[str]) -> bool:
    """Read the compiled marker without executing helper code as the root server."""
    try:
        return HELPER_POLICY_MARKER in Path(path).read_bytes()
    except OSError:
        return False


def get_execution_status(helper_path: str | os.PathLike[str]) -> ExecutionStatus:
    """Return whether execution can be allowed; every missing guarantee denies."""
    if not execution_enabled():
        return ExecutionStatus(False, f"Native execution is disabled by default; set {ENABLE_ENV}=1 only after reviewing the sandbox requirements.")
    if platform.system().lower() != "linux":
        return ExecutionStatus(False, "Native execution requires Linux with the required namespaces and seccomp support.")
    if platform.machine().lower() not in ("aarch64", "arm64"):
        return ExecutionStatus(False, "Execution requires Linux/AArch64; x86_64 QEMU tests are not an iOS runtime.")
    if os.geteuid() != 0:
        return ExecutionStatus(False, "Native execution requires a root supervisor so the child can be jailed and dropped to an unprivileged account.")
    if not _runtime_is_sanitized():
        return ExecutionStatus(False, "Native execution requires a root-owned Python runtime started with -I -S and without Python, dynamic-loader, or temporary-directory override variables.")
    try:
        identity = pwd.getpwnam("nobody")
    except KeyError:
        return ExecutionStatus(False, "The dedicated unprivileged 'nobody' account is missing.")
    if identity.pw_uid == 0 or identity.pw_gid == 0:
        return ExecutionStatus(False, "The 'nobody' sandbox identity must have non-root UID and GID values.")
    if not _supervisor_sources_are_root_trusted():
        return ExecutionStatus(False, "The Python supervisor modules and their containing directories must be root-owned and not group/world-writable.")
    helper = Path(helper_path)
    if not helper.is_file() or not os.access(helper, os.X_OK):
        return ExecutionStatus(False, "The native Mach-O helper is missing or not executable.")
    if not _path_is_root_trusted(helper):
        return ExecutionStatus(False, "The native helper and every containing directory must be root-owned and not group/world-writable.")
    if not _is_static_aarch64_elf(helper):
        return ExecutionStatus(False, "The native helper must be a static little-endian AArch64 ELF with no dynamic loader.")
    if not _helper_has_seccomp_profile(helper):
        return ExecutionStatus(False, "The native helper is missing the required deny-by-default seccomp policy.")
    ready, reason = _run_sandbox_probe(identity.pw_uid, identity.pw_gid)
    if not ready:
        return ExecutionStatus(False, reason or "The required namespace/chroot/no_new_privs/seccomp setup is unavailable.")
    return ExecutionStatus(True, "Static helper, namespaces, chroot, privilege drop, resource limits, no_new_privs, and seccomp preflight passed.", identity.pw_uid, identity.pw_gid)


def get_ipa_worker_status() -> ExecutionStatus:
    """Check that hostile archive parsing can run outside a root supervisor."""
    if platform.system().lower() != "linux":
        return ExecutionStatus(False, "IPA analysis requires Linux process limits and no_new_privs support.")
    if os.geteuid() != 0:
        return ExecutionStatus(
            True,
            "IPA parsing will run in a separate unprivileged, resource-limited worker.",
            os.getuid(),
            os.getgid(),
        )
    if not _runtime_is_sanitized():
        return ExecutionStatus(False, "Root IPA analysis requires a clean, isolated Python runtime started with -I -S.")
    if not _supervisor_sources_are_root_trusted():
        return ExecutionStatus(False, "Root IPA analysis requires root-owned, non-writable worker and supervisor sources.")
    try:
        identity = pwd.getpwnam("nobody")
    except KeyError:
        return ExecutionStatus(False, "The dedicated unprivileged 'nobody' account is missing.")
    if identity.pw_uid == 0 or identity.pw_gid == 0:
        return ExecutionStatus(False, "The 'nobody' worker identity must have non-root UID and GID values.")
    ready, reason = _run_sandbox_probe(identity.pw_uid, identity.pw_gid)
    if not ready:
        return ExecutionStatus(False, reason or "IPA worker namespaces and privilege-drop preflight are unavailable.")
    return ExecutionStatus(
        True,
        "IPA worker namespace, privilege-drop, resource-limit, and no_new_privs preflight passed.",
        identity.pw_uid,
        identity.pw_gid,
    )


def _apply_ipa_worker_limits() -> None:
    """Bound the parser independently from the native app runner's tighter limits."""
    maximum_file_size = MAX_ARCHIVE_ENTRY_BYTES + MAX_WORKER_OUTPUT_BYTES
    limits = (
        (resource.RLIMIT_CORE, 0),
        (resource.RLIMIT_CPU, 20),
        (resource.RLIMIT_AS, 768 * 1024 * 1024),
        (resource.RLIMIT_DATA, 768 * 1024 * 1024),
        (resource.RLIMIT_FSIZE, maximum_file_size),
        (resource.RLIMIT_NOFILE, 32),
        (resource.RLIMIT_STACK, 16 * 1024 * 1024),
    )
    for limit, maximum in limits:
        resource.setrlimit(limit, (maximum, maximum))
    if hasattr(resource, "RLIMIT_NPROC"):
        resource.setrlimit(resource.RLIMIT_NPROC, (8, 8))
    if hasattr(resource, "RLIMIT_MEMLOCK"):
        resource.setrlimit(resource.RLIMIT_MEMLOCK, (0, 0))


def make_ipa_worker_preexec_fn(uid: int, gid: int) -> Callable[[], None]:
    """Confine the parser child before it reads its inherited, read-only IPA fd."""
    supervisor_pid = os.getpid()

    def prepare_worker() -> None:
        if os.getppid() != supervisor_pid:
            raise RuntimeError("IPA worker supervisor exited before worker setup")
        if os.geteuid() == 0:
            if uid == 0 or gid == 0:
                raise PermissionError("root IPA workers must use a dedicated non-root identity")
            _unshare_and_make_mounts_private()
            _verify_private_namespaces(supervisor_pid)
            _apply_ipa_worker_limits()
            _drop_to_identity(uid, gid)
        else:
            if (os.getuid(), os.getgid()) != (uid, gid) or uid == 0 or gid == 0:
                raise PermissionError("IPA worker identity differs from its unprivileged supervisor")
            _apply_ipa_worker_limits()
        _prctl(PR_SET_NO_NEW_PRIVS, 1, "set IPA worker PR_SET_NO_NEW_PRIVS")
        _prctl(PR_SET_PDEATHSIG, signal.SIGKILL, "set IPA worker parent-death signal")
        if os.getppid() != supervisor_pid:
            raise RuntimeError("IPA worker supervisor exited during worker setup")
        os.umask(0o077)

    return prepare_worker


def make_preexec_fn(root_directory: str | os.PathLike[str], uid: int, gid: int) -> Callable[[], None]:
    """Build a child setup callback; any setup error aborts before helper exec."""
    jail_root = os.fspath(root_directory)
    supervisor_pid = os.getpid()

    def prepare_child() -> None:
        if os.geteuid() != 0:
            raise PermissionError("sandbox setup lost its root supervisor")
        if os.getppid() != supervisor_pid:
            raise RuntimeError("sandbox supervisor exited before child setup")
        _unshare_and_make_mounts_private()
        _verify_private_namespaces(supervisor_pid)
        _apply_resource_limits()
        os.chroot(jail_root)
        os.chdir(APP_SANDBOX_ROOT)
        _drop_to_identity(uid, gid)
        _prctl(PR_SET_NO_NEW_PRIVS, 1, "set PR_SET_NO_NEW_PRIVS")
        _prctl(PR_SET_PDEATHSIG, signal.SIGKILL, "set parent-death signal")
        if os.getppid() != supervisor_pid:
            raise RuntimeError("sandbox supervisor exited during child setup")
        os.umask(0o077)

    return prepare_child


def stage_jail_files(helper_path: str | os.PathLike[str], image_path: str | os.PathLike[str],
                     jail_root: str | os.PathLike[str], uid: int, gid: int,
                     dylib_path: str | os.PathLike[str] | None = None) -> tuple[Path, Path]:
    """Stage the static runner and exact read-only image set inside an empty jail."""
    root = Path(jail_root)
    if not root.is_dir() or root.is_symlink() or any(root.iterdir()):
        raise OSError("the native jail root must be a real, empty directory")
    sources = (Path(helper_path), Path(image_path)) + ((Path(dylib_path),) if dylib_path is not None else ())
    for source in sources:
        metadata = source.lstat()
        if not stat.S_ISREG(metadata.st_mode):
            raise OSError("native jail inputs must be regular files, not symlinks or special files")
    helper_target = root / "app_macho_exec"
    image_target = root / "app.macho"
    shutil.copyfile(helper_path, helper_target)
    shutil.copyfile(image_path, image_target)
    os.chown(helper_target, uid, gid)
    os.chmod(helper_target, 0o500)
    os.chown(image_target, uid, gid)
    os.chmod(image_target, 0o400)
    if dylib_path is not None:
        dylib_target = root / "embedded.dylib"
        shutil.copyfile(dylib_path, dylib_target)
        os.chown(dylib_target, uid, gid)
        os.chmod(dylib_target, 0o400)
    os.chmod(root, 0o555)
    return helper_target, image_target


def main(argv: list[str]) -> int:
    if len(argv) != 5 or argv[1] != "--probe":
        return 2
    try:
        uid, gid = int(argv[2]), int(argv[3])
    except ValueError:
        return 2
    return _preflight_child(uid, gid, argv[4])


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
