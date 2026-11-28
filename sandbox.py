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
import errno
import json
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

if __name__ == "__main__" and os.geteuid() == 0 and not sys.flags.isolated:
    raise SystemExit("Refusing root sandbox child: Python must use -I -S.")
if __name__ == "__main__" and sys.flags.isolated:
    _project_root = os.path.dirname(os.path.abspath(__file__))
    if _project_root != os.path.realpath(_project_root):
        raise SystemExit("Refusing isolated sandbox child: project path traverses symlinks.")
    if os.geteuid() == 0:
        if not (sys.flags.no_site and sys.flags.no_user_site and sys.flags.ignore_environment):
            raise SystemExit("Refusing root sandbox child: Python must use -I -S.")
        if any(name in os.environ for name in (
            "PYTHONPATH", "PYTHONHOME", "PYTHONUSERBASE", "PYTHONSTARTUP",
            "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "TMPDIR", "TEMP", "TMP",
        )):
            raise SystemExit("Refusing root sandbox child: unsafe runtime override is present.")
        _trusted_sources = [os.path.join(_project_root, name) for name in ("sandbox.py", "ipa_limits.py")]
        _trusted_paths = list(_trusted_sources)
        _current = _project_root
        while True:
            _trusted_paths.append(_current)
            _parent = os.path.dirname(_current)
            if _parent == _current:
                break
            _current = _parent
        for _path in _trusted_paths:
            _metadata = os.stat(_path, follow_symlinks=False)
            if _metadata.st_uid != 0 or _metadata.st_mode & 0o022:
                raise SystemExit("Refusing root sandbox child: project path is not root-controlled.")
        for _source_path in _trusted_sources:
            _source = os.stat(_source_path, follow_symlinks=False)
            if _source.st_mode & 0o170000 != 0o100000:
                raise SystemExit("Refusing root sandbox child: imported project sources must be regular files.")
    sys.dont_write_bytecode = True
    sys.path.insert(0, _project_root)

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
SECCOMP_RET_KILL_PROCESS = 0x80000000
PR_GET_PDEATHSIG = 2
PR_GET_NO_NEW_PRIVS = 39

NAMESPACE_PREFLIGHTS = (
    ("namespace_mount", "Private mount namespace and propagation", CLONE_NEWNS, "mnt"),
    ("namespace_network", "Private network namespace", CLONE_NEWNET, "net"),
    ("namespace_ipc", "Private IPC namespace", CLONE_NEWIPC, "ipc"),
    ("namespace_uts", "Private UTS namespace", CLONE_NEWUTS, "uts"),
)

PREFLIGHT_CHILD_CHECKS = tuple((check_id, name) for check_id, name, _flag, _namespace in NAMESPACE_PREFLIGHTS) + (
    ("chroot", "Empty read-only chroot"),
    ("resource_limits", "Hard and soft resource limits"),
    ("privilege_drop", "nobody identity and empty capability sets"),
    ("no_new_privs", "PR_SET_NO_NEW_PRIVS"),
    ("parent_death_signal", "Parent-death SIGKILL"),
    ("seccomp", "Deny-by-default seccomp enforcement"),
)


class _SockFilter(ctypes.Structure):
    _fields_ = [("code", ctypes.c_ushort), ("jt", ctypes.c_ubyte),
                ("jf", ctypes.c_ubyte), ("k", ctypes.c_uint32)]


class _SockFprog(ctypes.Structure):
    _fields_ = [("length", ctypes.c_ushort), ("filters", ctypes.POINTER(_SockFilter))]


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
    error_name = errno.errorcode.get(error_number, "UNKNOWN")
    raise OSError(error_number, f"{operation}: {os.strerror(error_number)} (errno={error_number} {error_name})")


def _prctl_function():
    """Declare prctl's fixed argument and pass each variadic word with its native ABI type."""
    function = _libc().prctl
    function.argtypes = [ctypes.c_int]
    function.restype = ctypes.c_int
    return function


def _prctl_abi_detail() -> str:
    return (f"prctl ABI widths: int={ctypes.sizeof(ctypes.c_int)}, "
            f"unsigned long={ctypes.sizeof(ctypes.c_ulong)}, pointer={ctypes.sizeof(ctypes.c_void_p)} bytes")


def _seccomp_abi_detail() -> str:
    return (f"seccomp ABI layout: sock_filter={ctypes.sizeof(_SockFilter)} bytes, "
            f"sock_fprog={ctypes.sizeof(_SockFprog)} bytes, "
            f"sock_fprog.filters offset={_SockFprog.filters.offset}; {_prctl_abi_detail()}")


PROC_STATUS_FIELDS = ("Seccomp", "NoNewPrivs", "CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")


def _parse_proc_status(data: str) -> dict[str, str]:
    wanted = set(PROC_STATUS_FIELDS)
    values = {}
    for line in data.splitlines():
        key, separator, value = line.partition(":")
        if separator and (key in wanted or key.startswith("Cap")):
            values[key] = value.strip()
    return values


def _proc_status_snapshot(status_fd: int | None) -> str:
    try:
        if status_fd is None:
            with open("/proc/self/status", "r", encoding="ascii") as status_file:
                fields = _parse_proc_status(status_file.read())
        else:
            os.lseek(status_fd, 0, os.SEEK_SET)
            payload = bytearray()
            while len(payload) < 16384:
                block = os.read(status_fd, 16384 - len(payload))
                if not block:
                    break
                payload.extend(block)
            fields = _parse_proc_status(payload.decode("ascii", "replace"))
    except OSError as exc:
        return f"/proc/self/status unavailable: {type(exc).__name__}: {exc}"
    if not fields:
        return "/proc/self/status did not include Seccomp, NoNewPrivs, or capability fields"
    ordered = [f"{name}={fields[name]}" for name in PROC_STATUS_FIELDS if name in fields]
    return "/proc/self/status: " + ", ".join(ordered)


def _exception_detail(exc: Exception) -> str:
    detail = f"{type(exc).__name__}: {exc}"
    if isinstance(exc, OSError) and exc.errno is not None and f"errno={exc.errno}" not in detail:
        detail += f"; errno={exc.errno} ({errno.errorcode.get(exc.errno, 'UNKNOWN')})"
    return detail


def _annotate_preflight_detail(detail: str, check_id: str, status_fd: int | None) -> str:
    if check_id in {"privilege_drop", "no_new_privs", "parent_death_signal"}:
        detail += f"; {_prctl_abi_detail()}"
    if check_id == "seccomp":
        detail += f"; {_seccomp_abi_detail()}"
    return f"{detail}; {_proc_status_snapshot(status_fd)}"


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


def _unshare_single_namespace(flag: int, namespace: str) -> None:
    unshare = _libc().unshare
    unshare.argtypes = [ctypes.c_int]
    unshare.restype = ctypes.c_int
    ctypes.set_errno(0)
    if unshare(ctypes.c_int(flag)) != 0:
        _raise_errno(f"unshare {namespace} namespace (flag=0x{flag:08x})")


def _set_mount_propagation_private() -> None:
    mount = _libc().mount
    mount.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
                      ctypes.c_ulong, ctypes.c_void_p]
    mount.restype = ctypes.c_int
    ctypes.set_errno(0)
    if mount(None, b"/", None, ctypes.c_ulong(MS_REC | MS_PRIVATE), None) != 0:
        _raise_errno("make diagnostic mount propagation private")


def _verify_private_namespaces(supervisor_pid: int) -> None:
    """Attest that this exact child differs from its supervisor in each namespace."""
    for namespace in ("mnt", "net", "ipc", "uts"):
        child = os.stat(f"/proc/self/ns/{namespace}")
        supervisor = os.stat(f"/proc/{supervisor_pid}/ns/{namespace}")
        if (child.st_dev, child.st_ino) == (supervisor.st_dev, supervisor.st_ino):
            raise PermissionError(f"child did not enter a private {namespace} namespace")


def _verify_single_private_namespace(supervisor_pid: int, namespace: str) -> str:
    child = os.stat(f"/proc/self/ns/{namespace}")
    supervisor = os.stat(f"/proc/{supervisor_pid}/ns/{namespace}")
    if (child.st_dev, child.st_ino) == (supervisor.st_dev, supervisor.st_ino):
        raise PermissionError(f"child did not enter a private {namespace} namespace")
    return f"child namespace ID differs from supervisor for {namespace}"


def _prctl(option: int, arg2: int, operation: str) -> None:
    prctl = _prctl_function()
    ctypes.set_errno(0)
    if prctl(ctypes.c_int(option), ctypes.c_ulong(arg2), ctypes.c_ulong(0),
             ctypes.c_ulong(0), ctypes.c_ulong(0)) != 0:
        _raise_errno(operation)


def _native_resource_limit_targets() -> tuple[tuple[int, int, str], ...]:
    limits = [
        (resource.RLIMIT_CORE, 0, "RLIMIT_CORE"),
        (resource.RLIMIT_CPU, 3, "RLIMIT_CPU"),
        (resource.RLIMIT_AS, 768 * 1024 * 1024, "RLIMIT_AS"),
        (resource.RLIMIT_DATA, 768 * 1024 * 1024, "RLIMIT_DATA"),
        (resource.RLIMIT_FSIZE, MAX_OUTPUT_BYTES, "RLIMIT_FSIZE"),
        (resource.RLIMIT_NOFILE, 32, "RLIMIT_NOFILE"),
        (resource.RLIMIT_STACK, 16 * 1024 * 1024, "RLIMIT_STACK"),
    ]
    if hasattr(resource, "RLIMIT_NPROC"):
        limits.append((resource.RLIMIT_NPROC, 8, "RLIMIT_NPROC"))
    if hasattr(resource, "RLIMIT_MEMLOCK"):
        limits.append((resource.RLIMIT_MEMLOCK, 0, "RLIMIT_MEMLOCK"))
    return tuple(limits)


def _apply_resource_limits() -> None:
    """Set hard as well as soft limits; any unsupported mandatory limit fails."""
    for limit, maximum, _name in _native_resource_limit_targets():
        resource.setrlimit(limit, (maximum, maximum))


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

    # A one-instruction allow-all filter is used only in this disposable probe;
    # the native C helper installs its own deny-by-default filter before entry.
    instructions = (_SockFilter * 1)(_SockFilter(0x06, 0, 0, SECCOMP_RET_ALLOW))
    program = _SockFprog(1, ctypes.cast(instructions, ctypes.POINTER(_SockFilter)))
    prctl = _prctl_function()
    ctypes.set_errno(0)
    if prctl(ctypes.c_int(PR_SET_SECCOMP), ctypes.c_ulong(SECCOMP_MODE_FILTER),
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


def _preflight_check(check_id: str, name: str, status: str, detail: str) -> dict[str, str]:
    return {"id": check_id, "name": name, "status": status, "detail": detail}


def _run_limits_preflight() -> str:
    failures = []
    verified = []
    for limit, expected, name in _native_resource_limit_targets():
        try:
            resource.setrlimit(limit, (expected, expected))
        except (OSError, ValueError) as exc:
            failures.append(f"{name} set failed: {type(exc).__name__}: {exc}")
        try:
            soft, hard = resource.getrlimit(limit)
            verified.append(f"{name} soft={soft}, hard={hard}, expected={expected}")
            if soft != expected or hard != expected:
                failures.append(f"{name} expected soft/hard={expected}, got {soft}/{hard}")
        except (OSError, ValueError) as exc:
            failures.append(f"{name} read failed: {type(exc).__name__}: {exc}")
    if failures:
        raise RuntimeError("; ".join(failures))
    return "; ".join(verified)


def _run_chroot_preflight(probe_root: str) -> str:
    if os.geteuid() != 0:
        raise PermissionError("root is required by the production launcher to call chroot")
    expected = os.stat(probe_root, follow_symlinks=False)
    if not stat.S_ISDIR(expected.st_mode) or expected.st_uid != 0 or stat.S_IMODE(expected.st_mode) != 0o555:
        raise PermissionError("the empty probe jail must be a root-owned directory with mode 0555")
    os.chroot(probe_root)
    os.chdir("/")
    actual = os.stat("/")
    if (actual.st_dev, actual.st_ino) != (expected.st_dev, expected.st_ino):
        raise PermissionError("the process root does not match the fixed empty probe jail")
    if actual.st_uid != 0 or stat.S_IMODE(actual.st_mode) != 0o555:
        raise PermissionError("the chroot root is not root-owned and read-only (mode 0555)")
    return "chroot entered; / matches the temporary empty root-owned mode-0555 jail"


def _run_single_namespace_preflight(supervisor_pid: int, flag: int, namespace: str) -> str:
    _unshare_single_namespace(flag, namespace)
    detail = _verify_single_private_namespace(supervisor_pid, namespace)
    if namespace == "mnt":
        _set_mount_propagation_private()
        detail += "; mount propagation set private"
    return detail


def _record_preflight_check(checks: list[dict[str, str]], check_id: str, name: str,
                            operation: Callable[[], str], status_fd: int | None) -> None:
    try:
        detail = operation()
        status = "pass"
    except Exception as exc:
        detail = _exception_detail(exc)
        status = "fail"
    checks.append(_preflight_check(
        check_id, name, status, _annotate_preflight_detail(detail, check_id, status_fd)
    ))


def _run_namespace_preflights(checks: list[dict[str, str]], supervisor_pid: int,
                              status_fd: int | None) -> None:
    for check_id, name, flag, namespace in NAMESPACE_PREFLIGHTS:
        _record_preflight_check(
            checks, check_id, name,
            lambda flag=flag, namespace=namespace: _run_single_namespace_preflight(
                supervisor_pid, flag, namespace
            ),
            status_fd,
        )


def _proc_status_after_seccomp_install(detail: str) -> str:
    """Report proc status with Seccomp=2 after successful installation, without a denied read."""
    if detail.startswith("/proc/self/status: "):
        if "Seccomp=" in detail:
            values = detail.split(", ")
            for index, value in enumerate(values):
                if value.startswith("Seccomp="):
                    values[index] = "Seccomp=2"
                    break
            detail = ", ".join(values)
        else:
            detail += ", Seccomp=2"
        return detail + " (mode 2 follows successful filter installation)"
    return detail + "; successful filter installation establishes Seccomp mode 2"


def _capability_sets_are_empty() -> bool:
    syscall_numbers = {
        "aarch64": 90,
        "arm64": 90,
        "x86_64": 125,
        "amd64": 125,
    }
    syscall_number = syscall_numbers.get(platform.machine().lower())
    if syscall_number is None:
        raise OSError(f"capget syscall number is not defined for {platform.machine()}")

    class CapHeader(ctypes.Structure):
        _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int32)]

    class CapData(ctypes.Structure):
        _fields_ = [("effective", ctypes.c_uint32), ("permitted", ctypes.c_uint32),
                    ("inheritable", ctypes.c_uint32)]

    header = CapHeader(0x20080522, 0)  # _LINUX_CAPABILITY_VERSION_3
    data = (CapData * 2)()
    libc = _libc()
    libc.syscall.restype = ctypes.c_long
    if libc.syscall(ctypes.c_long(syscall_number), ctypes.byref(header), ctypes.byref(data)) != 0:
        _raise_errno("read Linux capability sets with capget")
    observed = [(item.effective, item.permitted, item.inheritable) for item in data]
    if any(any(values) for values in observed):
        raise PermissionError(f"effective/permitted/inheritable capability words are not empty: {observed}")
    return True


def _run_identity_preflight(uid: int, gid: int) -> str:
    if uid <= 0 or gid <= 0:
        raise PermissionError("a dedicated non-root nobody UID and GID are required")
    _drop_to_identity(uid, gid)
    observed = (os.getuid(), os.geteuid(), os.getgid(), os.getegid(), os.getgroups())
    if observed != (uid, uid, gid, gid, []):
        raise PermissionError(f"identity/group verification failed: observed {observed}")
    _capability_sets_are_empty()
    return f"real/effective UID={uid}, GID={gid}; supplementary groups empty; effective/permitted/inheritable capability sets empty"


def _get_prctl_value(option: int, operation: str) -> int:
    prctl = _prctl_function()
    ctypes.set_errno(0)
    result = prctl(ctypes.c_int(option), ctypes.c_ulong(0), ctypes.c_ulong(0),
                   ctypes.c_ulong(0), ctypes.c_ulong(0))
    if result < 0:
        _raise_errno(operation)
    return result


def _run_no_new_privs_preflight() -> str:
    _prctl(PR_SET_NO_NEW_PRIVS, 1, "set PR_SET_NO_NEW_PRIVS")
    value = _get_prctl_value(PR_GET_NO_NEW_PRIVS, "read PR_GET_NO_NEW_PRIVS")
    if value != 1:
        raise PermissionError(f"PR_GET_NO_NEW_PRIVS returned {value}, expected 1")
    return "PR_SET_NO_NEW_PRIVS succeeded; PR_GET_NO_NEW_PRIVS returned 1"


def _run_parent_death_signal_preflight(supervisor_pid: int) -> str:
    if os.getppid() != supervisor_pid:
        raise RuntimeError("the preflight supervisor exited before the child setup completed")
    _prctl(PR_SET_PDEATHSIG, signal.SIGKILL, "set PR_SET_PDEATHSIG")
    observed = ctypes.c_int(0)
    prctl = _prctl_function()
    ctypes.set_errno(0)
    if prctl(ctypes.c_int(PR_GET_PDEATHSIG), ctypes.byref(observed), ctypes.c_ulong(0),
             ctypes.c_ulong(0), ctypes.c_ulong(0)) != 0:
        _raise_errno("read PR_GET_PDEATHSIG")
    if observed.value != signal.SIGKILL:
        raise PermissionError(f"PR_GET_PDEATHSIG returned {observed.value}, expected SIGKILL")
    if os.getppid() != supervisor_pid:
        raise RuntimeError("the preflight supervisor exited during child setup")
    return "PR_SET_PDEATHSIG succeeded; PR_GET_PDEATHSIG returned SIGKILL"


def _install_fixed_deny_by_default_filter() -> tuple[int, int]:
    """Install the production helper's allowlist for the current Linux ABI."""
    profiles = {
        "aarch64": (0xC00000B7, {"write": 64, "exit": 93, "exit_group": 94, "rt_sigreturn": 139}, 172),
        "arm64": (0xC00000B7, {"write": 64, "exit": 93, "exit_group": 94, "rt_sigreturn": 139}, 172),
        "x86_64": (0xC000003E, {"write": 1, "exit": 60, "exit_group": 231, "rt_sigreturn": 15}, 39),
        "amd64": (0xC000003E, {"write": 1, "exit": 60, "exit_group": 231, "rt_sigreturn": 15}, 39),
    }
    machine = platform.machine().lower()
    profile = profiles.get(machine)
    if profile is None:
        raise OSError(f"the fixed production seccomp allowlist is not defined for {machine}")
    audit_arch, syscalls, denied_syscall = profile

    BPF_LD_W_ABS = 0x20
    BPF_JMP_JEQ_K = 0x15
    BPF_RET_K = 0x06
    instructions = (_SockFilter * 13)(
        _SockFilter(BPF_LD_W_ABS, 0, 0, 4),  # seccomp_data.arch
        _SockFilter(BPF_JMP_JEQ_K, 1, 0, audit_arch),
        _SockFilter(BPF_RET_K, 0, 0, SECCOMP_RET_KILL_PROCESS),
        _SockFilter(BPF_LD_W_ABS, 0, 0, 0),  # seccomp_data.nr
        _SockFilter(BPF_JMP_JEQ_K, 0, 1, syscalls["write"]),
        _SockFilter(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW),
        _SockFilter(BPF_JMP_JEQ_K, 0, 1, syscalls["exit"]),
        _SockFilter(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW),
        _SockFilter(BPF_JMP_JEQ_K, 0, 1, syscalls["exit_group"]),
        _SockFilter(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW),
        _SockFilter(BPF_JMP_JEQ_K, 0, 1, syscalls["rt_sigreturn"]),
        _SockFilter(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW),
        _SockFilter(BPF_RET_K, 0, 0, SECCOMP_RET_KILL_PROCESS),
    )
    program = _SockFprog(len(instructions), ctypes.cast(instructions, ctypes.POINTER(_SockFilter)))
    prctl = _prctl_function()
    ctypes.set_errno(0)
    if prctl(ctypes.c_int(PR_SET_SECCOMP), ctypes.c_ulong(SECCOMP_MODE_FILTER),
             ctypes.byref(program), ctypes.c_ulong(0), ctypes.c_ulong(0)) != 0:
        _raise_errno("install fixed deny-by-default seccomp filter")
    return denied_syscall, audit_arch


def _write_preflight_line(payload: dict) -> None:
    os.write(1, json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode("ascii") + b"\n")


def _diagnostic_probe_child(uid: int, gid: int, probe_root: str) -> int:
    """Fixed no-op kernel probe; it never accepts or opens an IPA/Mach-O input."""
    supervisor_pid = os.getppid()
    checks = []
    try:
        status_fd = os.open("/proc/self/status", os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        status_fd = None
    _run_namespace_preflights(checks, supervisor_pid, status_fd)
    steps = (
        ("chroot", "Empty read-only chroot", lambda: _run_chroot_preflight(probe_root)),
        ("resource_limits", "Hard and soft resource limits", _run_limits_preflight),
        ("privilege_drop", "nobody identity and empty capability sets", lambda: _run_identity_preflight(uid, gid)),
        ("no_new_privs", "PR_SET_NO_NEW_PRIVS", _run_no_new_privs_preflight),
        ("parent_death_signal", "Parent-death SIGKILL", lambda: _run_parent_death_signal_preflight(supervisor_pid)),
    )
    for check_id, name, operation in steps:
        _record_preflight_check(checks, check_id, name, operation, status_fd)
    _write_preflight_line({"checks": checks})

    status_before_seccomp = _proc_status_snapshot(status_fd)
    try:
        denied_syscall, audit_arch = _install_fixed_deny_by_default_filter()
    except Exception as exc:
        _write_preflight_line({"seccomp": _preflight_check(
            "seccomp", "Deny-by-default seccomp enforcement", "fail",
            _annotate_preflight_detail(
                _exception_detail(exc), "seccomp", status_fd
            )
        )})
        return 1

    _write_preflight_line({"seccomp": _preflight_check(
        "seccomp", "Deny-by-default seccomp enforcement", "armed",
        f"fixed allowlist installed for audit architecture 0x{audit_arch:08x}; "
        f"checking that syscall {denied_syscall} is killed; {_seccomp_abi_detail()}; "
        f"{_proc_status_after_seccomp_install(status_before_seccomp)}"
    )})
    libc = _libc()
    libc.syscall.restype = ctypes.c_long
    libc.syscall(ctypes.c_long(denied_syscall))
    _write_preflight_line({"seccomp": _preflight_check(
        "seccomp", "Deny-by-default seccomp enforcement", "fail",
        "a fixed forbidden getpid syscall returned instead of being killed"
    )})
    os._exit(1)


def _run_diagnostic_probe(uid: int, gid: int) -> list[dict[str, str]]:
    names = dict(PREFLIGHT_CHILD_CHECKS)
    empty_results = [
        _preflight_check(check_id, name, "not_run", "the fixed probe did not return a complete result")
        for check_id, name in PREFLIGHT_CHILD_CHECKS
    ]
    try:
        with tempfile.TemporaryDirectory(prefix="open-minis-readonly-preflight-") as probe_root:
            os.chmod(probe_root, 0o555)
            completed = subprocess.run(
                [sys.executable, "-I", "-S", "-B", str(Path(__file__).resolve()),
                 "--diagnostic-probe", str(uid), str(gid), probe_root],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env={"PATH": os.defpath, "LC_ALL": "C"},
                close_fds=True,
                timeout=7,
                check=False,
            )
    except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
        detail = f"{type(exc).__name__}: {exc}"
        return [_preflight_check(check_id, names[check_id], "fail", f"could not complete fixed probe: {detail}")
                for check_id, _name in PREFLIGHT_CHILD_CHECKS]

    parsed_checks = {}
    seccomp = None
    try:
        for raw_line in completed.stdout.splitlines():
            event = json.loads(raw_line.decode("ascii"))
            for item in event.get("checks", []):
                parsed_checks[item["id"]] = item
            if "seccomp" in event:
                seccomp = event["seccomp"]
    except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError) as exc:
        detail = f"fixed probe returned invalid diagnostics: {type(exc).__name__}: {exc}"
        return [_preflight_check(check_id, names[check_id], "fail", detail)
                for check_id, _name in PREFLIGHT_CHILD_CHECKS]

    if seccomp and seccomp.get("status") == "armed" and completed.returncode == -signal.SIGSYS:
        seccomp = _preflight_check(
            "seccomp", "Deny-by-default seccomp enforcement", "pass",
            f"{seccomp.get('detail', 'fixed deny-by-default allowlist installed')}; "
            "a harmless forbidden getpid syscall was terminated with SIGSYS"
        )
    elif seccomp and seccomp.get("status") == "armed":
        seccomp = _preflight_check(
            "seccomp", "Deny-by-default seccomp enforcement", "fail",
            f"{seccomp.get('detail', 'filter was installed')}; forbidden syscall was not terminated "
            f"as expected (child exit {completed.returncode})"
        )
    if seccomp:
        parsed_checks["seccomp"] = seccomp
    elif completed.returncode < 0 and -completed.returncode == signal.SIGSYS:
        parsed_checks["seccomp"] = _preflight_check(
            "seccomp", "Deny-by-default seccomp enforcement", "fail",
            "the child was killed by SIGSYS before it reported that the fixed filter was installed"
        )
    elif completed.returncode != 0:
        detail = completed.stderr.decode("utf-8", "replace").strip()[:240]
        parsed_checks["seccomp"] = _preflight_check(
            "seccomp", "Deny-by-default seccomp enforcement", "fail",
            detail or f"fixed probe exited with status {completed.returncode}"
        )

    results = []
    for fallback in empty_results:
        result = parsed_checks.get(fallback["id"], fallback)
        results.append({
            "id": fallback["id"], "name": fallback["name"],
            "status": result.get("status", "fail"), "detail": result.get("detail", "no detail returned"),
        })
    return results


def get_readonly_preflight_report() -> dict:
    """Report the current host's isolation primitives without enabling native launch."""
    system = platform.system()
    machine = platform.machine()
    is_linux_arm64 = system.lower() == "linux" and machine.lower() in ("aarch64", "arm64")
    checks = [_preflight_check(
        "platform", "Native target platform", "pass" if is_linux_arm64 else "fail",
        f"detected {system}/{machine}; production native execution requires Linux/AArch64"
    )]
    uid = gid = 0
    try:
        identity = pwd.getpwnam("nobody")
        if identity.pw_uid > 0 and identity.pw_gid > 0:
            uid, gid = identity.pw_uid, identity.pw_gid
            checks.append(_preflight_check(
                "sandbox_account", "Dedicated nobody account", "pass",
                f"nobody UID={uid}, GID={gid}"
            ))
        else:
            checks.append(_preflight_check(
                "sandbox_account", "Dedicated nobody account", "fail",
                f"nobody must have non-root UID/GID; found UID={identity.pw_uid}, GID={identity.pw_gid}"
            ))
    except KeyError:
        checks.append(_preflight_check(
            "sandbox_account", "Dedicated nobody account", "fail", "the system account 'nobody' is missing"
        ))

    if system.lower() == "linux":
        checks.extend(_run_diagnostic_probe(uid, gid))
    else:
        checks.extend(_preflight_check(check_id, name, "not_run", "the disposable kernel probe requires Linux")
                      for check_id, name in PREFLIGHT_CHILD_CHECKS)
    ready = all(item["status"] == "pass" for item in checks)
    return {
        "ok": ready,
        "checks": checks,
        "host": {"system": system, "architecture": machine, "effective_uid": os.geteuid()},
        "launch_enabled": False,
        "message": "Isolation preflight checks the current host only. Native launch remains hard-disabled; passing this probe does not validate the full launcher or a physical Minis device.",
    }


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
    if len(argv) == 5 and argv[1] == "--probe":
        try:
            uid, gid = int(argv[2]), int(argv[3])
        except ValueError:
            return 2
        return _preflight_child(uid, gid, argv[4])
    if len(argv) != 5 or argv[1] != "--diagnostic-probe":
        return 2
    try:
        uid, gid = int(argv[2]), int(argv[3])
    except ValueError:
        return 2
    return _diagnostic_probe_child(uid, gid, argv[4])


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
