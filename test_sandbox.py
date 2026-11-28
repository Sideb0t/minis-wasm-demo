#!/usr/bin/env python3
"""Tests for native execution's fail-closed sandbox controls."""
from __future__ import annotations

import ctypes
import errno
import json
import os
import stat
import struct
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import sandbox


class SandboxPolicyTests(unittest.TestCase):
    def test_native_execution_requires_explicit_exact_opt_in(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertFalse(sandbox.execution_enabled())
        with patch.dict(os.environ, {sandbox.ENABLE_ENV: "true"}, clear=True):
            self.assertFalse(sandbox.execution_enabled())
        with patch.dict(os.environ, {sandbox.ENABLE_ENV: "1"}, clear=True):
            self.assertTrue(sandbox.execution_enabled())

    def test_default_status_does_not_attempt_a_sandbox_probe(self):
        with patch.dict(os.environ, {}, clear=True), patch("sandbox._run_sandbox_probe") as probe:
            status = sandbox.get_execution_status("/missing/helper")
        self.assertFalse(status.available)
        self.assertIn("disabled by default", status.reason)
        probe.assert_not_called()

    def test_probe_root_is_owned_and_cleaned_by_the_supervisor_process(self):
        with patch("sandbox.tempfile.TemporaryDirectory") as temporary_directory, \
             patch("sandbox.subprocess.run", return_value=SimpleNamespace(returncode=0, stderr=b"")) as run:
            temporary_directory.return_value.__enter__.return_value = "/tmp/open-minis-probe"
            ready, reason = sandbox._run_sandbox_probe(1234, 1234)
        self.assertTrue(ready, reason)
        self.assertEqual(run.call_args.args[0][-1], "/tmp/open-minis-probe")
        temporary_directory.return_value.__exit__.assert_called_once()

    def test_diagnostic_probe_counts_seccomp_only_when_fixed_forbidden_syscall_is_killed(self):
        before_seccomp = [
            {"id": check_id, "name": name, "status": "pass", "detail": "mock setup verified"}
            for check_id, name in sandbox.PREFLIGHT_CHILD_CHECKS[:-1]
        ]
        armed = {"seccomp": {
            "id": "seccomp", "name": "Deny-by-default seccomp enforcement",
            "status": "armed",
            "detail": "fixed filter installed; seccomp ABI layout verified; Seccomp=2 follows successful filter installation",
        }}
        child_status = {"available": True, "fields": {
            "Seccomp": "0", "NoNewPrivs": "0", "CapEff": "0000000000000000",
        }}
        output = (json.dumps({"process_status": {"child_before_chroot": child_status}}) + "\n" +
                  json.dumps({"checks": before_seccomp}) + "\n" + json.dumps(armed) + "\n").encode()
        with tempfile.TemporaryDirectory() as probe_root, patch("sandbox.subprocess.run", return_value=SimpleNamespace(
            returncode=-sandbox.signal.SIGSYS, stdout=output, stderr=b""
        )):
            checks, reported_status = sandbox._run_diagnostic_probe(65534, 65534)
        self.assertEqual([item["status"] for item in checks[:-1]], ["pass"] * (len(checks) - 1))
        self.assertEqual(checks[-1]["status"], "pass")
        self.assertIn("terminated with SIGSYS", checks[-1]["detail"])
        self.assertIn("Seccomp=2", checks[-1]["detail"])
        self.assertNotIn("CapEff", checks[0]["detail"])
        self.assertEqual(reported_status, child_status)

        with tempfile.TemporaryDirectory() as probe_root, patch("sandbox.subprocess.run", return_value=SimpleNamespace(
            returncode=0, stdout=output, stderr=b""
        )):
            checks, _reported_status = sandbox._run_diagnostic_probe(65534, 65534)
        self.assertEqual(checks[-1]["status"], "fail")
        self.assertIn("not terminated", checks[-1]["detail"])

    def test_prctl_declares_int_option_and_passes_native_unsigned_long_words(self):
        class FakePrctl:
            def __call__(self, *args):
                self.args = args
                return 0

        fake = FakePrctl()
        with patch("sandbox._libc", return_value=SimpleNamespace(prctl=fake)):
            sandbox._prctl(sandbox.PR_SET_NO_NEW_PRIVS, 1, "set NNP")
        self.assertEqual(fake.argtypes, [ctypes.c_int])
        self.assertIs(fake.restype, ctypes.c_int)
        self.assertIsInstance(fake.args[0], ctypes.c_int)
        self.assertTrue(all(isinstance(value, ctypes.c_ulong) for value in fake.args[1:]))
        self.assertEqual(fake.args[1].value, 1)
        self.assertEqual(ctypes.sizeof(ctypes.c_ulong), ctypes.sizeof(ctypes.c_void_p))

    def test_seccomp_struct_layout_matches_linux_sock_filter_and_sock_fprog(self):
        pointer_alignment = ctypes.alignment(ctypes.c_void_p)
        expected_filters_offset = (ctypes.sizeof(ctypes.c_ushort) + pointer_alignment - 1) // pointer_alignment * pointer_alignment
        expected_fprog_alignment = max(ctypes.alignment(ctypes.c_ushort), pointer_alignment)
        expected_fprog_size = (expected_filters_offset + ctypes.sizeof(ctypes.c_void_p) + expected_fprog_alignment - 1) // expected_fprog_alignment * expected_fprog_alignment
        self.assertEqual(ctypes.sizeof(sandbox._SockFilter), 8)
        self.assertEqual(sandbox._SockFprog.length.offset, 0)
        self.assertEqual(sandbox._SockFprog.filters.offset, expected_filters_offset)
        self.assertEqual(ctypes.sizeof(sandbox._SockFprog), expected_fprog_size)
        self.assertIn("sock_fprog.filters offset=", sandbox._seccomp_abi_detail())

    def test_namespace_preflight_runs_each_flag_independently_and_keeps_other_results(self):
        attempted = []

        def unshare(flag, namespace):
            attempted.append((flag, namespace))
            if namespace == "net":
                raise OSError(errno.ENOSYS, "namespace unsupported")

        with patch("sandbox._unshare_single_namespace", side_effect=unshare), \
             patch("sandbox._verify_single_private_namespace", side_effect=lambda _pid, namespace: f"{namespace} ID differs"), \
             patch("sandbox._set_mount_propagation_private") as make_private:
            checks = []
            sandbox._run_namespace_preflights(checks, 4321)
        self.assertEqual([check["id"] for check in checks], [item[0] for item in sandbox.NAMESPACE_PREFLIGHTS])
        self.assertEqual([check["status"] for check in checks], ["pass", "fail", "pass", "pass"])
        self.assertEqual(attempted, [(item[2], item[3]) for item in sandbox.NAMESPACE_PREFLIGHTS])
        make_private.assert_called_once()
        self.assertIn("errno=38 (ENOSYS)", checks[1]["detail"])

    def test_proc_status_parser_keeps_seccomp_nnp_and_all_capability_fields(self):
        parsed = sandbox._parse_proc_status("""Name:\tprobe
Seccomp:\t2
NoNewPrivs:\t1
CapInh:\t0000000000000000
CapPrm:\t0000000000000000
CapEff:\t0000000000000000
CapBnd:\t000001ffffffffff
CapAmb:\t0000000000000000
VmRSS:\t12 kB
""")
        self.assertEqual(parsed["Seccomp"], "2")
        self.assertEqual(parsed["NoNewPrivs"], "1")
        self.assertEqual(parsed["CapBnd"], "000001ffffffffff")
        self.assertNotIn("VmRSS", parsed)

    def test_failed_diagnostic_step_includes_errno_without_proc_snapshot_side_effects(self):
        checks = []

        def fail():
            raise OSError(errno.ENOSYS, "test syscall not implemented")

        sandbox._record_preflight_check(checks, "namespace_network", "Private network namespace", fail)
        detail = checks[0]["detail"]
        self.assertIn("errno=38 (ENOSYS)", detail)
        self.assertNotIn("/proc/self/status", detail)
        self.assertNotIn("CapEff", detail)

    def test_positive_preflight_report_still_keeps_native_launch_disabled(self):
        child_checks = [
            {"id": check_id, "name": name, "status": "pass", "detail": "control verified"}
            for check_id, name in sandbox.PREFLIGHT_CHILD_CHECKS
        ]
        with patch("sandbox.platform.system", return_value="Linux"), \
             patch("sandbox.platform.machine", return_value="aarch64"), \
             patch("sandbox.pwd.getpwnam", return_value=SimpleNamespace(pw_uid=65534, pw_gid=65534)), \
             patch("sandbox.os.geteuid", return_value=0), \
             patch("sandbox._run_diagnostic_probe", return_value=(child_checks, {"available": True, "fields": {"Seccomp": "0"}})):
            report = sandbox.get_readonly_preflight_report()
        self.assertTrue(report["ok"])
        self.assertFalse(report["launch_enabled"])
        self.assertEqual(
            {item["id"] for item in report["checks"]},
            {"platform", "sandbox_account"} | {item[0] for item in sandbox.PREFLIGHT_CHILD_CHECKS},
        )
        self.assertIn("does not validate the full launcher", report["message"])

    def test_proc_status_diagnostics_are_separate_and_unavailable_is_not_a_failed_control(self):
        child_checks = [
            {"id": check_id, "name": name, "status": "pass", "detail": "control verified"}
            for check_id, name in sandbox.PREFLIGHT_CHILD_CHECKS
        ]
        unavailable = {
            "available": False, "fields": {},
            "detail": "/proc/self/status unavailable before chroot: FileNotFoundError",
        }
        with patch("sandbox.platform.system", return_value="Linux"), \
             patch("sandbox.platform.machine", return_value="aarch64"), \
             patch("sandbox.pwd.getpwnam", return_value=SimpleNamespace(pw_uid=65534, pw_gid=65534)), \
             patch("sandbox.os.geteuid", return_value=0), \
             patch("sandbox._proc_status_snapshot", return_value=unavailable), \
             patch("sandbox._run_diagnostic_probe", return_value=(child_checks, unavailable)):
            report = sandbox.get_readonly_preflight_report()
        self.assertTrue(report["ok"])
        self.assertFalse(report["launch_enabled"])
        self.assertEqual(report["process_status"], {
            "host": unavailable, "child_before_chroot": unavailable,
        })
        self.assertTrue(all("/proc/self/status" not in check["detail"] for check in report["checks"]))

    def test_preflight_report_exposes_host_mismatch_and_failed_checks(self):
        child_checks = [
            {"id": check_id, "name": name, "status": "fail", "detail": "Operation not permitted"}
            for check_id, name in sandbox.PREFLIGHT_CHILD_CHECKS
        ]
        with patch("sandbox.platform.system", return_value="Linux"), \
             patch("sandbox.platform.machine", return_value="x86_64"), \
             patch("sandbox.pwd.getpwnam", return_value=SimpleNamespace(pw_uid=65534, pw_gid=65534)), \
             patch("sandbox.os.geteuid", return_value=1000), \
             patch("sandbox._run_diagnostic_probe", return_value=(child_checks, {"available": False, "fields": {}, "detail": "unavailable"})):
            report = sandbox.get_readonly_preflight_report()
        self.assertFalse(report["ok"])
        self.assertFalse(report["launch_enabled"])
        self.assertEqual(report["checks"][0]["id"], "platform")
        self.assertEqual(report["checks"][0]["status"], "fail")
        self.assertTrue(all(item["status"] == "fail" for item in report["checks"][2:]))

    def test_helper_policy_marker_is_read_without_executing_helper(self):
        with tempfile.NamedTemporaryFile() as helper, \
             patch("sandbox.subprocess.run", side_effect=AssertionError("must not execute helper")):
            helper.write(sandbox.HELPER_POLICY_MARKER)
            helper.flush()
            self.assertTrue(sandbox._helper_has_seccomp_profile(helper.name))

    def test_helper_in_user_writable_tree_is_not_trusted_for_root_launch(self):
        with tempfile.TemporaryDirectory() as directory:
            helper = Path(directory) / "helper"
            helper.write_bytes(b"static helper")
            helper.chmod(0o755)
            self.assertFalse(sandbox._path_is_root_trusted(helper))

    def test_root_runtime_rejects_python_and_loader_injection_environment(self):
        flags = SimpleNamespace(isolated=True, no_site=True, no_user_site=True, ignore_environment=True)
        for variable in sandbox.UNSAFE_RUNTIME_ENVIRONMENT:
            with self.subTest(variable=variable), \
                 patch("sandbox.sys.flags", flags), \
                 patch("sandbox.sys.executable", "/usr/bin/python3"), \
                 patch("sandbox._path_is_root_trusted", return_value=True), \
                 patch.dict(os.environ, {variable: "/tmp/injected"}, clear=True):
                self.assertFalse(sandbox._runtime_is_sanitized())

    def test_namespace_attestation_rejects_an_inherited_mount_namespace(self):
        same_namespace = SimpleNamespace(st_dev=7, st_ino=11)
        with patch("sandbox.os.stat", return_value=same_namespace):
            with self.assertRaisesRegex(PermissionError, "private mnt namespace"):
                sandbox._verify_private_namespaces(4321)

    def test_unsanitized_root_runtime_fails_before_identity_lookup_or_probe(self):
        with patch.dict(os.environ, {sandbox.ENABLE_ENV: "1"}), \
             patch("sandbox.platform.system", return_value="Linux"), \
             patch("sandbox.platform.machine", return_value="aarch64"), \
             patch("sandbox.os.geteuid", return_value=0), \
             patch("sandbox._runtime_is_sanitized", return_value=False), \
             patch("sandbox.pwd.getpwnam") as identity_lookup, \
             patch("sandbox._run_sandbox_probe") as probe:
            status = sandbox.get_execution_status("/missing/helper")
        self.assertFalse(status.available)
        self.assertIn("root-owned Python runtime started with -I -S", status.reason)
        identity_lookup.assert_not_called()
        probe.assert_not_called()

    def test_user_writable_supervisor_tree_fails_before_sandbox_probe(self):
        with patch.dict(os.environ, {sandbox.ENABLE_ENV: "1"}), \
             patch("sandbox.platform.system", return_value="Linux"), \
             patch("sandbox.platform.machine", return_value="aarch64"), \
             patch("sandbox.os.geteuid", return_value=0), \
             patch("sandbox._runtime_is_sanitized", return_value=True), \
             patch("sandbox.pwd.getpwnam", return_value=SimpleNamespace(pw_uid=1234, pw_gid=1234)), \
             patch("sandbox._supervisor_sources_are_root_trusted", return_value=False), \
             patch("sandbox._run_sandbox_probe") as probe:
            status = sandbox.get_execution_status("/not-needed/helper")
        self.assertFalse(status.available)
        self.assertIn("Python supervisor modules", status.reason)
        probe.assert_not_called()

    def test_x86_host_is_rejected_even_with_opt_in(self):
        with patch.dict(os.environ, {sandbox.ENABLE_ENV: "1"}), \
             patch("sandbox.platform.system", return_value="Linux"), \
             patch("sandbox.platform.machine", return_value="x86_64"):
            status = sandbox.get_execution_status("/missing/helper")
        self.assertFalse(status.available)
        self.assertIn("Linux/AArch64", status.reason)

    def test_failed_namespace_probe_fails_closed_after_all_other_checks(self):
        with tempfile.NamedTemporaryFile() as helper, \
             patch.dict(os.environ, {sandbox.ENABLE_ENV: "1"}), \
             patch("sandbox.platform.system", return_value="Linux"), \
             patch("sandbox.platform.machine", return_value="aarch64"), \
             patch("sandbox.os.geteuid", return_value=0), \
             patch("sandbox._runtime_is_sanitized", return_value=True), \
             patch("sandbox.pwd.getpwnam", return_value=SimpleNamespace(pw_uid=1234, pw_gid=1234)), \
             patch("sandbox._supervisor_sources_are_root_trusted", return_value=True), \
             patch("sandbox._path_is_root_trusted", return_value=True), \
             patch("sandbox._is_static_aarch64_elf", return_value=True), \
             patch("sandbox._helper_has_seccomp_profile", return_value=True), \
             patch("sandbox._run_sandbox_probe", return_value=(False, "unshare: Operation not permitted")):
            os.chmod(helper.name, 0o755)
            status = sandbox.get_execution_status(helper.name)
        self.assertFalse(status.available)
        self.assertIn("Operation not permitted", status.reason)
        self.assertIsNone(status.uid)

    def test_static_aarch64_elf_check_rejects_interpreter_and_accepts_no_interp(self):
        def make_elf(path: Path, interp: bool) -> None:
            payload = bytearray(64 + 56)
            payload[:4] = b"\x7fELF"
            payload[4] = 2  # ELFCLASS64
            payload[5] = 1  # little-endian
            struct.pack_into("<H", payload, 18, 183)  # EM_AARCH64
            struct.pack_into("<Q", payload, 32, 64)  # e_phoff
            struct.pack_into("<H", payload, 54, 56)  # e_phentsize
            struct.pack_into("<H", payload, 56, 1)  # e_phnum
            struct.pack_into("<I", payload, 64, 3 if interp else 1)  # PT_INTERP/PT_LOAD
            path.write_bytes(payload)

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "helper"
            make_elf(path, interp=False)
            self.assertTrue(sandbox._is_static_aarch64_elf(path))
            make_elf(path, interp=True)
            self.assertFalse(sandbox._is_static_aarch64_elf(path))

    def test_resource_limits_are_hard_and_any_setrlimit_error_propagates(self):
        calls = []
        with patch("sandbox.resource.setrlimit", side_effect=lambda limit, values: calls.append((limit, values))):
            sandbox._apply_resource_limits()
        self.assertGreaterEqual(len(calls), 7)
        self.assertTrue(all(soft == hard for _limit, (soft, hard) in calls))
        with patch("sandbox.resource.setrlimit", side_effect=PermissionError("limit unavailable")):
            with self.assertRaises(PermissionError):
                sandbox._apply_resource_limits()

    def test_ipa_worker_resource_limits_are_hard_and_include_walltime_and_memory_bounds(self):
        calls = []
        with patch("sandbox.resource.setrlimit", side_effect=lambda limit, values: calls.append((limit, values))):
            sandbox._apply_ipa_worker_limits()
        limits = dict(calls)
        self.assertTrue(all(soft == hard for soft, hard in limits.values()))
        self.assertEqual(limits[sandbox.resource.RLIMIT_CPU], (20, 20))
        self.assertEqual(limits[sandbox.resource.RLIMIT_AS], (768 * 1024 * 1024, 768 * 1024 * 1024))
        self.assertEqual(limits[sandbox.resource.RLIMIT_CORE], (0, 0))

    def test_root_ipa_worker_enters_namespaces_drops_identity_and_sets_kernel_guards(self):
        events = []
        supervisor_pid = os.getpid()
        prepare = sandbox.make_ipa_worker_preexec_fn(65534, 65534)

        def record_prctl(option, _value, operation):
            events.append(("prctl", option, operation))

        with patch("sandbox.os.geteuid", return_value=0), \
             patch("sandbox.os.getppid", return_value=supervisor_pid), \
             patch("sandbox._unshare_and_make_mounts_private", side_effect=lambda: events.append("namespaces")), \
             patch("sandbox._verify_private_namespaces", side_effect=lambda _pid: events.append("attested")), \
             patch("sandbox._apply_ipa_worker_limits", side_effect=lambda: events.append("limits")), \
             patch("sandbox._drop_to_identity", side_effect=lambda uid, gid: events.append(("identity", uid, gid))), \
             patch("sandbox._prctl", side_effect=record_prctl), \
             patch("sandbox.os.umask", side_effect=lambda mask: events.append(("umask", mask))):
            prepare()
        self.assertEqual(events, [
            "namespaces", "attested", "limits", ("identity", 65534, 65534),
            ("prctl", sandbox.PR_SET_NO_NEW_PRIVS, "set IPA worker PR_SET_NO_NEW_PRIVS"),
            ("prctl", sandbox.PR_SET_PDEATHSIG, "set IPA worker parent-death signal"),
            ("umask", 0o077),
        ])

    def test_root_ipa_worker_status_fails_closed_when_namespace_probe_fails(self):
        with patch("sandbox.platform.system", return_value="Linux"), \
             patch("sandbox.os.geteuid", return_value=0), \
             patch("sandbox._runtime_is_sanitized", return_value=True), \
             patch("sandbox._supervisor_sources_are_root_trusted", return_value=True), \
             patch("sandbox.pwd.getpwnam", return_value=SimpleNamespace(pw_uid=65534, pw_gid=65534)), \
             patch("sandbox._run_sandbox_probe", return_value=(False, "unshare: Operation not permitted")):
            status = sandbox.get_ipa_worker_status()
        self.assertFalse(status.available)
        self.assertIn("Operation not permitted", status.reason)

    def test_unprivileged_ipa_worker_status_does_not_require_root_namespaces(self):
        with patch("sandbox.platform.system", return_value="Linux"), \
             patch("sandbox.os.geteuid", return_value=1000), \
             patch("sandbox._run_sandbox_probe") as probe:
            status = sandbox.get_ipa_worker_status()
        self.assertTrue(status.available)
        self.assertIn("separate unprivileged", status.reason)
        probe.assert_not_called()

    def test_child_setup_aborts_before_chroot_when_namespaces_are_unavailable(self):
        prepare = sandbox.make_preexec_fn("/tmp/jail", 65534, 65534)
        with patch("sandbox.os.geteuid", return_value=0), \
             patch("sandbox.os.getppid", return_value=os.getpid()), \
             patch("sandbox._unshare_and_make_mounts_private", side_effect=PermissionError("namespace denied")), \
             patch("sandbox.os.chroot") as chroot:
            with self.assertRaisesRegex(PermissionError, "namespace denied"):
                prepare()
        chroot.assert_not_called()

    def test_child_setup_orders_namespaces_limits_jail_identity_and_kernel_guards(self):
        events = []
        supervisor_pid = os.getpid()
        prepare = sandbox.make_preexec_fn("/tmp/jail", 65534, 65534)

        def record_prctl(option, _value, operation):
            events.append(("prctl", option, operation))

        with patch("sandbox.os.geteuid", return_value=0), \
             patch("sandbox.os.getppid", return_value=supervisor_pid), \
             patch("sandbox._unshare_and_make_mounts_private", side_effect=lambda: events.append("namespaces")), \
             patch("sandbox._verify_private_namespaces", side_effect=lambda _pid: events.append("namespace-attested")), \
             patch("sandbox._apply_resource_limits", side_effect=lambda: events.append("limits")), \
             patch("sandbox.os.chroot", side_effect=lambda _path: events.append("chroot")), \
             patch("sandbox.os.chdir", side_effect=lambda _path: events.append("chdir")), \
             patch("sandbox._drop_to_identity", side_effect=lambda _uid, _gid: events.append("identity")), \
             patch("sandbox._prctl", side_effect=record_prctl), \
             patch("sandbox.os.umask", side_effect=lambda _mask: events.append("umask")):
            prepare()

        self.assertEqual(events, [
            "namespaces", "namespace-attested", "limits", "chroot", "chdir", "identity",
            ("prctl", sandbox.PR_SET_NO_NEW_PRIVS, "set PR_SET_NO_NEW_PRIVS"),
            ("prctl", sandbox.PR_SET_PDEATHSIG, "set parent-death signal"), "umask",
        ])

    def test_child_namespace_attestation_failure_aborts_before_chroot(self):
        prepare = sandbox.make_preexec_fn("/tmp/jail", 65534, 65534)
        supervisor_pid = os.getpid()
        with patch("sandbox.os.geteuid", return_value=0), \
             patch("sandbox.os.getppid", return_value=supervisor_pid), \
             patch("sandbox._unshare_and_make_mounts_private"), \
             patch("sandbox._verify_private_namespaces", side_effect=PermissionError("namespace not isolated")), \
             patch("sandbox.os.chroot") as chroot:
            with self.assertRaisesRegex(PermissionError, "namespace not isolated"):
                prepare()
        chroot.assert_not_called()

    def test_identity_drop_failure_stops_before_gid_or_uid_change(self):
        with patch("sandbox.os.geteuid", return_value=0), \
             patch("sandbox._prctl"), \
             patch("sandbox.os.setgroups", side_effect=PermissionError("cannot clear groups")), \
             patch("sandbox.os.setgid") as setgid, patch("sandbox.os.setuid") as setuid:
            with self.assertRaisesRegex(PermissionError, "cannot clear groups"):
                sandbox._drop_to_identity(65534, 65534)
        setgid.assert_not_called()
        setuid.assert_not_called()

    def test_no_new_privs_failure_aborts_before_parent_death_setup(self):
        prepare = sandbox.make_preexec_fn("/tmp/jail", 65534, 65534)
        supervisor_pid = os.getpid()
        with patch("sandbox.os.geteuid", return_value=0), \
             patch("sandbox.os.getppid", return_value=supervisor_pid), \
             patch("sandbox._unshare_and_make_mounts_private"), \
             patch("sandbox._verify_private_namespaces"), \
             patch("sandbox._apply_resource_limits"), patch("sandbox.os.chroot"), \
             patch("sandbox.os.chdir"), patch("sandbox._drop_to_identity"), \
             patch("sandbox._prctl", side_effect=PermissionError("no_new_privs denied")) as prctl, \
             patch("sandbox.os.umask") as umask:
            with self.assertRaisesRegex(PermissionError, "no_new_privs denied"):
                prepare()
        self.assertEqual(prctl.call_args.args[0], sandbox.PR_SET_NO_NEW_PRIVS)
        prctl.assert_called_once()
        umask.assert_not_called()

    def test_parent_death_signal_failure_aborts_child_setup(self):
        prepare = sandbox.make_preexec_fn("/tmp/jail", 65534, 65534)
        supervisor_pid = os.getpid()

        def fail_pdeath(option, _value, _operation):
            if option == sandbox.PR_SET_PDEATHSIG:
                raise PermissionError("PDEATHSIG denied")

        with patch("sandbox.os.geteuid", return_value=0), \
             patch("sandbox.os.getppid", return_value=supervisor_pid), \
             patch("sandbox._unshare_and_make_mounts_private"), \
             patch("sandbox._verify_private_namespaces"), \
             patch("sandbox._apply_resource_limits"), patch("sandbox.os.chroot"), \
             patch("sandbox.os.chdir"), patch("sandbox._drop_to_identity"), \
             patch("sandbox._prctl", side_effect=fail_pdeath), \
             patch("sandbox.os.umask") as umask:
            with self.assertRaisesRegex(PermissionError, "PDEATHSIG denied"):
                prepare()
        umask.assert_not_called()

    def test_jail_staging_contains_only_readonly_helper_and_app_image(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "jail"
            root.mkdir()
            helper = Path(directory) / "helper"
            image = Path(directory) / "source.macho"
            helper.write_bytes(b"static helper")
            image.write_bytes(b"synthetic Mach-O")
            helper.chmod(0o755)
            sandbox.stage_jail_files(helper, image, root, os.getuid(), os.getgid())
            self.assertEqual(sorted(item.name for item in root.iterdir()), ["app.macho", "app_macho_exec"])
            self.assertEqual((root / "app.macho").read_bytes(), b"synthetic Mach-O")
            self.assertEqual(stat.S_IMODE((root / "app.macho").stat().st_mode), 0o400)
            self.assertEqual(stat.S_IMODE((root / "app_macho_exec").stat().st_mode), 0o500)
            self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o555)

    def test_jail_stages_only_the_optional_fixed_name_readonly_dylib(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "jail"
            root.mkdir()
            helper = Path(directory) / "helper"
            image = Path(directory) / "source.macho"
            dylib = Path(directory) / "source.dylib"
            helper.write_bytes(b"static helper")
            image.write_bytes(b"synthetic Mach-O")
            dylib.write_bytes(b"synthetic dylib")
            sandbox.stage_jail_files(helper, image, root, os.getuid(), os.getgid(), dylib)
            self.assertEqual(
                sorted(item.name for item in root.iterdir()),
                ["app.macho", "app_macho_exec", "embedded.dylib"],
            )
            staged = root / "embedded.dylib"
            self.assertEqual(staged.read_bytes(), b"synthetic dylib")
            self.assertEqual(stat.S_IMODE(staged.stat().st_mode), 0o400)

    def test_jail_staging_refuses_preexisting_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "jail"
            root.mkdir()
            (root / "unexpected").write_bytes(b"not allowlisted")
            helper = Path(directory) / "helper"
            image = Path(directory) / "source.macho"
            helper.write_bytes(b"helper")
            image.write_bytes(b"image")
            with self.assertRaisesRegex(OSError, "empty directory"):
                sandbox.stage_jail_files(helper, image, root, os.getuid(), os.getgid())


if __name__ == "__main__":
    unittest.main(verbosity=2)
