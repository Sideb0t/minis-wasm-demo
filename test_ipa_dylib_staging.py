#!/usr/bin/env python3
"""End-to-end tests for staging one synthetic IPA dylib into a constrained jail."""
from __future__ import annotations

import os
import plistlib
import shutil
import stat
import struct
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import ipa_analyzer
from app_runner import _check_supported_report, run_ipa
from ipa_analyzer import AnalysisError, _validate_archive
from ipa_worker_client import IPAWorkerError, analyze_ipa_in_worker
from sandbox import ExecutionStatus, stage_jail_files

FIXTURE_DIR = Path(__file__).resolve().parent / "prototype" / "macho-smoke"
ROOT = Path(__file__).resolve().parent
import sys
sys.path.insert(0, str(FIXTURE_DIR))
from make_synthetic_dylib_pair import (
    LC_LOAD_DYLIB,
    MAIN_LINKEDIT_OFFSET,
    make_pair,
    write_ipa,
)  # noqa: E402

WORKER_STATUS = ExecutionStatus(True, "fixture-only worker test", os.getuid(), os.getgid())


def _fixture_ipa(path: Path, main: bytes | None = None, dylib: bytes | None = None,
                 extra_entries: list[tuple[zipfile.ZipInfo | str, bytes]] | None = None) -> Path:
    if main is None or dylib is None:
        main, dylib = make_pair()
    info = {
        "CFBundleExecutable": "MiniSmoke",
        "CFBundleIdentifier": "org.openminis.synthetic-pair",
        "CFBundleName": "MiniSmoke",
        "CFBundleDisplayName": "Synthetic Pair",
        "CFBundlePackageType": "APPL",
        "CFBundleShortVersionString": "1.0",
        "CFBundleVersion": "1",
        "MinimumOSVersion": "15.0",
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("Payload/MiniSmoke.app/Info.plist", plistlib.dumps(info, fmt=plistlib.FMT_BINARY))
        archive.writestr("Payload/MiniSmoke.app/MiniSmoke", main)
        archive.writestr("Payload/MiniSmoke.app/Frameworks/libAnswer.dylib", dylib)
        for name, payload in extra_entries or []:
            archive.writestr(name, payload)
    return path


def _worker_extract(ipa_path: Path, directory: Path):
    main_path = directory / "worker-main.macho"
    dylib_path = directory / "worker-dylib.macho"
    with main_path.open("w+b") as main_output, dylib_path.open("w+b") as dylib_output:
        # The bytes are fixed generated fixtures. Bypassing namespace setup here
        # tests the real worker IPC/parser without claiming a production sandbox.
        with patch("ipa_worker_client.make_ipa_worker_preexec_fn", return_value=lambda: None):
            report = analyze_ipa_in_worker(
                ipa_path,
                display_filename=ipa_path.name,
                extract_main_to=main_output,
                extract_dylib_to=dylib_output,
                worker_status=WORKER_STATUS,
            )
        main_output.flush()
        dylib_output.flush()
        main_output.seek(0)
        dylib_output.seek(0)
        return report, main_path, dylib_path, main_output.read(), dylib_output.read()


class DylibStagingEndToEndTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="ipa-dylib-staging-test-")
        self.root = Path(self.temp.name)
        self.ipa = write_ipa(self.root / "synthetic-pair.ipa")

    def tearDown(self):
        self.temp.cleanup()

    def test_real_worker_stages_exact_readonly_jail_and_qemu_helper_returns_42(self):
        report, _main_output, _dylib_output, main_bytes, dylib_bytes = _worker_extract(self.ipa, self.root)
        self.assertEqual(_check_supported_report(report)[0], "Payload/MiniSmoke.app/MiniSmoke")
        artifact = report["execution_artifacts"]["dylib"]
        self.assertEqual(artifact["path"], "Payload/MiniSmoke.app/Frameworks/libAnswer.dylib")
        self.assertEqual(artifact["install_name"], "@rpath/libAnswer.dylib")
        self.assertEqual(artifact["architecture"], "arm64")
        self.assertEqual(artifact["size_bytes"], len(dylib_bytes))
        self.assertEqual(artifact["sha256"], __import__("hashlib").sha256(dylib_bytes).hexdigest())
        self.assertEqual(len(main_bytes), report["main_executable"]["size_bytes"])

        helper_cc = shutil.which("aarch64-linux-gnu-gcc")
        qemu = shutil.which("qemu-aarch64")
        if not helper_cc or not qemu:
            self.skipTest("AArch64 cross-compiler and qemu-aarch64 are required for the helper half of this fixture test")
        helper = self.root / "app_macho_exec.fixture.aarch64"
        subprocess.run(
            [helper_cc, "-static", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2",
             "-DOPEN_MINIS_QEMU_FIXTURE_ONLY=1", str(FIXTURE_DIR / "app_macho_exec.c"), "-o", str(helper)],
            check=True,
            timeout=60,
        )
        helper.chmod(0o755)
        source_main = self.root / "worker-main.macho"
        source_dylib = self.root / "worker-dylib.macho"
        jail = self.root / "jail"
        jail.mkdir()
        stage_jail_files(helper, source_main, jail, os.getuid(), os.getgid(), source_dylib)
        self.assertEqual(
            sorted(item.name for item in jail.iterdir()),
            ["app.macho", "app_macho_exec", "embedded.dylib"],
        )
        self.assertEqual(stat.S_IMODE((jail / "app.macho").stat().st_mode), 0o400)
        self.assertEqual(stat.S_IMODE((jail / "embedded.dylib").stat().st_mode), 0o400)
        self.assertEqual((jail / "app.macho").read_bytes(), main_bytes)
        self.assertEqual((jail / "embedded.dylib").read_bytes(), dylib_bytes)

        with tempfile.TemporaryFile() as result_file:
            fd = result_file.fileno()
            completed = subprocess.run(
                [qemu, "-cpu", "max", str(jail / "app_macho_exec"), str(jail / "app.macho"),
                 "Synthetic Pair", str(fd), str(jail / "embedded.dylib")],
                check=False,
                capture_output=True,
                text=True,
                timeout=15,
                pass_fds=(fd,),
            )
            result_file.seek(0)
            result = result_file.read().decode("utf-8", "replace").strip()
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(result, "MACHO_APP_EXECUTED return=42")

    def test_app_runner_passes_only_the_fixed_dylib_path_and_exact_jail_files(self):
        helper = self.root / "test-helper"
        helper.write_bytes(b"test-only helper")
        helper.chmod(0o755)
        staged = {}
        real_stage = stage_jail_files

        def capture_stage(*args):
            result = real_stage(*args)
            staged["root"] = Path(args[2])
            return result

        class FakeProcess:
            pid = 12345

            @staticmethod
            def wait(timeout=None):
                return 0

        def fake_popen(command, **kwargs):
            self.assertEqual(command[:4], ["/app_macho_exec", "/app.macho", "Synthetic Pair", "/embedded.dylib"])
            self.assertEqual(len(kwargs["pass_fds"]), 3)
            jail = staged["root"]
            self.assertEqual(sorted(item.name for item in jail.iterdir()),
                             ["app.macho", "app_macho_exec", "embedded.dylib"])
            self.assertEqual(stat.S_IMODE((jail / "app.macho").stat().st_mode), 0o400)
            self.assertEqual(stat.S_IMODE((jail / "embedded.dylib").stat().st_mode), 0o400)
            os.write(kwargs["pass_fds"][0], b"MACHO_APP_EXECUTED return=42\n")
            return FakeProcess()

        with patch("ipa_worker_client.make_ipa_worker_preexec_fn", return_value=lambda: None), \
             patch("app_runner.get_execution_status", return_value=WORKER_STATUS), \
             patch("app_runner.platform.machine", return_value="aarch64"), \
             patch("app_runner.make_preexec_fn", return_value=lambda: None), \
             patch("app_runner.stage_jail_files", side_effect=capture_stage), \
             patch("app_runner.RUNNER_POPEN", side_effect=fake_popen), \
             patch("app_runner.APP_EXECUTABLE", helper):
            result = run_ipa(self.ipa, "synthetic-pair.ipa", worker_status=WORKER_STATUS)
        self.assertEqual(result["return_value"], 42)
        self.assertIn("one explicitly staged MH_DYLIB", result["execution_scope"])

    def test_worker_rejects_zip_path_traversal(self):
        malicious = _fixture_ipa(
            self.root / "traversal.ipa",
            extra_entries=[("Payload/../outside", b"no")],
        )
        with self.assertRaisesRegex(IPAWorkerError, "unsafe or over-deep archive path"):
            _worker_extract(malicious, self.root)

    def test_worker_rejects_zip_symlink(self):
        symlink = zipfile.ZipInfo("Payload/MiniSmoke.app/Frameworks/Link")
        symlink.create_system = 3
        symlink.external_attr = (stat.S_IFLNK | 0o777) << 16
        malicious = _fixture_ipa(
            self.root / "symlink.ipa",
            extra_entries=[(symlink, b"../outside")],
        )
        with self.assertRaisesRegex(IPAWorkerError, "symbolic-link"):
            _worker_extract(malicious, self.root)

    def test_archive_size_limit_is_enforced_before_reading_entry(self):
        huge = zipfile.ZipInfo("Payload/MiniSmoke.app/Frameworks/libAnswer.dylib")
        huge.file_size = ipa_analyzer.MAX_ARCHIVE_ENTRY_BYTES + 1
        huge.compress_size = 1
        with self.assertRaisesRegex(AnalysisError, "entry larger"):
            _validate_archive([huge])

    def test_worker_rejects_non_arm64_dylib(self):
        main, dylib = make_pair()
        changed = bytearray(dylib)
        struct.pack_into("<I", changed, 4, 0x01000007)  # x86_64 CPU type
        malformed = _fixture_ipa(self.root / "wrong-arch.ipa", main, bytes(changed))
        with self.assertRaisesRegex(IPAWorkerError, "device-arm64"):
            _worker_extract(malformed, self.root)

    def test_worker_rejects_dependency_name_without_exact_bundled_target(self):
        main, dylib = make_pair()
        changed = bytearray(main)
        command_count = struct.unpack_from("<I", changed, 16)[0]
        cursor = 32
        for _ in range(command_count):
            command, size = struct.unpack_from("<II", changed, cursor)
            if command == LC_LOAD_DYLIB:
                name_offset = struct.unpack_from("<I", changed, cursor + 8)[0]
                changed[cursor + name_offset + len("@rpath/lib") ] = ord("X")
                break
            cursor += size
        malformed = _fixture_ipa(self.root / "wrong-dependency.ipa", bytes(changed), dylib)
        with self.assertRaisesRegex(IPAWorkerError, "expected app Frameworks path"):
            _worker_extract(malformed, self.root)

    def test_worker_rejects_bind_with_ordinal_other_than_one(self):
        main, dylib = make_pair()
        changed = bytearray(main)
        struct.pack_into("<I", changed, MAIN_LINKEDIT_OFFSET + 68, 2)
        malformed = _fixture_ipa(self.root / "wrong-ordinal.ipa", bytes(changed), dylib)
        with self.assertRaisesRegex(IPAWorkerError, "library ordinal 2"):
            _worker_extract(malformed, self.root)

    def test_worker_rejects_bind_to_unexported_symbol(self):
        main, dylib = make_pair()
        changed = bytearray(main)
        changed[MAIN_LINKEDIT_OFFSET + 72] ^= 0x01
        malformed = _fixture_ipa(self.root / "wrong-symbol.ipa", bytes(changed), dylib)
        with self.assertRaisesRegex(IPAWorkerError, "does not export"):
            _worker_extract(malformed, self.root)


if __name__ == "__main__":
    unittest.main(verbosity=2)
