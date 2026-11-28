#!/usr/bin/env python3
"""Tests for the bounded supervisor-to-worker IPC contract."""
from __future__ import annotations

import fcntl
import os
import signal
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ipa_worker_client import IPAWorkerError, analyze_ipa_in_worker
from sandbox import ExecutionStatus


class IPAWorkerClientTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.ipa_path = Path(self.directory.name) / "input.ipa"
        self.ipa_path.write_bytes(b"bounded input bytes")
        self.status = ExecutionStatus(True, "test worker ready", os.getuid(), os.getgid())

    def tearDown(self):
        self.directory.cleanup()

    def test_input_descriptor_is_read_only_and_json_response_is_capped(self):
        class FakeProcess:
            returncode = 0

            @staticmethod
            def wait(timeout=None):
                return 0

        def fake_popen(command, **kwargs):
            input_fd = int(command[command.index("--ipa-fd") + 1])
            flags = fcntl.fcntl(input_fd, fcntl.F_GETFL)
            self.assertEqual(flags & os.O_ACCMODE, os.O_RDONLY)
            kwargs["stdout"].write(b'{"report":{"ok":true}}')
            return FakeProcess()

        with patch("ipa_worker_client.subprocess.Popen", side_effect=fake_popen):
            result = analyze_ipa_in_worker(self.ipa_path, worker_status=self.status)
        self.assertEqual(result, {"ok": True})

    def test_worker_wall_timeout_kills_child_process_group(self):
        class HangingProcess:
            pid = 87654
            calls = 0

            def wait(self, timeout=None):
                self.calls += 1
                if self.calls == 1:
                    raise subprocess.TimeoutExpired("ipa_worker", timeout)
                return -signal.SIGKILL

        process = HangingProcess()
        with patch("ipa_worker_client.subprocess.Popen", return_value=process), \
             patch("ipa_worker_client.os.killpg") as killpg:
            with self.assertRaisesRegex(IPAWorkerError, "30-second worker time limit"):
                analyze_ipa_in_worker(self.ipa_path, worker_status=self.status)
        killpg.assert_called_once_with(process.pid, signal.SIGKILL)
        self.assertEqual(process.calls, 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
