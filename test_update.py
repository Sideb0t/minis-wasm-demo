#!/usr/bin/env python3
"""Tests for the fixed-origin, fast-forward-only project update route."""
import json
import io
import subprocess
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import HTTPServer
from pathlib import Path
from unittest.mock import patch

import server
from server import DemoHandler


def git(cwd, *args):
    result = subprocess.run(
        ["git", *args], cwd=str(cwd), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, check=False,
    )
    if result.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed ({result.returncode}): {result.stderr}")
    return result.stdout.strip()


def update_request(base, *, origin=None, fetch_site="same-origin", body=b""):
    headers = {}
    if origin is not None:
        headers["Origin"] = origin
    if fetch_site is not None:
        headers["Sec-Fetch-Site"] = fetch_site
    return urllib.request.Request(
        base + "/update", data=body, headers=headers, method="POST",
    )


class UpdateEndpointTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = HTTPServer(("127.0.0.1", 0), DemoHandler)
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.httpd.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.thread.join(timeout=2)

    def assert_update_rejected(self, request, status):
        with self.assertRaises(urllib.error.HTTPError) as context:
            urllib.request.urlopen(request, timeout=3)
        self.assertEqual(context.exception.code, status)
        body = context.exception.read()
        try:
            return json.loads(body)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return body.decode("utf-8", errors="replace")

    def test_update_accepts_only_same_origin_fetch_metadata_and_empty_body(self):
        with patch("server._perform_update") as perform:
            for request, status in (
                (update_request(self.base, origin="https://attacker.example", fetch_site="cross-site"), 403),
                (update_request(self.base, origin=self.base, fetch_site=None), 403),
                (update_request(self.base, origin=self.base, fetch_site="same-site"), 403),
                (update_request(self.base, origin=self.base, body=b"url=https://attacker.example&branch=evil"), 400),
            ):
                with self.subTest(status=status):
                    self.assert_update_rejected(request, status)
            perform.assert_not_called()

    def test_get_and_query_parameters_cannot_trigger_an_update(self):
        with patch("server._perform_update") as perform:
            for request, status in (
                (urllib.request.Request(self.base + "/update", method="GET"), 405),
                (urllib.request.Request(
                    self.base + "/update?url=https://attacker.example&branch=evil", method="POST", data=b"",
                    headers={"Origin": self.base, "Sec-Fetch-Site": "same-origin"},
                ), 404),
            ):
                with self.subTest(status=status):
                    self.assert_update_rejected(request, status)
            perform.assert_not_called()

    def test_update_success_reports_result_and_never_calls_launch(self):
        result = {
            "ok": True, "status": 200, "changed": True, "commit": "0123456789ab",
            "commits": 2, "message": "Fast-forwarded local main by 2 commit(s) to 0123456789ab.",
        }
        with patch("server._perform_update", return_value=result) as perform, \
             patch("server._server_restart_argv", return_value=None), \
             patch.object(DemoHandler, "_launch_upload") as launch, \
             patch("server.run_ipa") as run_ipa:
            with urllib.request.urlopen(
                update_request(self.base, origin=self.base), timeout=3
            ) as response:
                payload = json.load(response)
        self.assertTrue(payload["ok"])
        self.assertFalse(payload["restart_scheduled"])
        self.assertIn("Fast-forwarded local main by 2 commit(s)", payload["message"])
        self.assertIn("Ctrl+C", payload["message"])
        perform.assert_called_once_with()
        launch.assert_not_called()
        run_ipa.assert_not_called()
        self.assertFalse(server.NATIVE_LAUNCH_CONFIRMED_ON_MINIS)

    def test_update_schedules_restart_only_after_reply_and_returns_instance_id(self):
        result = {
            "ok": True, "status": 200, "changed": True, "commit": "abcdef012345",
            "commits": 1, "message": "Fast-forwarded local main by 1 commit(s) to abcdef012345.",
        }
        restart_argv = ["/usr/bin/python3", "-I", "-S", "/root/minis-wasm-demo/server.py"]
        scheduled = threading.Event()
        scheduled_argv = []

        def record_schedule(argv):
            scheduled_argv.append(argv)
            scheduled.set()

        with patch("server._perform_update", return_value=result), \
             patch("server._server_restart_argv", return_value=restart_argv), \
             patch("server._schedule_server_restart", side_effect=record_schedule):
            with urllib.request.urlopen(
                update_request(self.base, origin=self.base), timeout=3
            ) as response:
                payload = json.load(response)
            self.assertTrue(scheduled.wait(timeout=2), "the post-response restart callback was not scheduled")
        self.assertTrue(payload["restart_scheduled"])
        self.assertTrue(payload["server_instance"])
        self.assertIn("restart was requested", payload["message"])
        self.assertEqual(scheduled_argv, [restart_argv])

    def test_home_page_has_one_fixed_update_call_and_no_launch_call(self):
        with urllib.request.urlopen(self.base + "/", timeout=3) as response:
            page = response.read().decode("utf-8")
        self.assertIn('id="update-project"', page)
        self.assertIn('fetch("/update", { method: "POST", cache: "no-store" })', page)
        self.assertIn("origin/main", page)
        self.assertNotIn('fetch("/launch"', page)
        self.assertIn('fetch("/health", { cache: "no-store" })', page)
        self.assertIn("Stop the server with Ctrl+C, then run:", page)
        self.assertIn("/usr/bin/python3 -I -S server.py", page)


class GitUpdateTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.base = Path(self.temporary.name)
        self.origin = self.base / "origin.git"
        self.seed = self.base / "seed"
        self.checkout = self.base / "home" / "minis-wasm-demo"
        self.checkout.parent.mkdir(parents=True)
        git(self.base, "init", "--bare", "--initial-branch=main", str(self.origin))
        self.seed.mkdir()
        git(self.seed, "init", "--initial-branch=main")
        git(self.seed, "config", "user.name", "Update tests")
        git(self.seed, "config", "user.email", "update-tests@example.invalid")
        (self.seed / "app.txt").write_text("version one\n", encoding="utf-8")
        (self.seed / "server.py").write_text("# test server entrypoint\n", encoding="utf-8")
        (self.seed / ".gitignore").write_text("", encoding="utf-8")
        git(self.seed, "add", "app.txt", "server.py", ".gitignore")
        git(self.seed, "commit", "-m", "initial")
        git(self.seed, "remote", "add", "origin", str(self.origin))
        git(self.seed, "push", "-u", "origin", "main")
        git(self.base, "clone", "--branch", "main", str(self.origin), str(self.checkout))
        git(self.checkout, "config", "user.name", "Update tests")
        git(self.checkout, "config", "user.email", "update-tests@example.invalid")
        self.patches = [
            patch("server.ROOT", self.checkout),
            patch("server.UPDATE_PROJECT_PATH", self.checkout),
            patch("server.UPDATE_REMOTE_URL", str(self.origin)),
            patch("server.__file__", str(self.checkout / "server.py")),
        ]
        for active_patch in self.patches:
            active_patch.start()

    def tearDown(self):
        for active_patch in reversed(self.patches):
            active_patch.stop()
        self.temporary.cleanup()

    def push_remote_commit(self, filename="app.txt", content="version two\n", message="remote update"):
        (self.seed / filename).write_text(content, encoding="utf-8")
        git(self.seed, "add", filename)
        git(self.seed, "commit", "-m", message)
        git(self.seed, "push", "origin", "main")
        return git(self.seed, "rev-parse", "HEAD")

    def test_success_fetches_fixed_main_and_fast_forwards_without_a_merge_commit(self):
        expected = self.push_remote_commit()
        result = server._perform_update()
        self.assertTrue(result["ok"])
        self.assertTrue(result["changed"])
        self.assertEqual(result["commit"], expected[:12])
        self.assertEqual(result["commits"], 1)
        self.assertEqual(git(self.checkout, "rev-parse", "HEAD"), expected)
        self.assertEqual((self.checkout / "app.txt").read_text(encoding="utf-8"), "version two\n")
        self.assertEqual(git(self.checkout, "rev-list", "--count", "HEAD"), "2")

    def test_dirty_checkout_is_refused_without_overwriting_local_content(self):
        (self.checkout / "app.txt").write_text("keep my local edit\n", encoding="utf-8")
        old_head = git(self.checkout, "rev-parse", "HEAD")
        result = server._perform_update()
        self.assertFalse(result["ok"])
        self.assertIn("modified", result["message"])
        self.assertEqual(git(self.checkout, "rev-parse", "HEAD"), old_head)
        self.assertEqual((self.checkout / "app.txt").read_text(encoding="utf-8"), "keep my local edit\n")

    def test_wrong_remote_is_refused_before_fetch(self):
        git(self.checkout, "remote", "set-url", "origin", str(self.base / "other.git"))
        old_head = git(self.checkout, "rev-parse", "HEAD")
        result = server._perform_update()
        self.assertFalse(result["ok"])
        self.assertIn("approved GitHub repository", result["message"])
        self.assertEqual(git(self.checkout, "rev-parse", "HEAD"), old_head)

    def test_local_url_rewrite_is_refused_before_using_the_fixed_source(self):
        fixed_url = "https://github.com/Sideb0t/minis-wasm-demo"
        redirect = self.origin.as_uri()
        git(self.checkout, "config", "--local", "--add", f"url.{redirect}.insteadOf", fixed_url)
        old_head = git(self.checkout, "rev-parse", "HEAD")
        with patch("server.UPDATE_REMOTE_URL", fixed_url):
            result = server._perform_update()
        self.assertFalse(result["ok"])
        self.assertIn("URL rewrite/include settings", result["message"])
        self.assertEqual(git(self.checkout, "rev-parse", "HEAD"), old_head)

    def test_wrong_project_path_is_refused_before_running_git(self):
        old_head = git(self.checkout, "rev-parse", "HEAD")
        with patch("server.ROOT", self.checkout.parent), patch("server._run_git") as run_git:
            result = server._perform_update()
        self.assertFalse(result["ok"])
        self.assertIn("expected Minis checkout", result["message"])
        run_git.assert_not_called()
        self.assertEqual(git(self.checkout, "rev-parse", "HEAD"), old_head)

    def test_restart_exec_failure_is_logged_for_health_and_user_recovery(self):
        previous_failure = server._RESTART_FAILURE
        stderr = io.StringIO()
        try:
            with patch("server.UPDATE_RESTART_DELAY_SECONDS", 0), \
                 patch("server.os.execve", side_effect=PermissionError(13, "permission denied")) as execve, \
                 patch("server.sys.stderr", stderr):
                thread = server._schedule_server_restart(["/usr/bin/python3", "server.py"])
                thread.join(timeout=3)
            self.assertFalse(thread.is_alive())
            self.assertIn("PermissionError", server._RESTART_FAILURE)
            self.assertIn("permission denied", server._RESTART_FAILURE)
            self.assertIn("Automatic server restart failed", stderr.getvalue())
            execve.assert_called_once()
        finally:
            server._RESTART_FAILURE = previous_failure

    def test_non_main_branch_is_refused(self):
        git(self.checkout, "switch", "-c", "feature")
        old_head = git(self.checkout, "rev-parse", "HEAD")
        result = server._perform_update()
        self.assertFalse(result["ok"])
        self.assertIn("local main branch", result["message"])
        self.assertEqual(git(self.checkout, "rev-parse", "HEAD"), old_head)

    def test_fetch_failure_is_reported_without_changing_head(self):
        old_head = git(self.checkout, "rev-parse", "HEAD")
        real_run_git = server._run_git
        seen = []

        def fail_fetch(args, cwd):
            if args and args[0] == "fetch":
                seen.append(list(args))
                return subprocess.CompletedProcess(args, 128, "", "network unavailable")
            return real_run_git(args, cwd)

        with patch("server._run_git", side_effect=fail_fetch):
            result = server._perform_update()
        self.assertFalse(result["ok"])
        self.assertIn("fetch the fixed origin/main branch", result["message"])
        self.assertIn("exit 128", result["message"])
        self.assertEqual(git(self.checkout, "rev-parse", "HEAD"), old_head)
        self.assertEqual(seen, [[
            "fetch", "--no-tags", "--no-recurse-submodules", str(self.origin),
            "refs/heads/main:refs/remotes/origin/main",
        ]])

    def test_diverged_history_is_refused_without_creating_a_merge_commit(self):
        (self.checkout / "local-only.txt").write_text("local commit\n", encoding="utf-8")
        git(self.checkout, "add", "local-only.txt")
        git(self.checkout, "commit", "-m", "local only")
        local_head = git(self.checkout, "rev-parse", "HEAD")
        self.push_remote_commit(filename="remote-only.txt", content="remote commit\n")
        result = server._perform_update()
        self.assertFalse(result["ok"])
        self.assertIn("have diverged", result["message"])
        self.assertEqual(git(self.checkout, "rev-parse", "HEAD"), local_head)
        self.assertFalse((self.checkout / "remote-only.txt").exists())

    def test_ignored_local_file_is_not_overwritten_by_incoming_tracked_file(self):
        (self.seed / ".gitignore").write_text("incoming.txt\n", encoding="utf-8")
        git(self.seed, "add", ".gitignore")
        git(self.seed, "commit", "-m", "ignore an incoming path")
        git(self.seed, "push", "origin", "main")
        git(self.checkout, "fetch", "origin", "main")
        git(self.checkout, "merge", "--ff-only", "origin/main")
        ignored_file = self.checkout / "incoming.txt"
        ignored_file.write_text("preserve this ignored local file\n", encoding="utf-8")
        (self.seed / ".gitignore").write_text("", encoding="utf-8")
        (self.seed / "incoming.txt").write_text("remote content\n", encoding="utf-8")
        git(self.seed, "add", ".gitignore", "incoming.txt")
        git(self.seed, "commit", "-m", "track the previously ignored path")
        git(self.seed, "push", "origin", "main")

        old_head = git(self.checkout, "rev-parse", "HEAD")
        result = server._perform_update()
        self.assertFalse(result["ok"])
        self.assertIn("safely fast-forward", result["message"])
        self.assertEqual(git(self.checkout, "rev-parse", "HEAD"), old_head)
        self.assertEqual(ignored_file.read_text(encoding="utf-8"), "preserve this ignored local file\n")


if __name__ == "__main__":
    unittest.main()
