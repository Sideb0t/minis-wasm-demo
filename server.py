#!/usr/bin/env python3
"""Local Open Minis server: WASM smoke test, IPA inspector, and constrained Mach-O runner."""
import os
import sys


def _early_root_supervisor_gate():
    """Reject unsafe root startup before importing project or application modules."""
    if os.geteuid() != 0:
        return
    flags = sys.flags
    unsafe_environment = (
        "PYTHONPATH", "PYTHONHOME", "PYTHONUSERBASE", "PYTHONSTARTUP",
        "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT",
        "TMPDIR", "TEMP", "TMP",
    )
    if not (flags.isolated and flags.no_site and flags.no_user_site and flags.ignore_environment):
        raise SystemExit("Refusing root startup: launch Python with -I -S in a clean environment.")
    if any(name in os.environ for name in unsafe_environment):
        raise SystemExit("Refusing root startup: Python, loader, and temporary-directory override variables must be absent.")

    def trusted_path(path, allow_symlink=False):
        absolute = os.path.abspath(path)
        resolved = os.path.realpath(absolute)
        if not allow_symlink and absolute != resolved:
            return False
        try:
            metadata = os.stat(resolved, follow_symlinks=False)
            if metadata.st_mode & 0o170000 != 0o100000 or metadata.st_uid != 0 or metadata.st_mode & 0o022:
                return False
            current = resolved
            while True:
                metadata = os.stat(current, follow_symlinks=False)
                if metadata.st_uid != 0 or metadata.st_mode & 0o022:
                    return False
                parent = os.path.dirname(current)
                if parent == current:
                    return True
                current = parent
        except OSError:
            return False

    project_root = os.path.realpath(os.path.dirname(os.path.abspath(__file__)))
    if project_root != os.path.dirname(os.path.abspath(__file__)):
        raise SystemExit("Refusing root startup: the project path must not traverse symlinks.")
    required_sources = (
        "server.py", "app_runner.py", "sandbox.py", "ipa_analyzer.py",
        "ipa_worker.py", "ipa_worker_client.py", "ipa_limits.py",
        "dependency_graph.py", "dyld_exports.py", "dyld_runtime.py", "dyld_chained.py",
        "dyld_loader_model.py", "dyld_symbol_resolver.py",
    )
    if not trusted_path(sys.executable, allow_symlink=True) or not all(
        trusted_path(os.path.join(project_root, name)) for name in required_sources
    ):
        raise SystemExit("Refusing root startup: Python and supervisor files must be root-owned and not writable by group/others.")
    if project_root in sys.path:
        sys.path.remove(project_root)
    sys.path.insert(0, project_root)


if __name__ == "__main__":
    _early_root_supervisor_gate()

from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path, PurePosixPath
import ipaddress
import json
import platform
import re
import tempfile
import time
import subprocess
import threading
from urllib.parse import unquote, urlsplit

from app_runner import APP_EXECUTABLE, AppExecutionError, AppExecutionUnavailable, run_ipa
from ipa_limits import MAX_IPA_BYTES
from ipa_worker_client import IPAWorkerError, IPAWorkerUnavailable, analyze_ipa_in_worker
from sandbox import (execution_enabled, get_execution_status, get_ipa_worker_status,
                     get_readonly_preflight_report, root_supervisor_preflight_ready)

HOST = "127.0.0.1"
PORT = 8080
ROOT = Path(__file__).resolve().parent
MAX_BODY = 32
UPLOAD_CHUNK_BYTES = 64 * 1024
UPLOAD_TIMEOUT_SECONDS = 60
# Deliberately not environment-overridable: no physical Minis sandbox preflight
# has been confirmed, so the production upload/launch route stays unavailable.
NATIVE_LAUNCH_CONFIRMED_ON_MINIS = False
UPDATE_PROJECT_PATH = Path("/root/minis-wasm-demo")
UPDATE_REMOTE_NAME = "origin"
UPDATE_REMOTE_URL = "https://github.com/Sideb0t/minis-wasm-demo"
UPDATE_BRANCH = "main"
UPDATE_TIMEOUT_SECONDS = 120
UPDATE_RESTART_DELAY_SECONDS = 0.75
SERVER_INSTANCE_ID = f"{os.getpid()}-{time.time_ns()}"
_RESTART_FAILURE = None
_UPDATE_LOCK = threading.Lock()


def _run_git(args, cwd):
    """Run only fixed Git argument vectors in a sanitized environment."""
    environment = {
        "PATH": "/usr/bin:/bin",
        "HOME": "/root",
        "LANG": "C",
        "LC_ALL": "C",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_TERMINAL_PROMPT": "0",
    }
    return subprocess.run(
        ["/usr/bin/git", "-c", "core.hooksPath=/dev/null", *args],
        cwd=str(cwd), env=environment, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        timeout=UPDATE_TIMEOUT_SECONDS, check=False,
    )


def _update_failure(message, status=409):
    return {"ok": False, "status": status, "message": message, "changed": False}


def _git_output(args, cwd, action):
    try:
        result = _run_git(args, cwd)
    except subprocess.TimeoutExpired:
        return None, _update_failure(f"Update stopped safely: Git {action} timed out.", 504)
    except OSError:
        return None, _update_failure(f"Update stopped safely: Git could not {action}.", 503)
    if result.returncode != 0:
        return None, _update_failure(
            f"Update stopped safely: Git could not {action} (exit {result.returncode}).", 502
        )
    return result.stdout.strip(), None


def _validate_update_checkout():
    root = UPDATE_PROJECT_PATH
    try:
        resolved_root = root.resolve(strict=True)
        source_root = Path(__file__).resolve(strict=True).parent
    except (OSError, RuntimeError):
        return None, _update_failure("Update refused: the configured project path is unavailable.")
    if (
        not root.is_absolute()
        or root.name != "minis-wasm-demo"
        or resolved_root != root
        or ROOT != root
        or source_root != root
        or not root.is_dir()
        or (root / ".git").is_symlink()
        or not (root / ".git").is_dir()
    ):
        return None, _update_failure("Update refused: this server is not running from the expected Minis checkout.")

    top_level, error = _git_output(["rev-parse", "--show-toplevel"], root, "validate the project path")
    if error:
        return None, error
    if top_level != str(root):
        return None, _update_failure("Update refused: Git's project root does not match the configured Minis checkout.")

    try:
        config_rules = _run_git(
            ["config", "--local", "--get-regexp", r"^(url\..*\.insteadof|include.*)$"], root
        )
    except (OSError, subprocess.TimeoutExpired):
        return None, _update_failure("Update stopped safely: Git could not inspect local URL rewrite settings.", 502)
    if config_rules.returncode == 0 and config_rules.stdout.strip():
        return None, _update_failure(
            "Update refused: local Git URL rewrite/include settings could redirect the fixed source. "
            "Remove those local settings before retrying."
        )
    if config_rules.returncode not in (0, 1):
        return None, _update_failure("Update stopped safely: Git could not inspect local URL rewrite settings.", 502)

    raw_remote_urls, error = _git_output(
        ["config", "--local", "--get-all", f"remote.{UPDATE_REMOTE_NAME}.url"],
        root,
        "inspect the configured origin URL",
    )
    if error:
        return None, _update_failure("Update refused: the expected origin remote is not configured.")
    allowed_urls = {UPDATE_REMOTE_URL, UPDATE_REMOTE_URL + ".git"}
    raw_urls = raw_remote_urls.splitlines()
    if len(raw_urls) != 1 or raw_urls[0] not in allowed_urls:
        return None, _update_failure("Update refused: origin does not point to the approved GitHub repository.")

    remote_urls, error = _git_output(
        ["remote", "get-url", "--all", UPDATE_REMOTE_NAME], root, "inspect the origin remote"
    )
    if error:
        return None, _update_failure("Update refused: the expected origin remote is not configured.")
    urls = remote_urls.splitlines()
    if len(urls) != 1 or urls[0] not in allowed_urls:
        return None, _update_failure("Update refused: origin does not point to the approved GitHub repository.")
    return root, None


def _check_update_state(root, expected_head=None):
    branch, error = _git_output(["symbolic-ref", "--quiet", "--short", "HEAD"], root, "check the current branch")
    if error:
        return None, _update_failure("Update refused: HEAD is detached or the current branch cannot be verified.")
    if branch != UPDATE_BRANCH:
        return None, _update_failure("Update refused: the checkout must be on the local main branch.")

    head, error = _git_output(["rev-parse", "--verify", "HEAD"], root, "read the current commit")
    if error:
        return None, error
    if expected_head is not None and head != expected_head:
        return None, _update_failure("Update refused: HEAD changed while the update was being checked.")

    status, error = _git_output(
        ["status", "--porcelain=v1", "--untracked-files=all"], root, "check for local changes"
    )
    if error:
        return None, error
    if status:
        count = len(status.splitlines())
        return None, _update_failure(
            f"Update refused: the checkout has {count} staged, modified, deleted, or untracked change(s). "
            "Nothing was reset or discarded."
        )

    git_dir = root / ".git"
    in_progress = (
        "MERGE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD", "BISECT_LOG",
        "rebase-apply", "rebase-merge", "sequencer",
    )
    if any((git_dir / marker).exists() for marker in in_progress):
        return None, _update_failure("Update refused: another Git operation is in progress.")
    return head, None


def _perform_update():
    if not _UPDATE_LOCK.acquire(blocking=False):
        return _update_failure("An update is already in progress.")
    try:
        root, error = _validate_update_checkout()
        if error:
            return error
        old_head, error = _check_update_state(root)
        if error:
            return error

        # The URL and refspec are constants. No request data reaches Git, and no
        # forced ref update, pull, reset, clean, or merge commit is permitted.
        _, error = _git_output(
            [
                "fetch", "--no-tags", "--no-recurse-submodules",
                UPDATE_REMOTE_URL,
                f"refs/heads/{UPDATE_BRANCH}:refs/remotes/{UPDATE_REMOTE_NAME}/{UPDATE_BRANCH}",
            ],
            root,
            "fetch the fixed origin/main branch",
        )
        if error:
            return error

        current_head, error = _check_update_state(root, expected_head=old_head)
        if error:
            return error
        remote_head, error = _git_output(
            ["rev-parse", "--verify", f"refs/remotes/{UPDATE_REMOTE_NAME}/{UPDATE_BRANCH}"],
            root,
            "verify the fetched origin/main commit",
        )
        if error:
            return error
        is_ancestor = _run_git(
            ["merge-base", "--is-ancestor", current_head, remote_head], root
        )
        if is_ancestor.returncode == 1:
            return _update_failure(
                "Update refused: local main and origin/main have diverged; no merge or overwrite was attempted."
            )
        if is_ancestor.returncode != 0:
            return _update_failure(
                f"Update stopped safely: Git could not verify fast-forward history (exit {is_ancestor.returncode}).",
                502,
            )
        if current_head == remote_head:
            return {
                "ok": True,
                "status": 200,
                "changed": False,
                "commit": current_head[:12],
                "message": f"Already up to date with origin/main at {current_head[:12]}; no files changed.",
            }

        count_text, error = _git_output(
            ["rev-list", "--count", f"{current_head}..{remote_head}"], root, "count incoming commits"
        )
        if error:
            return error
        if not count_text.isdecimal():
            return _update_failure("Update stopped safely: Git returned an invalid incoming commit count.", 502)

        # Recheck immediately before integration. --no-overwrite-ignore also
        # protects ignored local files that ordinary status intentionally hides.
        _, error = _check_update_state(root, expected_head=current_head)
        if error:
            return error
        _, error = _git_output(
            [
                "merge", "--ff-only", "--no-overwrite-ignore", "--no-edit",
                f"refs/remotes/{UPDATE_REMOTE_NAME}/{UPDATE_BRANCH}",
            ],
            root,
            "fast-forward local main",
        )
        if error:
            return _update_failure(
                "Update refused: Git could not safely fast-forward local main; no local changes were reset or discarded.",
                error["status"],
            )
        new_head, error = _git_output(["rev-parse", "--verify", "HEAD"], root, "verify the updated commit")
        if error:
            return error
        if new_head != remote_head:
            return _update_failure("Update stopped: local main did not reach the fetched origin/main commit.", 502)
        final_status, error = _git_output(
            ["status", "--porcelain=v1", "--untracked-files=all"], root, "verify the updated checkout"
        )
        if error:
            return error
        if final_status:
            return _update_failure(
                f"Fast-forward reached {new_head[:12]}, but Git reports {len(final_status.splitlines())} local change(s). "
                "The server was not restarted; inspect the checkout before continuing.",
                500,
            )
        return {
            "ok": True,
            "status": 200,
            "changed": True,
            "commit": new_head[:12],
            "commits": int(count_text),
            "message": f"Fast-forwarded local main by {count_text} commit(s) to {new_head[:12]}.",
        }
    except subprocess.TimeoutExpired:
        return _update_failure("Update stopped safely: a Git operation timed out.", 504)
    except OSError:
        return _update_failure("Update stopped safely because the checkout could not be accessed.", 503)
    finally:
        _UPDATE_LOCK.release()


def _server_restart_argv():
    """Return a trusted re-exec command only when this process runs server.py directly."""
    root = UPDATE_PROJECT_PATH
    expected_script = root / "server.py"
    original = getattr(sys, "orig_argv", None)
    if not original or not expected_script.is_file():
        return None
    matches = []
    for index, argument in enumerate(original[1:], start=1):
        if argument.startswith("-"):
            continue
        try:
            candidate = Path(argument)
            if not candidate.is_absolute():
                candidate = Path.cwd() / candidate
            if candidate.resolve() == expected_script.resolve():
                matches.append(index)
        except (OSError, RuntimeError):
            continue
    if len(matches) != 1:
        return None
    script_index = matches[0]
    return [sys.executable, *original[1:script_index], str(expected_script), *original[script_index + 1:]]


def _schedule_server_restart(argv):
    def restart():
        global _RESTART_FAILURE
        time.sleep(UPDATE_RESTART_DELAY_SECONDS)
        try:
            os.execve(argv[0], argv, os.environ.copy())
        except OSError as exc:
            _RESTART_FAILURE = f"{type(exc).__name__}: {exc.strerror or str(exc)}"
            print(f"Automatic server restart failed: {_RESTART_FAILURE}", file=sys.stderr, flush=True)

    thread = threading.Thread(target=restart, name="minis-server-update-restart", daemon=True)
    thread.start()
    return thread


class DemoHandler(BaseHTTPRequestHandler):
    def finish(self):
        restart_argv = getattr(self, "_restart_argv_after_response", None)
        try:
            super().finish()
        finally:
            if restart_argv:
                _schedule_server_restart(restart_argv)

    def _reply(self, status, body, content_type="text/plain; charset=utf-8"):
        payload = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(payload)

    def _json(self, status, value):
        payload = json.dumps(value, ensure_ascii=False).encode("utf-8")
        self._reply(status, payload, "application/json; charset=utf-8")

    def _same_origin_local_request(self, require_fetch_metadata=False):
        origin_header = self.headers.get("Origin", "")
        host_header = self.headers.get("Host", "")
        try:
            origin = urlsplit(origin_header)
            request_host = urlsplit("//" + host_header)
            host_name = request_host.hostname or ""
            is_loopback = host_name.lower() == "localhost" or ipaddress.ip_address(host_name).is_loopback
            same_origin = (
                origin.scheme == "http"
                and not origin.username
                and not origin.password
                and origin.hostname == request_host.hostname
                and origin.port == request_host.port
                and is_loopback
            )
        except ValueError:
            same_origin = False
        fetch_site = self.headers.get("Sec-Fetch-Site")
        if require_fetch_metadata:
            return same_origin and fetch_site == "same-origin"
        return same_origin and (not fetch_site or fetch_site == "same-origin")

    def do_GET(self):
        routes = {
            "/": ("index.html", "text/html; charset=utf-8"),
            "/index.html": ("index.html", "text/html; charset=utf-8"),
            "/demo.wasm": ("demo.wasm", "application/wasm"),
        }
        if self.path == "/preflight":
            self._reply(405, "Use POST for the read-only preflight.\n")
            return
        if self.path == "/update":
            self._reply(405, "Use POST to update from the fixed origin/main branch.\n")
            return
        if self.path == "/health":
            execution_status = get_execution_status(APP_EXECUTABLE)
            worker_status = get_ipa_worker_status()
            self._json(200, {
                "ok": True,
                "ipa_inspection": worker_status.available,
                "ipa_inspection_reason": worker_status.reason,
                "ipa_execution": execution_status.available,
                "ipa_execution_enabled": execution_enabled(),
                "ipa_execution_reason": execution_status.reason,
                "ipa_execution_scope": "thin dependency-free ARM64 iOS MH_EXECUTE only; static helper in a chroot with unprivileged UID, resource limits, namespaces, no_new_privs, and deny-by-default seccomp",
                "server_instance": SERVER_INSTANCE_ID,
                "server_restart_error": _RESTART_FAILURE,
            })
            return
        route = routes.get(self.path)
        if route is None:
            self._reply(404, "Not found\n")
            return
        filename, content_type = route
        try:
            payload = (ROOT / filename).read_bytes()
        except FileNotFoundError:
            self._reply(500, "demo.wasm is missing; run: python3 build_wasm.py\n")
            return
        self._reply(200, payload, content_type)

    def do_POST(self):
        if self.path == "/preflight":
            self._run_readonly_preflight()
            return
        if self.path == "/update":
            self._update_checkout()
            return
        if self.path == "/analyze":
            self._analyze_upload()
            return
        if self.path == "/launch":
            self._launch_upload()
            return
        if self.path != "/save":
            self._reply(404, "Not found\n")
            return
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self._reply(400, "A valid Content-Length is required.\n")
            return
        if length < 1 or length > MAX_BODY:
            self._reply(413, f"Body must be between 1 and {MAX_BODY} bytes.\n")
            return
        if not self.headers.get("Content-Type", "").lower().startswith("text/plain"):
            self._reply(415, "Use text/plain.\n")
            return
        value = self.rfile.read(length)
        if len(value) != length or re.fullmatch(rb"[0-9]{1,10}", value) is None:
            self._reply(400, "Only a decimal result (up to 10 digits) can be saved.\n")
            return
        data_dir = ROOT / "data"
        data_dir.mkdir(exist_ok=True)
        # The endpoint always writes this one fixed file; request data never affects its path.
        (data_dir / "result.txt").write_bytes(value + b"\n")
        self._reply(201, "Saved to data/result.txt\n")

    def _update_checkout(self):
        if not self._same_origin_local_request(require_fetch_metadata=True):
            self._json(403, {"ok": False, "error": "Updates accept only same-origin requests with Fetch Metadata."})
            return
        content_length = self.headers.get("Content-Length")
        if self.headers.get("Transfer-Encoding") or content_length not in (None, "0"):
            self._json(400, {"ok": False, "error": "The update request must not contain a body or parameters."})
            return

        result = _perform_update()
        if result.get("ok") and result.get("changed"):
            result["server_instance"] = SERVER_INSTANCE_ID
            restart_argv = _server_restart_argv()
            if restart_argv:
                result["restart_scheduled"] = True
                result["message"] += " A server restart was requested; waiting to confirm the updated process."
                self._restart_argv_after_response = restart_argv
            else:
                result["restart_scheduled"] = False
                result["message"] += (
                    " Restart is still required: stop the current server with Ctrl+C, then run "
                    "`cd /root/minis-wasm-demo && env -i PATH=/usr/bin:/bin "
                    "/usr/bin/python3 -I -S server.py`."
                )
        else:
            result["restart_scheduled"] = False
        status = result.pop("status", 500)
        self._json(status, result)

    def _run_readonly_preflight(self):
        if not self._same_origin_local_request():
            self._json(403, {"error": "Preflight accepts only same-origin requests from this local page."})
            return
        if self.headers.get("Transfer-Encoding"):
            self._json(400, {"error": "Preflight does not accept a request body."})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._json(400, {"error": "Preflight does not accept a request body."})
            return
        if length != 0:
            self._json(400, {"error": "Preflight does not accept a request body."})
            return
        self._json(200, get_readonly_preflight_report())

    def _launch_upload(self):
        if not self._same_origin_local_request():
            self._json(403, {"error": "App launch accepts only same-origin requests from this local page."})
            return
        if not NATIVE_LAUNCH_CONFIRMED_ON_MINIS:
            self._json(501, {
                "error": "Native launch is disabled until the sandbox preflight is confirmed on a physical Minis device."
            })
            return
        execution_status = get_execution_status(APP_EXECUTABLE)
        if not execution_status.available:
            self._json(501, {"error": execution_status.reason})
            return
        worker_status = get_ipa_worker_status()
        if not worker_status.available:
            self._json(501, {"error": worker_status.reason})
            return
        if not self.headers.get("Content-Type", "").lower().startswith("application/octet-stream"):
            self._json(415, {"error": "Upload must use application/octet-stream."})
            return
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self._json(400, {"error": "A valid Content-Length is required."})
            return
        if length < 1:
            self._json(400, {"error": "The uploaded file is empty."})
            return
        if length > MAX_IPA_BYTES:
            self._json(413, {"error": f"IPA uploads are limited to {MAX_IPA_BYTES // (1024 * 1024)} MiB."})
            return

        supplied_name = unquote(self.headers.get("X-IPA-Filename", "upload.ipa"))
        display_name = PurePosixPath(supplied_name.replace("\\", "/")).name or "upload.ipa"
        temporary_path = None
        try:
            upload_deadline = time.monotonic() + UPLOAD_TIMEOUT_SECONDS
            with tempfile.NamedTemporaryFile(prefix="open-minis-launch-", suffix=".ipa", delete=False) as upload:
                temporary_path = Path(upload.name)
                remaining = length
                while remaining:
                    time_left = upload_deadline - time.monotonic()
                    if time_left <= 0:
                        raise TimeoutError("IPA upload exceeded the 60-second time limit.")
                    self.connection.settimeout(time_left)
                    block = self.rfile.read(min(UPLOAD_CHUNK_BYTES, remaining))
                    if not block:
                        raise AppExecutionError("Upload ended before the declared file size was received.")
                    upload.write(block)
                    remaining -= len(block)
            result = run_ipa(temporary_path, display_filename=display_name, worker_status=worker_status)
            self._json(200, result)
        except AppExecutionUnavailable as exc:
            self._json(501, {"error": str(exc)})
        except AppExecutionError as exc:
            self._json(422, {"error": str(exc)})
        except TimeoutError as exc:
            self._json(408, {"error": str(exc)})
        except (OSError, ValueError) as exc:
            self._json(500, {"error": f"Could not launch the uploaded IPA: {exc}"})
        finally:
            if temporary_path is not None:
                try:
                    temporary_path.unlink(missing_ok=True)
                except OSError:
                    pass

    def _analyze_upload(self):
        worker_status = get_ipa_worker_status()
        if not worker_status.available:
            self._json(503, {"error": worker_status.reason})
            return
        if not self.headers.get("Content-Type", "").lower().startswith("application/octet-stream"):
            self._json(415, {"error": "Upload must use application/octet-stream."})
            return
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self._json(400, {"error": "A valid Content-Length is required."})
            return
        if length < 1:
            self._json(400, {"error": "The uploaded file is empty."})
            return
        if length > MAX_IPA_BYTES:
            self._json(413, {"error": f"IPA uploads are limited to {MAX_IPA_BYTES // (1024 * 1024)} MiB."})
            return

        supplied_name = unquote(self.headers.get("X-IPA-Filename", "upload.ipa"))
        display_name = PurePosixPath(supplied_name.replace("\\", "/")).name or "upload.ipa"
        temporary_path = None
        try:
            upload_deadline = time.monotonic() + UPLOAD_TIMEOUT_SECONDS
            with tempfile.NamedTemporaryFile(prefix="open-minis-", suffix=".ipa", delete=False) as upload:
                temporary_path = Path(upload.name)
                remaining = length
                while remaining:
                    time_left = upload_deadline - time.monotonic()
                    if time_left <= 0:
                        raise TimeoutError("IPA upload exceeded the 60-second time limit.")
                    self.connection.settimeout(time_left)
                    block = self.rfile.read(min(UPLOAD_CHUNK_BYTES, remaining))
                    if not block:
                        raise IPAWorkerError("Upload ended before the declared file size was received.")
                    upload.write(block)
                    remaining -= len(block)
            report = analyze_ipa_in_worker(
                temporary_path,
                display_filename=display_name,
                worker_status=worker_status,
            )
            self._json(200, report)
        except IPAWorkerUnavailable as exc:
            self._json(503, {"error": str(exc)})
        except IPAWorkerError as exc:
            self._json(422, {"error": str(exc)})
        except TimeoutError as exc:
            self._json(408, {"error": str(exc)})
        except (OSError, ValueError) as exc:
            self._json(500, {"error": f"Could not inspect the uploaded file: {exc}"})
        finally:
            if temporary_path is not None:
                try:
                    temporary_path.unlink(missing_ok=True)
                except OSError:
                    pass

    def log_message(self, format_string, *args):
        print("%s - %s" % (self.address_string(), format_string % args))


if __name__ == "__main__":
    if os.geteuid() == 0 and not root_supervisor_preflight_ready():
        raise SystemExit("Refusing to run the root supervisor: use an isolated root-owned Python installation and project tree.")
    print(f"Serving on http://{HOST}:{PORT}/ (Ctrl+C to stop)")
    print(f"IPA inspection accepts local uploads up to {MAX_IPA_BYTES // (1024 * 1024)} MiB.")
    print(f"Native execution status: {get_execution_status(APP_EXECUTABLE).reason}")
    HTTPServer((HOST, PORT), DemoHandler).serve_forever()
