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


class DemoHandler(BaseHTTPRequestHandler):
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

    def _same_origin_local_request(self):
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
