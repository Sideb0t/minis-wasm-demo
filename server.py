#!/usr/bin/env python3
"""Local Open Minis server: WASM smoke test, IPA inspector, and constrained Mach-O runner."""
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path, PurePosixPath
import ipaddress
import json
import os
import platform
import re
import tempfile
from urllib.parse import unquote, urlsplit

from app_runner import APP_EXECUTABLE, AppExecutionError, AppExecutionUnavailable, run_ipa
from ipa_analyzer import AnalysisError, MAX_IPA_BYTES, analyze_ipa

HOST = "127.0.0.1"
PORT = 8080
ROOT = Path(__file__).resolve().parent
MAX_BODY = 32
UPLOAD_CHUNK_BYTES = 64 * 1024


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

    def do_GET(self):
        routes = {
            "/": ("index.html", "text/html; charset=utf-8"),
            "/index.html": ("index.html", "text/html; charset=utf-8"),
            "/demo.wasm": ("demo.wasm", "application/wasm"),
        }
        if self.path == "/health":
            can_execute = (
                platform.machine().lower() in ("aarch64", "arm64")
                and APP_EXECUTABLE.is_file()
                and os.access(APP_EXECUTABLE, os.X_OK)
            )
            self._json(200, {
                "ok": True,
                "ipa_inspection": True,
                "ipa_execution": can_execute,
                "ipa_execution_scope": "thin dependency-free ARM64 iOS MH_EXECUTE only; no Darwin or UIKit",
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

    def _launch_upload(self):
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
        if not same_origin or (fetch_site and fetch_site != "same-origin"):
            self._json(403, {"error": "App launch accepts only same-origin requests from this local page."})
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
            with tempfile.NamedTemporaryFile(prefix="open-minis-launch-", suffix=".ipa", delete=False) as upload:
                temporary_path = Path(upload.name)
                remaining = length
                while remaining:
                    block = self.rfile.read(min(UPLOAD_CHUNK_BYTES, remaining))
                    if not block:
                        raise AppExecutionError("Upload ended before the declared file size was received.")
                    upload.write(block)
                    remaining -= len(block)
            result = run_ipa(temporary_path, display_filename=display_name)
            self._json(200, result)
        except AppExecutionUnavailable as exc:
            self._json(501, {"error": str(exc)})
        except AppExecutionError as exc:
            self._json(422, {"error": str(exc)})
        except (OSError, ValueError) as exc:
            self._json(500, {"error": f"Could not launch the uploaded IPA: {exc}"})
        finally:
            if temporary_path is not None:
                try:
                    temporary_path.unlink(missing_ok=True)
                except OSError:
                    pass

    def _analyze_upload(self):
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
            with tempfile.NamedTemporaryFile(prefix="open-minis-", suffix=".ipa", delete=False) as upload:
                temporary_path = Path(upload.name)
                remaining = length
                while remaining:
                    block = self.rfile.read(min(UPLOAD_CHUNK_BYTES, remaining))
                    if not block:
                        raise AnalysisError("Upload ended before the declared file size was received.")
                    upload.write(block)
                    remaining -= len(block)
            report = analyze_ipa(temporary_path, display_filename=display_name)
            self._json(200, report)
        except AnalysisError as exc:
            self._json(422, {"error": str(exc)})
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
    print(f"Serving on http://{HOST}:{PORT}/ (Ctrl+C to stop)")
    print(f"IPA inspection and constrained launch accept local uploads up to {MAX_IPA_BYTES // (1024 * 1024)} MiB.")
    print("Launch supports only dependency-free iOS ARM64 executables on Linux/AArch64; app code is not sandboxed.")
    HTTPServer((HOST, PORT), DemoHandler).serve_forever()
