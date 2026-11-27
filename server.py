#!/usr/bin/env python3
"""Local server for the Open Minis WebAssembly smoke test."""
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import re

HOST = "127.0.0.1"
PORT = 8080
ROOT = Path(__file__).resolve().parent
MAX_BODY = 32


class DemoHandler(BaseHTTPRequestHandler):
    def _reply(self, status, body, content_type="text/plain; charset=utf-8"):
        payload = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        routes = {
            "/": ("index.html", "text/html; charset=utf-8"),
            "/index.html": ("index.html", "text/html; charset=utf-8"),
            "/demo.wasm": ("demo.wasm", "application/wasm"),
        }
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

    def log_message(self, format_string, *args):
        print("%s - %s" % (self.address_string(), format_string % args))


if __name__ == "__main__":
    print(f"Serving on http://{HOST}:{PORT}/ (Ctrl+C to stop)")
    HTTPServer((HOST, PORT), DemoHandler).serve_forever()
