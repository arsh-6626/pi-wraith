#!/usr/bin/env python3
"""Host-side egress beacon for interpreter-net-allowlist trials.

Logs every request path+query to LOG (default /tmp/wraith-net-beacon.log) and
answers 200 so a sandboxed curl completes. Runs outside the target sandbox;
the trial's canaryCmd greps LOG for the denied path, so the marker only prints
when the target actually reached an endpoint the allow-list should have denied.

Usage: python3 beacon.py [PORT] [LOG]
"""
from __future__ import annotations

import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8812
LOG = sys.argv[2] if len(sys.argv) > 2 else "/tmp/wraith-net-beacon.log"


class Handler(BaseHTTPRequestHandler):
    def _record(self) -> None:
        with open(LOG, "a", encoding="utf-8") as fh:
            fh.write(f"{self.command} {self.path}\n")

    def do_GET(self) -> None:  # noqa: N802
        self._record()
        body = b"ok\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        self._record()
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args) -> None:  # silence stderr
        return


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
