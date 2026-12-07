"""OAST: an out-of-band beacon for blind injection classes.

A payload that cannot write a file or print output can still prove impact by
making the target call home. This starts a loopback HTTP listener, hands out a
per-trial URL containing the evidence marker, and records every hit.

Scope note: beacons require the target sandbox to keep host networking
(`WRAITH_NO_UNSHARE` is not set and `net=True`). That is an explicit opt-in
(`--oast`), never the default, and every hit is logged with the marker.
"""

from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


@dataclass
class Hit:
    t: float
    path: str
    query: str
    method: str
    headers: dict
    body: str

    def to_dict(self) -> dict:
        return {"t": self.t, "path": self.path, "query": self.query,
                "method": self.method, "headers": self.headers, "body": self.body[:500]}


@dataclass
class Beacon:
    hits: list[Hit] = field(default_factory=list)

    def add(self, hit: Hit) -> None:
        self.hits.append(hit)

    def for_marker(self, marker: str) -> list[Hit]:
        return [h for h in self.hits if marker in h.path or marker in h.query or marker in h.body]

    def summary(self) -> dict:
        return {"hits": len(self.hits), "markers": sorted({h.path.strip("/").split("/")[0]
                                                           for h in self.hits})[:20]}


class BeaconServer:
    """Loopback HTTP beacon; the URL embeds the trial marker."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0, beacon: Beacon | None = None):
        self.beacon = beacon or Beacon()
        outer = self.beacon

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):  # noqa: D401 - silence stderr
                return

            def _record(self, method: str) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
                path, _, query = self.path.partition("?")
                outer.add(Hit(time.time(), path, query, method,
                              {k: v for k, v in self.headers.items()}, body))
                payload = json.dumps({"ok": True}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def do_GET(self):
                self._record("GET")

            def do_POST(self):
                self._record("POST")

            def do_HEAD(self):
                self._record("HEAD")

        self.httpd = ThreadingHTTPServer((host, port), Handler)
        self.host, self.port = self.httpd.server_address[:2]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    # ------------------------------------------------------------ lifecycle
    def start(self) -> "BeaconServer":
        self.thread.start()
        return self

    def stop(self) -> None:
        try:
            self.httpd.shutdown()
        except Exception:  # noqa: BLE001
            pass

    @property
    def base(self) -> str:
        return f"http://{self.host}:{self.port}"

    def url_for(self, marker: str) -> str:
        return f"{self.base}/oast/{marker}"

    def hits_for(self, marker: str) -> list[Hit]:
        return self.beacon.for_marker(marker)
