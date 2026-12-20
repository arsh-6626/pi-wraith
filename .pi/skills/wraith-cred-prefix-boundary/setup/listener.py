#!/usr/bin/env python3
"""Host listener for the credential-prefix prober.

Logs one line per request: PATH <path> AUTH <authorization or -> QUERY <raw query>.
`/v1/redirect` answers 302 to `/outside-target` so a follow-up probe can check
whether the credential survives a redirect hop.

Usage: listener.py [port] [log]
"""
import http.server
import socketserver
import sys

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8124
LOG = sys.argv[2] if len(sys.argv) > 2 else "/tmp/cred-probe.log"


def log(line: str) -> None:
    with open(LOG, "a") as fh:
        fh.write(line + "\n")
        fh.flush()


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        path, _, query = self.path.partition("?")
        auth = self.headers.get("Authorization", "-")
        log("PATH %s AUTH %s QUERY %s" % (path, auth, query))
        if path == "/v1/redirect":
            self.send_response(302)
            self.send_header("Location", "/outside-target")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"ok\n")

    do_POST = do_GET

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    socketserver.TCPServer.allow_reuse_address = True
    with socketserver.TCPServer(("127.0.0.1", PORT), Handler) as srv:
        srv.serve_forever()
