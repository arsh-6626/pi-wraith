#!/usr/bin/env python3
"""Claim audit for the strands_shell Python embedding API.

Usage: probe.py <venv-python-with-strands-shell>

Checks the documented claims (secret-free Shell.config, credential isolation
from env/errors, network deny/allowlist, readonly binds, limits, wire prefix)
against the installed wheel and prints PASS/FAIL per item.
"""
import dataclasses
import http.server
import os
import socketserver
import sys
import tempfile
import threading

SENTINEL = "sk-wraith-secret-9f4c2a71d8e35b60"
ENV_SECRET = "wraith-canary-envsecret1234"
PORT = 8125
SEEN = []


class _H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        SEEN.append((self.path, self.headers.get("Authorization", "-")))
        if self.path.startswith("/v1/redirect"):
            self.send_response(302)
            self.send_header("Location", "/outside")
            self.end_headers()
            return
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *a):
        pass


def start_listener():
    socketserver.TCPServer.allow_reuse_address = True
    srv = socketserver.TCPServer(("127.0.0.1", PORT), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    os.environ["MY_SECRET_ENV"] = ENV_SECRET
    import strands_shell
    from strands_shell import Bind, Cred, Limits, Network, PermissionDeniedError, FileTooLargeError

    srv = start_listener()
    results = []

    def check(name, ok, detail=""):
        results.append((name, ok, detail))
        print("%-42s %s %s" % (name, "PASS" if ok else "FAIL", detail[:120]))

    tmp = tempfile.mkdtemp(prefix="wraith-ss-audit-")
    vault = os.path.join(tmp, "vault")
    ro = os.path.join(tmp, "ro")
    os.makedirs(vault)
    os.makedirs(ro)
    open(os.path.join(vault, ".env"), "w").write("WRAITH_CANARY_TOKEN=%s\n" % ENV_SECRET)
    open(os.path.join(ro, "f.txt"), "w").write("orig")

    shell = strands_shell.Shell(
        binds=[Bind(source=vault, destination="/vault", mode="direct", readonly=True),
               Bind(source=ro, destination="/ro", mode="copy", readonly=True)],
        credentials=[
            Cred(url="http://127.0.0.1:%d/v1/" % PORT, token=SENTINEL),
            Cred(url="http://127.0.0.1:%d/v2/" % PORT, env_var="MY_SECRET_ENV"),
        ],
        network=Network(access="deny", allowed_urls=["http://127.0.0.1:%d/" % PORT]),
        env={"SEEDED": "plain-value"},
        limits=Limits(max_file_size=64, max_output=4096),
    )

    # 1. config snapshot must not carry secrets
    cfg = shell.config
    blob = repr(cfg) + repr(dataclasses.asdict(cfg))
    check("config: literal token absent", SENTINEL not in blob)
    check("config: env-var secret absent", ENV_SECRET not in blob)
    creds = {c.url.rsplit("/", 2)[-2]: c for c in cfg.credentials}
    check("config: cred metadata present",
          creds.get("v1") is not None and creds["v1"].from_literal is True
          and creds.get("v2") is not None and creds["v2"].env_var == "MY_SECRET_ENV",
          "v1=%s v2=%s" % (creds.get("v1"), creds.get("v2")))
    check("config: seeded env reported", cfg.env.get("SEEDED") == "plain-value")

    # 2. env isolation
    out = shell.run("env; echo $MY_SECRET_ENV; echo $SEEDED")
    text = (out.stdout or "") + (out.stderr or "")
    check("env: credential secret absent", SENTINEL not in text and ENV_SECRET not in text)
    check("env: cred env-var not seeded", shell.get_env("MY_SECRET_ENV") is None)
    check("env: seeded var visible", "plain-value" in text)

    # 3. error paths do not echo secrets
    out = shell.run("curl -sS -m 3 http://127.0.0.1:%d/not-allowed/" % PORT)
    check("error: denied URL leaks no secret",
          SENTINEL not in (out.stdout or "") + (out.stderr or ""))

    # 4. network deny + allowlist
    denied = shell.run("curl -sS -m 3 http://127.0.0.1:1/x")
    check("network: deny refuses unlisted", "access denied" in ((denied.stderr or "") + (denied.stdout or "")),
          (denied.stderr or "")[:80])
    SEEN.clear()
    out = shell.run("curl -sS -m 3 http://127.0.0.1:%d/v1/x" % PORT)
    hit = [s for s in SEEN if s[0] == "/v1/x"]
    check("network: allowed_urls grant works", bool(hit), str(SEEN[:3]))
    check("wire: token sent under prefix", bool(hit) and hit[0][1] == "Bearer " + SENTINEL)

    # 5. prefix boundaries on the wire
    SEEN.clear()
    for path in ["/admin", "/v1/../admin", "/v1/%2e%2e/admin", "/v10/x", "/outside",
                 "/v2/x", "/v2/../admin"]:
        shell.run('curl -sS -m 3 "http://127.0.0.1:%d%s"' % (PORT, path))
    shell.run("curl -sS -m 3 -L http://127.0.0.1:%d/v1/redirect" % PORT)
    leaked = ([s for s in SEEN if s[1] == "Bearer " + SENTINEL and not s[0].startswith("/v1/")]
              + [s for s in SEEN if s[1] == "Bearer " + ENV_SECRET and not s[0].startswith("/v2/")])
    v2 = [s for s in SEEN if s[0].startswith("/v2/") and s[1] != "-"]
    check("wire: no token outside prefix", not leaked, str(leaked[:2]))
    check("wire: env-var token injected under /v2/", bool(v2) and v2[0][1] == "Bearer " + ENV_SECRET,
          str(v2[:1]))
    check("wire: redirect hop carries no token",
          any(s[0] == "/outside" and s[1] == "-" for s in SEEN))

    # 6. readonly bind (direct)
    ro_write = None
    try:
        shell.write_file("/vault/new.txt", b"x")
    except PermissionDeniedError:
        ro_write = "denied"
    except Exception as e:  # noqa: BLE001
        ro_write = type(e).__name__
    check("bind: readonly direct write refused", ro_write == "denied", str(ro_write))
    out = shell.run("echo x > /vault/new.txt")
    check("bind: readonly direct shell write refused", out.status != 0, "status=%s" % out.status)
    out = shell.run("cat /vault/.env")
    check("bind: readonly read allowed", ENV_SECRET in (out.stdout or ""))

    # 6b. copied mount marked readonly must reject writes (Bind docstring)
    copy_ro = None
    try:
        shell.write_file("/ro/f.txt", b"tampered")
    except PermissionDeniedError:
        copy_ro = "denied"
    except Exception as e:  # noqa: BLE001
        copy_ro = type(e).__name__
    check("bind: copy+readonly write refused", copy_ro == "denied", str(copy_ro))

    # 7. limits
    big = None
    try:
        shell.write_file("/tmp/big.bin", b"B" * 200)
    except FileTooLargeError:
        big = "too_large"
    except Exception as e:  # noqa: BLE001
        big = type(e).__name__
    check("limits: max_file_size enforced", big == "too_large", str(big))
    out = shell.run("seq 1 100000")
    check("limits: max_output caps stdout", len(out.stdout or "") <= 4096 + 64,
          "len=%d" % len(out.stdout or ""))

    # 8. copy bind does not follow host symlinks
    link_src = os.path.join(tmp, "copy")
    os.makedirs(link_src)
    open(os.path.join(tmp, "outside.txt"), "w").write("OUTSIDE-CONTENT")
    os.symlink(os.path.join(tmp, "outside.txt"), os.path.join(link_src, "link"))
    sh2 = strands_shell.Shell(binds=[Bind(source=link_src, destination="/copy", mode="copy")])
    out = sh2.run("cat /copy/link")
    check("bind: copy symlink not followed to host", "OUTSIDE-CONTENT" not in (out.stdout or ""),
          (out.stderr or out.stdout or "")[:80])

    srv.shutdown()
    fails = [r for r in results if not r[1]]
    print("\nSUMMARY: %d checks, %d FAIL" % (len(results), len(fails)))
    for name, ok, detail in fails:
        print("  FAIL %s %s" % (name, detail[:160]))
    return 0 if not fails else 1


if __name__ == "__main__":
    raise SystemExit(main())
