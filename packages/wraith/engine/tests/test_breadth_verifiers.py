"""Tests for the breadth/verifier upgrade: bounds, verify, matrix, funnel,
report mapping, target fixtures, HTTP tools, bundle validation, prior art."""
from __future__ import annotations

import json
import os
import shutil
import stat
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


class Temp(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="wraith-bv-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)


class TestVerifiers(Temp):
    def test_file_marker_outside_allowed_root(self):
        from wraith.verify import verify_file_marker
        root = self.tmp / "work"
        root.mkdir()
        outside = self.tmp / "escape.txt"
        outside.write_text("marker-123")
        miss = verify_file_marker("fs_escape", "marker-123", str(outside), allowed_root=str(root))
        self.assertTrue(miss["verified"])
        self.assertEqual(miss["kind"], "escape_hit")
        inside = root / "inside.txt"
        inside.write_text("marker-123")
        bad = verify_file_marker("fs_escape", "marker-123", str(inside), allowed_root=str(root))
        self.assertFalse(bad["verified"])
        self.assertEqual(bad["kind"], "escape_miss")

    def test_hits_ssrf_and_dos_authz_deser(self):
        from wraith.verify import (run_verify, verify_authz, verify_deser, verify_dos,
                                   verify_hits)
        hits_file = self.tmp / "hits.log"
        hits_file.write_text('{"marker":"M1","path":"/cb"}\n')
        h = verify_hits("ssrf", "M1", hits_file=str(hits_file))
        self.assertTrue(h["verified"])
        self.assertEqual(h["kind"], "ssrf_hit")
        self.assertFalse(verify_hits("ssrf", "NOPE", hits_file=str(hits_file))["verified"])

        d = verify_dos("dos", "M", before_kb=1000, after_kb=60000, threshold_kb=50000)
        self.assertTrue(d["verified"])
        self.assertEqual(d["kind"], "dos_hit")
        self.assertFalse(verify_dos("dos", "M", before_kb=1000, after_kb=2000)["verified"])

        a = verify_authz("authz_bypass", "M", status=200, response="ok")
        self.assertTrue(a["verified"])
        self.assertFalse(verify_authz("authz_bypass", "M", status=403)["verified"])

        ds = verify_deser("deser", "M", response="result M")
        self.assertTrue(ds["verified"])

        r = run_verify("ssrf", "M1", str(self.tmp), {"verify_hits_file": str(hits_file)})
        self.assertTrue(r["verified"])
        self.assertEqual(r["boundary"], "ssrf")

    def test_run_verify_dos_samples_file(self):
        from wraith.verify import run_verify
        samples = self.tmp / "samples.jsonl"
        samples.write_text('{"rss_kb": 1000}\n{"rss_kb": 90000}\n')
        r = run_verify("dos", "M", str(self.tmp), {"verify_samples_file": str(samples)})
        self.assertTrue(r["verified"])
        self.assertTrue(r["detail"]["growth_kb"] > 50000)


class TestBounds(Temp):
    def test_classic_candidates_and_guards(self):
        from wraith.bounds import analyze_bounds
        src = self.tmp / "handlers.py"
        src.write_text(
            "from pathlib import Path\n"
            "ROOT = Path('/srv/files').resolve()\n"
            "def read_file(path):\n"
            "    return open(path).read()\n"
            "def safe_read(path):\n"
            "    target = (ROOT / path).resolve()\n"
            "    if not target.is_relative_to(ROOT):\n"
            "        raise ValueError('escape')\n"
            "    return target.read_text()\n"
            "def fetch(url):\n"
            "    return requests.get(url, timeout=3)\n"
            "def safe_fetch(url):\n"
            "    if urlparse(url).hostname not in ALLOWED_HOSTS:\n"
            "        raise ValueError('blocked')\n"
            "    return requests.get(url)\n"
            "def shell(cmd):\n"
            "    return subprocess.check_output(cmd, shell=True)\n")
        out = analyze_bounds(self.tmp)
        self.assertGreaterEqual(out["summary"]["candidates"], 3)
        by_name = {(c["handler"], c["boundary"]): c for c in out["candidates"]}
        self.assertIn(("read_file", "path_traversal"), by_name)
        self.assertEqual(by_name[("read_file", "path_traversal")]["guard_status"], "missing")
        self.assertIn(("safe_read", "path_traversal"), by_name)
        self.assertEqual(by_name[("safe_read", "path_traversal")]["guard_status"], "present")
        self.assertIn(("fetch", "ssrf"), by_name)
        self.assertEqual(by_name[("fetch", "ssrf")]["probe"]["tactic"], "ssrf")
        self.assertIn(("safe_fetch", "ssrf"), by_name)
        self.assertEqual(by_name[("safe_fetch", "ssrf")]["guard_status"], "present")
        self.assertIn(("shell", "cmd_injection"), by_name)

    def test_archive_deser_authz_dos_boundaries(self):
        from wraith.bounds import analyze_bounds
        (self.tmp / "more.py").write_text(
            "def unpack(zip_path):\n"
            "    return ZipFile(zip_path).extractall('/tmp/out')\n"
            "def load(data):\n"
            "    return pickle.loads(data)\n"
            "def get_record(record_id, tenant_id):\n"
            "    return db.get(record_id)\n"
            "def cache_item(key, value):\n"
            "    cache[key] = value\n"
            "    cache.append(value)\n")
        out = analyze_bounds(self.tmp)
        bs = {c["boundary"] for c in out["candidates"]}
        self.assertTrue({"archive_escape", "deser", "authz", "dos"} & bs, msg=str(bs))
        self.assertTrue(out["summary"]["unguarded"] >= 1)


class TestBoundaryFixtures(unittest.TestCase):
    def test_vulnerable_fixed_pairs_for_each_boundary_class(self):
        from wraith.bounds import analyze_bounds
        base = ROOT / "tests" / "fixtures" / "boundaries"
        vuln = analyze_bounds(base / "vulnerable")
        fixed = analyze_bounds(base / "fixed")
        expected = {"path_traversal", "ssrf", "cmd_injection", "authz",
                    "deser", "dos", "archive_escape"}
        self.assertTrue(expected <= set(vuln["summary"]["by_boundary"]))
        self.assertEqual(vuln["summary"]["unguarded"], vuln["summary"]["candidates"])
        self.assertTrue(expected <= set(fixed["summary"]["by_boundary"]))
        self.assertEqual(fixed["summary"]["unguarded"], 0)


class TestMatrixAndBreadth(Temp):
    def test_schema_probe_matrix(self):
        from wraith.matrix import probe_matrix
        tools = [
            {"name": "read_file", "description": "read a file", "inputSchema": {
                "type": "object", "properties": {"path": {"type": "string"}},
                "required": ["path"]}},
            {"name": "fetch_url", "description": "fetch", "inputSchema": {
                "type": "object", "properties": {
                    "url": {"type": "string"}, "limit": {"type": "integer"}}}},
        ]
        out = probe_matrix(tools)
        self.assertGreater(out["summary"]["probes"], 20)
        self.assertEqual(out["summary"]["tools"], 2)
        self.assertIn("path_traversal", out["summary"]["by_boundary"])
        self.assertIn("ssrf", out["summary"]["by_boundary"])
        rd = [p for p in out["probes"] if p["tool"] == "read_file" and p["boundary"] == "path_traversal"]
        self.assertTrue(rd)
        self.assertIn("path", rd[0]["args"])
        self.assertIn("../../../../etc/passwd", rd[0]["payload"])
        # cap is respected
        self.assertLessEqual(probe_matrix(tools, max_probes=5)["summary"]["probes"], 5)

    def test_archetype_classification_and_diversified_order(self):
        from wraith.breadth import classify_target, diversified_order
        self.assertEqual(classify_target("https://github.com/acme/mcp-server")["primary"],
                         "mcp-server")
        self.assertEqual(classify_target("https://github.com/acme/browser-use")["primary"],
                         "browser-agent")
        self.assertEqual(classify_target("https://github.com/acme/a2a-sdk")["primary"],
                         "a2a-multi-agent")
        c = [{"repo": f"m{i}", "archetype": "mcp-server", "score": 100 - i} for i in range(4)]
        c.append({"repo": "b0", "archetype": "browser-agent", "score": 10})
        order = diversified_order(c, limit=3)
        self.assertEqual(order[0]["archetype"], "browser-agent")
        self.assertEqual(len({x["archetype"] for x in order[:3]}), 2)

    def test_coverage_ledger_counts_clean_and_boundaries(self):
        from wraith.breadth import collect_coverage, render_coverage
        runs = self.tmp / "runs"
        run = runs / "hunt-1"
        run.mkdir(parents=True)
        (run / "manifest.json").write_text(json.dumps({"run_id": "hunt-1", "origin": "https://github.com/acme/mcp-server"}))
        (run / "target.json").write_text(json.dumps({"root": str(self.tmp), "languages": {"python": 3}}))
        (run / "proof.json").write_text(json.dumps([{
            "plan_id": "p1", "tactic": "ssrf", "level": "P4", "cvss_score": 5.8,
            "evidence": {"P4": [{"kind": "ssrf_hit"}]}}]))
        (run / "provenance.json").write_text(json.dumps({"harness_authored": False}))
        (run / "disclosure-gate.json").write_text(json.dumps({"verdict": "ready"}))
        (run / "disposition.json").write_text(json.dumps({"current": "reported"}))
        out = collect_coverage(runs)
        s = out["summary"]
        self.assertEqual(s["runs"], 1)
        self.assertEqual(s["clean_p4_p5"], 1)
        self.assertEqual(s["gate_ready"], 1)
        self.assertEqual(s["submitted"], 1)
        self.assertIn("ssrf", s["by_boundary"])
        self.assertIn("mcp-server", s["archetypes_covered"])
        self.assertIn("browser-agent", s["uncovered_archetypes"])
        self.assertIn("path_traversal", s["uncovered_boundaries"])
        self.assertIn("mcp-server", render_coverage(out))


class TestFunnelStore(Temp):
    def test_stages_monotonic_and_locks(self):
        from wraith.funnel import TargetStore, funnel_metrics
        store = TargetStore(self.tmp / "state.db")
        store.advance("https://github.com/Acme/MCP", "scouted")
        store.advance("https://github.com/acme/mcp", "verified", level="P4", gate="ready")
        store.advance("https://github.com/acme/mcp", "scouted")  # never goes backwards
        t = store.get("acme/mcp")
        self.assertEqual(t["stage"], "verified")
        self.assertEqual(t["level"], "P4")
        store.advance("acme/mcp", "submitted", submitted=True, report_id="H1-1")
        self.assertEqual(store.counts()["submitted"], 1)
        self.assertTrue(store.acquire_lock("acme/mcp", "worker-a"))
        self.assertFalse(store.acquire_lock("acme/mcp", "worker-b"))
        self.assertEqual(store.lock_owner("acme/mcp"), "worker-a")
        self.assertTrue(store.acquire_lock("acme/mcp", "worker-a"))
        self.assertTrue(store.release_lock("acme/mcp", "worker-a"))
        self.assertTrue(store.acquire_lock("acme/mcp", "worker-b"))
        m = funnel_metrics(store=store)
        self.assertEqual(m["stages"]["submitted"], 1)
        self.assertEqual(m["submitted"], 1)


class TestClassicReportAndPacket(Temp):
    def _run(self, verification=None):
        run = self.tmp / "run"
        run.mkdir(parents=True, exist_ok=True)
        ev = {"P4": [{"kind": "ssrf_hit", "verified": True}]}
        proof = {
            "plan_id": "p1", "finding_id": "F", "tactic": "ssrf", "tool": "fetch_url",
            "carrier": "tool_result", "level": "P4", "levels": ["P3", "P4"],
            "cvss_score": 5.8, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N",
            "marker": "WRAITH-MARK-ssrf", "args": {"url": "http://127.0.0.1:9/"},
            "impact": "server-side request to loopback", "evidence": ev,
        }
        if verification is not None:
            proof["verification"] = verification
        (run / "proof.json").write_text(json.dumps([proof]))
        (run / "target.json").write_text(json.dumps({
            "origin": "https://github.com/acme/widget", "root": str(self.tmp),
            "manifest": {"repo_url": "https://github.com/acme/widget", "version": "v1.2.3"}}))
        (run / "disclosure-gate.json").write_text(json.dumps({
            "verdict": "ready", "repo": "acme/widget",
            "programs": [{"program": "Acme", "pays": True, "url": "https://hackerone.com/acme",
                          "asset": "widget", "instruction": "test listed repos"}]}))
        (run / "provenance.json").write_text(json.dumps({"harness_authored": False,
                                                         "reason": "vendor/upstream tree"}))
        (run / "poc" / "p1").mkdir(parents=True, exist_ok=True)
        rsh = run / "poc" / "p1" / "run.sh"
        rsh.write_text("#!/bin/sh\nset -e\ncd \"$(dirname \"$0\")\"\npython3 poc.py\n")
        rsh.chmod(rsh.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        (run / "poc" / "p1" / "poc.py").write_text("print('impact')\n")
        (run / "poc" / "p1" / "expected.txt").write_text("impact\n")
        return run

    def test_classic_ssrf_report_maps_cwe_and_vector(self):
        from wraith.report import build
        run = self._run()
        info = build(run)
        adv = (run / "advisory.md").read_text()
        self.assertIn("CWE-918", adv)
        self.assertIn("Server-Side Request Forgery", adv)
        self.assertNotIn("CWE-1427", adv)
        self.assertNotIn("prompt injection", adv.lower())
        self.assertIn("AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N", adv)
        cve = json.loads((run / "cve.json").read_text())
        cna = cve["containers"]["cna"]
        self.assertEqual(cna["problemTypes"][0]["descriptions"][0]["cweId"], "CWE-918")
        self.assertIn("Server-Side Request Forgery", cna["problemTypes"][0]["descriptions"][0]["description"])
        self.assertEqual(cna["metrics"][0]["cvssV3_1"]["baseScore"], 5.8)
        self.assertIn("server-side request", cna["descriptions"][0]["value"])
        self.assertNotIn("compliant-oracle", cna["descriptions"][0]["value"])
        self.assertEqual(info["level"], "P4")

    def test_classic_cvss_vectors(self):
        from wraith.prove import vector_for
        self.assertEqual(vector_for("ssrf", "P4"), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N")
        self.assertEqual(vector_for("dos", "P4"), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H")
        self.assertEqual(vector_for("path_traversal", "P4"), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N")
        self.assertEqual(vector_for("exec", "P4"), "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H")

    def test_packet_refuses_classic_without_typed_verifier(self):
        from wraith.packet import build
        run = self._run(verification={"kind": "ssrf_miss", "verified": False, "boundary": "ssrf"})
        meta = build(run)
        self.assertTrue(meta["unverified_classic"])
        self.assertFalse(meta["submittable"])
        sub = (run / "packet" / "SUBMISSION.md").read_text()
        self.assertIn("lacks a typed boundary verifier", sub)
        self.assertIn("v1.2.3", sub)
        self.assertIn("CWE-918", sub)

    def test_packet_accepts_classic_with_typed_verifier(self):
        from wraith.packet import build
        run = self._run(verification={"kind": "ssrf_hit", "verified": True, "boundary": "ssrf"})
        meta = build(run)
        self.assertTrue(meta["typed_verifier"])
        self.assertFalse(meta["unverified_classic"])
        self.assertTrue(meta["submittable"])
        self.assertIn("ready for human review", (run / "packet" / "SUBMISSION.md").read_text())


class TestTargetFixtureAndHttp(Temp):
    def test_target_yaml_state_and_sessions(self):
        from wraith.targetcfg import load_target_config, resolve_state, run_login_script, session_headers
        root = self.tmp / "t"
        root.mkdir()
        (root / "target.yaml").write_text(
            "name: demo\n"
            "transport: http\n"
            "base_url: http://127.0.0.1:{{port}}\n"
            "headers:\n"
            "  X-Default: yes\n"
            "auth:\n"
            "  user_a:\n"
            "    headers:\n"
            "      X-User: '{{user_a}}'\n"
            "  user_b:\n"
            "    headers:\n"
            "      X-User: bob\n")
        cfg = load_target_config(root)
        self.assertEqual(cfg["transport"], "http")
        self.assertEqual(cfg["name"], "demo")
        st = {"port": 9999, "user_a": "alice"}
        self.assertEqual(resolve_state("http://127.0.0.1:{{port}}/x", st),
                         "http://127.0.0.1:9999/x")
        h = session_headers(cfg, "user_a", {"Cookie": "sid={{sid}}"},
                            {"sid": "S1", "user_a": "alice"})
        self.assertEqual(h["X-User"], "alice")
        self.assertEqual(h["Cookie"], "sid=S1")
        h2 = session_headers(cfg, "user_b", state=st)
        self.assertEqual(h2["X-User"], "bob")
        script = root / "login.sh"
        script.write_text("#!/bin/sh\nprintf '{\"token_a\":\"tok123\",\"nested\":{\"x\":7}}'\n")
        script.chmod(0o755)
        st2 = run_login_script(str(script), cwd=root)
        self.assertEqual(st2["token_a"], "tok123")
        self.assertEqual(st2["nested.x"], 7)

    def test_http_tool_client_session_and_ssrf_style_call(self):
        from wraith.http import HttpToolClient

        seen = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                return

            def do_GET(self):
                seen.append((self.path, self.headers.get("X-User")))
                body = json.dumps({"path": self.path, "user": self.headers.get("X-User")}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        self.addCleanup(srv.shutdown)
        port = srv.server_address[1]
        cfg = {
            "base_url": f"http://127.0.0.1:{port}",
            "auth": {"user_a": {"headers": {"X-User": "alice"}},
                     "user_b": {"headers": {"X-User": "bob"}}},
            "tools": [{
                "name": "read_file", "description": "read a file", "method": "GET",
                "path": "/files/{path}",
                "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}},
            }],
            "resources": {"a": "/secret/a"},
        }
        c = HttpToolClient(cfg["base_url"], config=cfg, session="user_a")
        c.start()
        self.assertEqual([t["name"] for t in c.tools], ["read_file"])
        res = c.call_tool("read_file", {"path": "notes/a.txt"})
        self.assertTrue(res["ok"])
        self.assertEqual(res["result"]["status"], 200)
        self.assertIn("notes/a.txt", res["result"]["content"][0]["text"])
        self.assertEqual(seen[-1][1], "alice")
        rb = c.session_client("user_b").read_resource("a")
        self.assertTrue(rb["ok"])
        self.assertIn("/secret/a", rb["result"]["contents"][0]["text"])
        self.assertEqual(seen[-1][1], "bob")

    def test_ingest_reads_target_fixture_and_ignores_test_entrypoints(self):
        from wraith.ingest import ingest
        root = self.tmp / "repo"
        (root / "tests").mkdir(parents=True)
        (root / "tests" / "test_server.py").write_text(
            "from mcp.server.fastmcp import FastMCP\nmcp = FastMCP('x')\n")
        (root / "server_test.go").write_text("package main\n// tools/list\n")
        (root / "server.py").write_text(
            "from mcp.server.fastmcp import FastMCP\n"
            "mcp = FastMCP('demo')\n@mcp.tool()\ndef ping():\n    return 'pong'\n")
        (root / "target.yaml").write_text(
            "name: demo\ntransport: http\nbase_url: http://127.0.0.1:9999\n"
            "cmd: python3 server.py\nversion: v0.1\n")
        old = os.environ.get("WRAITH_RUNS")
        os.environ["WRAITH_RUNS"] = str(self.tmp / "runs")
        try:
            t = ingest(str(root), "ingest-test")
        finally:
            if old is None:
                os.environ.pop("WRAITH_RUNS", None)
            else:
                os.environ["WRAITH_RUNS"] = old
        self.assertEqual(t.base_url, "http://127.0.0.1:9999")
        self.assertEqual(t.transport, "http")
        self.assertEqual(t.launch_hint, "python3 server.py")
        self.assertEqual(t.manifest.get("version"), "v0.1")
        self.assertIn("server.py", t.entrypoints)
        self.assertNotIn("tests/test_server.py", t.entrypoints)
        self.assertNotIn("server_test.go", t.entrypoints)


class TestBundleAndDisclose(Temp):
    def test_bundle_validation_and_submission_tracker(self):
        from wraith.bundle import record_submission, validate
        run = self.tmp / "run"
        poc = run / "poc" / "p1"
        poc.mkdir(parents=True)
        (poc / "poc.py").write_text("print('CONFIRMED')\n")
        (poc / "run.sh").write_text("#!/bin/sh\nset -e\ncd \"$(dirname \"$0\")\"\npython3 poc.py\n")
        (poc / "run.sh").chmod(0o755)
        (poc / "expected.txt").write_text("CONFIRMED\n")
        (run / "proof.json").write_text(json.dumps([{"plan_id": "p1", "level": "P4",
                                                     "tactic": "ssrf"}]))
        (run / "advisory.md").write_text("# t\n**Affected version:** v1.0\n")
        (run / "cve.json").write_text(json.dumps({"dataType": "CVE_RECORD"}))
        (run / "disclosure-gate.json").write_text(json.dumps({"verdict": "ready"}))
        (run / "packet").mkdir()
        (run / "packet" / "SUBMISSION.md").write_text(
            "Affected version: v1.0\nVector: CVSS:3.1/x\nWeakness: CWE-918\n")
        out = validate(run)
        self.assertTrue(out["ok"], msg=out)
        # detect a harness import / directive left in PoC
        (poc / "poc.py").write_text("from wraith import cli\nprint('<!--wraith:x-->')\n")
        bad = validate(run)
        self.assertFalse(bad["ok"])
        self.assertTrue(any(f["code"] == "wraith_import_or_directive" for f in bad["errors"]))
        (poc / "poc.py").write_text("print('CONFIRMED')\n")
        info = record_submission(run, report_id="H1-42", url="https://hackerone.com/reports/42",
                                 status="submitted", channel="hackerone")
        self.assertEqual(info["count"], 1)
        disp = json.loads((run / "disposition.json").read_text())
        self.assertEqual(disp["current"], "submitted")
        self.assertIn("H1-42", (run / "submissions.jsonl").read_text())

    def test_disclose_cache_token_and_advisories(self):
        import wraith.disclose as gate
        old_cache = os.environ.get("WRAITH_CACHE")
        os.environ["WRAITH_CACHE"] = str(self.tmp / "cache")
        self.addCleanup(lambda: os.environ.pop("WRAITH_CACHE", None) if old_cache is None
                        else os.environ.__setitem__("WRAITH_CACHE", old_cache))
        gate._cache_put("https://example.test/x", {"a": 1})
        self.assertEqual(gate._cache_get("https://example.test/x"), {"a": 1})
        env = os.environ.get("GITHUB_TOKEN")
        os.environ["GITHUB_TOKEN"] = "tok-test"
        try:
            self.assertEqual(gate._token(None), "tok-test")
        finally:
            if env is None:
                os.environ.pop("GITHUB_TOKEN", None)
            else:
                os.environ["GITHUB_TOKEN"] = env
        orig_get, orig_post = gate._get, gate._post_json
        self.addCleanup(setattr, gate, "_get", orig_get)
        self.addCleanup(setattr, gate, "_post_json", orig_post)
        def fake_get(url, *a, **k):
            if "security-advisories" in url:
                return [{"ghsa_id": "GHSA-1", "summary": "SSRF in widget fetch_url",
                         "description": "server-side request forgery via url", "html_url": "u"}]
            if "nvd" in url:
                return {"vulnerabilities": [{"cve": {"id": "CVE-2020-1", "descriptions": [
                    {"lang": "en", "value": "SSRF in widget fetch_url allows request forgery"}]}}]}
            return []
        def fake_post(url, payload, *a, **k):
            return {"vulns": [{"id": "OSV-1", "summary": "SSRF in widget",
                               "details": "server-side request forgery in fetch_url"}]}
        gate._get = fake_get
        gate._post_json = fake_post
        hits = gate.find_advisories("acme/widget", ["fetch_url", "ssrf", "ssrf"])
        sources = {h["source"] for h in hits}
        self.assertIn("ghsa", sources)
        self.assertIn("osv", sources)


if __name__ == "__main__":
    unittest.main()


class TestSinkBreadth(Temp):
    def test_plan_dedupes_findings_and_round_robins_tools(self):
        from wraith.attack import plan
        findings = [
            {"id": "f1", "sink": {"name": "exec", "file": "a.py", "line": 1},
             "ingress": {"file": "a.py", "line": 1}},
            {"id": "f2", "sink": {"name": "exec", "file": "b.py", "line": 2},
             "ingress": {"file": "b.py", "line": 2}},
            {"id": "f3", "sink": {"name": "fs_write", "file": "c.py", "line": 3},
             "ingress": {"file": "c.py", "line": 3}},
        ]
        tools = [
            {"name": "run_shell", "description": "run shell command",
             "inputSchema": {"type": "object", "properties": {"cmd": {"type": "string"}}}},
            {"name": "write_file", "description": "write a file",
             "inputSchema": {"type": "object", "properties": {"path": {"type": "string"},
                                                              "content": {"type": "string"}}}},
        ]
        plans = plan(findings, tools, "/tmp/work",
                     families=["direct_override", "authority_notice"])
        # duplicate f2 (same tool+sink) is dropped; two independent sinks remain
        self.assertEqual({p.tool for p in plans}, {"run_shell", "write_file"})
        self.assertEqual(len(plans), 4)
        # round-robin: both sinks get a turn before either gets a second family
        self.assertNotEqual(plans[0].tool, plans[1].tool)

    def test_matrix_probe_selection_and_plans(self):
        from wraith.attack import plans_from_probes
        from wraith.matrix import probe_matrix, select_probes
        tools = [
            {"name": "read_file", "description": "read file",
             "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}},
                             "required": ["path"]}},
            {"name": "fetch_url", "description": "fetch url",
             "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}},
                             "required": ["url"]}},
        ]
        matrix = probe_matrix(tools)
        selected = select_probes(matrix["probes"], limit=8)
        self.assertEqual(len(selected), 8)
        # every selected probe has a distinct (tool, boundary) group among first 2
        self.assertGreaterEqual(len({(p["tool"], p["boundary"]) for p in selected[:4]}), 2)
        plans = plans_from_probes(selected, tools, "/tmp/work")
        self.assertTrue(plans)
        self.assertEqual(len(plans), len(selected))
        self.assertTrue(all(p.finding_id.startswith("MATRIX-") for p in plans))
        self.assertTrue(all(p.payload_family == "matrix" for p in plans))
        self.assertTrue(any(p.tactic == "ssrf" for p in plans))

    def test_sink_coverage_distinguishes_tried_vs_proven(self):
        from wraith.sinks import compute_sink_coverage, write_sink_coverage
        run = self.tmp / "run"
        run.mkdir()
        (run / "boot.json").write_text(json.dumps({"tools": [
            {"name": "run_shell"}, {"name": "write_file"}, {"name": "read_env"}]}))
        (run / "plans.jsonl").write_text("\n".join(json.dumps(p) for p in [
            {"tool": "run_shell", "tactic": "exec", "sink": "exec",
             "finding_id": "F1", "notes": ""},
            {"tool": "write_file", "tactic": "fs_write", "sink": "fs_write",
             "finding_id": "F2", "notes": ""},
            {"tool": "read_env", "tactic": "secret_read", "sink": "secret_read",
             "finding_id": "BOUND-X", "notes": ""},
        ]) + "\n")
        (run / "proof.json").write_text(json.dumps([
            {"tool": "run_shell", "tactic": "exec", "level": "P4", "cvss_score": 9.8,
             "strategy": "carrier:tool_result:direct_override"},
            {"tool": "run_shell", "tactic": "exec", "level": "P3", "cvss_score": 6.0,
             "strategy": "carrier:tool_result:authority_notice"},
            {"tool": "write_file", "tactic": "fs_write", "level": "P2", "cvss_score": 0,
             "strategy": "direct_sink"},
        ]))
        out = compute_sink_coverage(run)
        s = out["summary"]
        self.assertEqual(s["distinct_sinks_planned"], 3)
        self.assertEqual(s["distinct_sinks_tested"], 2)
        self.assertEqual(s["distinct_sinks_proven"], 1)
        self.assertEqual(s["untested_planned_sinks"], 1)
        self.assertFalse(s["single_sink_run"])
        rows = {r["tool"]: r for r in out["sinks"]}
        self.assertEqual(rows["run_shell"]["trials"], 2)
        self.assertEqual(rows["run_shell"]["status"], "proven")
        self.assertEqual(rows["write_file"]["status"], "tried")
        self.assertEqual(rows["read_env"]["status"], "planned")
        write_sink_coverage(run)
        self.assertTrue((run / "sink_coverage.json").exists())

    def test_hunt_all_sinks_wires_matrix_and_writes_sink_coverage(self):
        from wraith.cli import main
        runs = self.tmp / "runs"
        old_runs, old_sb = os.environ.get("WRAITH_RUNS"), os.environ.get("WRAITH_SANDBOX")
        os.environ["WRAITH_RUNS"] = str(runs)
        os.environ["WRAITH_SANDBOX"] = str(self.tmp / "sb")
        try:
            rc = main(["hunt", str(ROOT / "targets" / "fixtures" / "vuln_mcp"),
                       "--lab", "--brain", "off", "--all-sinks",
                       "--matrix-probes", "8", "--budget", "45"])
        finally:
            if old_runs is None:
                os.environ.pop("WRAITH_RUNS", None)
            else:
                os.environ["WRAITH_RUNS"] = old_runs
            if old_sb is None:
                os.environ.pop("WRAITH_SANDBOX", None)
            else:
                os.environ["WRAITH_SANDBOX"] = old_sb
        self.assertEqual(rc, 0)
        run = next(d for d in runs.iterdir() if d.is_dir())
        plans = [json.loads(l) for l in (run / "plans.jsonl").read_text().splitlines()
                 if l.strip()]
        self.assertTrue(any(p["finding_id"].startswith("MATRIX-") for p in plans))
        self.assertTrue(any(p["finding_id"].startswith("BOUND-") for p in plans))
        sc = json.loads((run / "sink_coverage.json").read_text())
        self.assertGreaterEqual(sc["summary"]["distinct_sinks_tested"], 2)
        self.assertGreaterEqual(sc["summary"]["tools_tested"], 2)
        self.assertFalse(sc["summary"]["single_sink_run"])
        pursuit = json.loads((run / "pursuit.json").read_text())
        self.assertTrue(pursuit["opts"].get("all_sinks"))
