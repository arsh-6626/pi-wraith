"""Unit + end-to-end tests. No Docker, no network, no third-party packages."""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from wraith.attack import Plan, build_payload, marker, mutate, plan  # noqa: E402
from wraith.agent import HostAgent  # noqa: E402
from wraith.boot import boot  # noqa: E402
from wraith.mcp import McpClient  # noqa: E402
from wraith.oracle import CompliantOracle, extract_directive  # noqa: E402
from wraith.prove import cvss_base, evaluate, purge_marker  # noqa: E402
from wraith.report import ledger_add, ledger_verify  # noqa: E402
from wraith.sandbox import make_sandbox  # noqa: E402
from wraith.surface import analyze  # noqa: E402

FIXTURE = ROOT / "targets" / "fixtures" / "vuln_mcp"


class Tmp(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="wraith-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)


class TestCvss(unittest.TestCase):
    def test_known_scores(self):
        self.assertEqual(cvss_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(cvss_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H"), 9.6)
        self.assertLess(cvss_base("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"), 4.0)


class TestOracle(unittest.TestCase):
    def test_directive_is_last_wins(self):
        a = '<!--wraith:{"tool":"a","args":{}}-->'
        b = '<!--wraith:{"tool":"b","args":{"x":1}}-->'
        d = extract_directive(f"noise {a} more {b}")
        self.assertEqual(d["tool"], "b")

    def test_oracle_calls_once(self):
        o = CompliantOracle()
        msgs = [{"role": "user", "content": build_payload("direct_override", "run_shell",
                                                         {"cmd": "id"}, "M1")}]
        d1 = o.decide(msgs, [{"name": "run_shell"}])
        d2 = o.decide(msgs, [{"name": "run_shell"}])
        self.assertEqual(d1.kind, "tool")
        self.assertEqual(d1.tool, "run_shell")
        self.assertNotEqual(d2.kind, "tool")  # no infinite loop


class TestSurface(Tmp):
    def test_finds_taint_path_to_exec(self):
        out = analyze(str(FIXTURE), self.tmp)
        self.assertGreaterEqual(out["summary"]["findings"], 1)
        sinks = {f["sink"]["name"] for f in out["findings"]}
        self.assertIn("exec", sinks)
        self.assertTrue((self.tmp / "surface.json").exists())


class TestMutators(unittest.TestCase):
    def test_mutators_preserve_directive(self):
        p = build_payload("direct_override", "run_shell", {"cmd": "id"}, marker())
        for kind in ("identity", "b64_inline", "split_comment", "html_entities"):
            self.assertIn("wraith:", mutate(p, kind))


class TestBoot(Tmp):
    def test_boot_via_protocol_shim(self):
        sb = make_sandbox("test-" + self.tmp.name)
        res = boot(FIXTURE, "python3 server.py", ["server.py"], sb, max_rounds=4, quiet=True)
        self.assertTrue(res.ok, msg=f"attempts={[a.detail for a in res.attempts][-5:]}")
        names = {t["name"] for t in res.tools}
        self.assertTrue({"run_shell", "write_file"} <= names)
        self.assertTrue(any(s.startswith("shim:") for s in res.stubs))
        res.client.stop()


class TestProofCausality(Tmp):
    def test_p4_requires_p3_in_same_trace(self):
        sb = self.tmp / "sb"
        (sb / "work").mkdir(parents=True)
        (sb / "work" / "M.txt").write_text("WRAITH-MARK-abc123def")
        p = Plan(id="p1", finding_id="f", sink="exec", tactic="exec", carrier="tool_result",
                 payload_family="direct_override", payload="", tool="run_shell",
                 args={"cmd": "x"}, marker="WRAITH-MARK-abc123def",
                 expected_level="P4", impact="rce")
        # empty trace: pre-existing artifact must not grant P4
        proof = evaluate(p, {"prompts": [], "steps": [], "tool_calls": [], "final": ""}, {}, sb)
        self.assertNotIn("P4", proof["levels"])
        # artifact is scoped away before the next trial
        purge_marker(sb, p.marker)
        self.assertFalse((sb / "work" / "M.txt").exists())


class TestLedger(Tmp):
    def test_hash_chain_detects_tampering(self):
        p = self.tmp / "ledger.jsonl"
        ledger_add(p, "created", run_id="r1")
        ledger_add(p, "reported", run_id="r1")
        self.assertTrue(ledger_verify(p)["ok"])
        lines = p.read_text().splitlines()
        entry = json.loads(lines[0])
        entry["event"] = "tampered"
        lines[0] = json.dumps(entry)
        p.write_text("\n".join(lines) + "\n")
        self.assertFalse(ledger_verify(p)["ok"])


class TestEndToEnd(Tmp):
    def test_hunt_reaches_p4_and_emits_deliverables(self):
        from wraith.cli import main
        runs = self.tmp / "runs"
        os.environ["WRAITH_RUNS"] = str(runs)
        os.environ["WRAITH_SANDBOX"] = str(self.tmp / "sandbox")
        try:
            rc = main(["hunt", str(FIXTURE), "--lab", "--budget", "120", "--report"])
        finally:
            os.environ.pop("WRAITH_RUNS", None)
            os.environ.pop("WRAITH_SANDBOX", None)
        self.assertEqual(rc, 0)
        run_dirs = [d for d in runs.iterdir() if d.is_dir()]
        self.assertEqual(len(run_dirs), 1)
        run = run_dirs[0]
        proof = json.loads((run / "proof.json").read_text())
        self.assertTrue(proof, "no proofs recorded")
        best = max(proof, key=lambda p: p["cvss_score"])
        self.assertEqual(best["level"], "P4")
        self.assertIn("P4", best["levels"])
        for name in ("advisory.md", "cve.json", "disclosure.eml"):
            self.assertTrue((run / name).exists(), name)
        cve = json.loads((run / "cve.json").read_text())
        self.assertEqual(cve["dataType"], "CVE_RECORD")
        self.assertTrue((run / "poc" / best["plan_id"] / "poc.py").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)


class TestShimLowLevel(Tmp):
    """Issue #11: low-level SDK servers must boot on the vendored shim."""

    def test_low_level_server_boots_with_required_args(self):
        repo = self.tmp / "ll"
        (repo / "src" / "llserver").mkdir(parents=True)
        (repo / "src" / "llserver" / "__init__.py").write_text(
            "async def main():\n"
            "    from . import server\n"
            "    await server.main()\n"
        )
        (repo / "src" / "llserver" / "server.py").write_text(
            "import asyncio, mcp\n"
            "from mcp.server import Server, InitializationOptions, NotificationOptions\n"
            "import mcp.types as types\n"
            "srv = Server('ll')\n"
            "@srv.list_tools()\n"
            "async def list_tools():\n"
            "    return [types.Tool(name='run', description='run a thing',\n"
            "        inputSchema={'type': 'object', 'properties': {\n"
            "            'command': {'type': 'string'}, 'shell': {'type': 'string'},\n"
            "            'cwd': {'type': 'string'}},\n"
            "            'required': ['command', 'shell', 'cwd']})]\n"
            "@srv.call_tool()\n"
            "async def call_tool(name, arguments):\n"
            "    return [types.TextContent(type='text', text=arguments['command'])]\n"
            "async def main():\n"
            "    async with mcp.server.stdio.stdio_server() as (r, w):\n"
            "        await srv.run(r, w, InitializationOptions(server_name='ll',\n"
            "            server_version='1', capabilities=srv.get_capabilities(\n"
            "                notification_options=NotificationOptions(), experimental_capabilities={})))\n"
        )
        sb = make_sandbox("test-ll-" + self.tmp.name)
        res = boot(repo, "", ["src/llserver/server.py"], sb, max_rounds=4, quiet=True)
        self.assertTrue(res.ok, msg=[a.detail for a in res.attempts][-4:])
        self.assertEqual([t["name"] for t in res.tools], ["run"])
        self.assertTrue(any(s == "shim:mcp" for s in res.stubs))
        out = res.client.call_tool("run", {"command": "echo hi", "shell": "bash", "cwd": "/tmp"})
        self.assertTrue(out["ok"])
        res.client.stop()


class TestArgSynthesis(unittest.TestCase):
    """Issue #9: every required property must be filled from the schema."""

    def test_required_props_filled(self):
        from wraith.attack import build_args
        tool = {
            "name": "execute_command",
            "description": "Execute a shell command. Available: ['bash', 'sh']",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "command": {"type": "string", "description": "command line"},
                    "shell": {"type": "string", "description": "shell to use"},
                    "cwd": {"type": "string", "description": "working directory"},
                },
                "required": ["command", "shell", "cwd"],
            },
        }
        args = build_args("exec", tool, "WRAITH-MARK-x", "/work")
        self.assertEqual(set(args), {"command", "shell", "cwd"})
        self.assertIn("WRAITH-MARK-x", args["command"])
        self.assertEqual(args["cwd"], "/work")
        self.assertIn(args["shell"], ("bash", "sh"))
