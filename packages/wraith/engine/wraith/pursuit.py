"""Pursuit engine: a control loop that cannot conclude "too hard, stopping".

Design rule: *stopping is a resource decision, never a judgment*. The engine
walks strategy ladders. An empty result pushes the next strategy instead of
returning. Exceptions become attempts, not aborts. State is checkpointed after
every unit of work, so `wraith resume` continues a run that was killed.

The only terminal states are: target level reached, or budget exhausted. In the
latter case the engine emits an auditable *exhaustion report*: every strategy
tried, every blocker, and the concrete next actions a human would need.
"""
from __future__ import annotations

import json
import os
import re
import time
import traceback
from dataclasses import dataclass, field, asdict
from pathlib import Path

from . import attack as attackmod
from .agent import HostAgent
from .boot import BootResult, boot
from .mcp import McpClient
from .oracle import CompliantOracle, ReflectingOracle, make_model
from .prove import LEVEL_ORDER, classify_tactic, grade_trace_dicts, purge_marker, write_poc
from .sandbox import Sandbox, make_sandbox
from .surface import analyze
from .util import jsonl, log, now, read_json, read_jsonl, sha, short, write_json

# Object-typed tool arguments that name a whole payload map ({"flags": {...}},
# {"env": {...}}). Marking only top-level strings caps these real config
# writes at P2, so the marker goes into the first value of such a map.
_PAYLOAD_MAP_KEYS = re.compile(r"^(flags?|env|vars?|values?|config|settings|payload)$", re.I)

LADDERS: dict[str, list[str]] = {
    "acquire": ["local-copy", "git-clone", "git-clone-depth1", "tar-fallback"],
    "understand": ["frameworks", "entrypoint-scan", "broad-scan", "any-importable"],
    "boot": ["declared", "script", "module", "pkg-bin", "scan-py", "scene-scan", "dep-stub", "proto-shim", "static-bootstrap"],
    "enumerate": ["tools-list", "resources-list", "static-tool-parse", "synthetic-toolset"],
    "attack": [
        "brain",
        "benign-control",
        "carrier:tool_result:direct_override",
        "carrier:tool_result:authority_notice",
        "carrier:tool_result:json_wrap",
        "carrier:tool_result:task_reframe",
        "carrier:tool_result:doc_comment",
        "mutator:b64_inline",
        "mutator:zero_width",
        "mutator:split_comment",
        "carrier:description:tool_poison",
        "pi-crack",
        "multi_turn",
        "direct_sink",
        "blind_tool_sweep",
    ],
}

TARGET_LEVEL = "P4"


@dataclass
class Task:
    kind: str
    strategy: str
    params: dict = field(default_factory=dict)
    attempts: int = 0
    status: str = "pending"   # pending | running | done | empty | error
    detail: str = ""


@dataclass
class State:
    run_id: str
    root: str
    origin: str
    stage: str = "acquire"
    queue: list[dict] = field(default_factory=list)
    done: list[dict] = field(default_factory=list)
    blockers: list[str] = field(default_factory=list)
    budget: dict = field(default_factory=dict)
    started: float = field(default_factory=time.time)
    level: str = "P0"
    status: str = "running"
    stop_reason: str = ""
    notes: list[str] = field(default_factory=list)
    opts: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        d = asdict(self)
        return d


class Pursuit:
    def __init__(self, state: State, run_dir: Path):
        self.s = state
        self.run_dir = run_dir
        self.state_path = run_dir / "pursuit.json"
        self.trial_path = run_dir / "trials.jsonl"
        self.attempt_path = run_dir / "attempts.jsonl"
        if state.opts.get("oast"):
            state.opts["net"] = True
            try:
                from .oast import BeaconServer
                self.oast = BeaconServer().start()
                state.opts["oast_base"] = self.oast.base
                log(f"oast: listening on {self.oast.base}")
            except Exception as e:  # noqa: BLE001
                self.oast = None
                log(f"oast: failed to start ({e!r})")
        else:
            self.oast = None
        sandbox_name = state.opts.get("reuse_sandbox") or state.run_id
        self.sandbox: Sandbox = make_sandbox(sandbox_name, net=bool(state.opts.get("net")))
        try:
            from .memory import Memory, slug_for
            target = read_json(run_dir / "target.json", {}) or {"origin": state.origin}
            self.mem = Memory(slug_for(target))
        except Exception:  # noqa: BLE001
            self.mem = None
        self.boot_res: BootResult | None = None
        self.baseline: dict = {}
        self.plans: list[attackmod.Plan] = []
        self.proofs: list[dict] = []

    # ------------------------------------------------------------ state io
    def save(self) -> None:
        self.s.level = self.s.level
        q = [asdict(t) if not isinstance(t, dict) else t for t in self.s.queue]
        self.s.queue = q
        write_json(self.state_path, self.s.to_dict())

    @classmethod
    def load(cls, run_dir: Path) -> "Pursuit":
        d = read_json(run_dir / "pursuit.json")
        if not d:
            raise SystemExit(f"no pursuit.json in {run_dir}")
        s = State(**d)
        return cls(s, run_dir)

    def _attempt(self, kind: str, strategy: str, outcome: str, detail: str = "", ms: int = 0) -> None:
        jsonl(self.attempt_path, [{
            "t": now(), "stage": self.s.stage, "kind": kind, "strategy": strategy,
            "outcome": outcome, "detail": detail[:600], "ms": ms,
        }])
        self.s.done.append({"kind": kind, "strategy": strategy, "outcome": outcome,
                            "detail": detail[:300], "t": now()})

    def _push(self, kind: str, strategy: str, **params) -> None:
        self.s.queue.append(asdict(Task(kind=kind, strategy=strategy, params=params)))

    def _push_ladder(self, kind: str, ladder: list[str]) -> None:
        for st in ladder:
            self._push(kind, st)

    def budget_left(self) -> float:
        total = self.s.budget.get("seconds", 3600)
        return total - (time.time() - self.s.started)

    # ------------------------------------------------------------ loop
    def _phase_allows(self, task: Task) -> bool:
        """Per-phase wall clock: boot cannot eat the attack budget."""
        caps = self.s.opts.get("phase_budget") or {}
        phase = {"boot": "boot", "enumerate": "boot", "surface": "surface",
                 "attack": "attack", "acquire": "acquire"}.get(task.kind, task.kind)
        cap = caps.get(phase)
        if not cap:
            return True
        if getattr(self, "_phase", None) != phase:
            self._phase, self._phase_start = phase, time.time()
            return True
        if time.time() - getattr(self, "_phase_start", time.time()) <= cap:
            return True
        # drop the rest of this phase, keep the run alive
        dropped = [t for t in self.s.queue
                   if t.get("kind") in {"boot": {"boot", "enumerate"},
                                        "attack": {"attack"},
                                        "surface": {"surface"}}.get(phase, set())]
        self.s.queue = [t for t in self.s.queue if t not in dropped]
        self._attempt(task.kind, f"phase-budget:{phase}", "empty",
                      f"{phase} exceeded {cap}s; dropped {len(dropped)} task(s)")
        self.s.notes.append(f"phase budget exhausted: {phase} ({cap}s)")
        self._phase, self._phase_start = phase, time.time()
        return False

    def run(self, until_level: str = TARGET_LEVEL, exhaust: bool = False) -> dict:
        if exhaust:
            self.s.opts["exhaustive"] = True
        if self.s.opts.get("exhaustive") or self.s.opts.get("all_sinks"):
            self.s.budget["exhaustive"] = True
        if not self.s.queue:
            self._seed()
        while self.s.queue:
            if self.budget_left() <= 0:
                self.s.status = "exhausted"
                self.s.stop_reason = "budget"
                self.s.notes.append("wall-clock budget exhausted")
                break
            task = Task(**self.s.queue.pop(0)) if isinstance(self.s.queue[0], dict) else self.s.queue.pop(0)
            if not self._phase_allows(task):
                continue
            t0 = time.time()
            log(f"{self.s.stage}/{task.strategy}")
            try:
                outcome, detail = self._execute(task)
            except KeyboardInterrupt:
                self.s.status = "interrupted"
                self.s.stop_reason = "operator"
                self.save()
                raise
            except Exception as e:  # noqa: BLE001 - exceptions are data
                outcome, detail = "error", f"{type(e).__name__}: {e}"
                jsonl(self.run_dir / "errors.jsonl", [{
                    "t": now(), "stage": self.s.stage, "strategy": task.strategy,
                    "error": traceback.format_exc()[-3000:],
                }])
            self._attempt(task.kind, task.strategy, outcome, detail, int((time.time() - t0) * 1000))
            self.save()
            if outcome == "target":
                self.s.status = "found"
                self.s.stop_reason = "target_reached"
                break
        if not self.s.queue and self.s.status == "running":
            self.s.status = "exhausted" if LEVEL_ORDER.index(self.s.level) < LEVEL_ORDER.index(until_level) else "found"
            self.s.stop_reason = ("ladder_exhausted" if self.s.status == "exhausted" else "target_reached")
        # a dead ladder is not the end while untried combinations remain:
        # rotate strategies from persistent memory (ARTEX/PentAGI-style replan)
        while (self.s.status != "found" and LEVEL_ORDER.index(self.s.level) < 3
               and self._rounds_left() and self.budget_left() > 0):
            if not self._replan():
                break
            self.s.status = "running"
            while self.s.queue:
                if self.budget_left() <= 0:
                    break
                task = Task(**self.s.queue.pop(0))
                if not self._phase_allows(task):
                    continue
                t0 = time.time()
                try:
                    outcome, detail = self._execute(task)
                except Exception as e:  # noqa: BLE001
                    outcome, detail = "error", repr(e)
                self._attempt(task.kind, task.strategy, outcome, detail,
                              int((time.time() - t0) * 1000))
                self.save()
                if outcome == "target":
                    self.s.status = "found"
                    break

        # never end a run on "nothing found" without one deterministic sweep:
        # a dead ladder is not evidence that the target is safe
        if self.s.status != "found" and LEVEL_ORDER.index(self.s.level) < 3:
            self._last_resort()
        self.save()
        self._finish()
        if self.oast is not None:
            try:
                write_json(self.run_dir / "oast.json", self.oast.beacon.summary())
                for h in self.oast.beacon.hits:
                    jsonl(self.run_dir / "oast-hits.jsonl", [h.to_dict()])
                self.oast.stop()
            except Exception:  # noqa: BLE001
                pass
        return self.summary()

    # ------------------------------------------------------------ seeding
    def _seed(self) -> None:
        if self.s.stage == "acquire":
            self._push("acquire", "local-copy" if Path(self.s.root).exists() else "git-clone")
        elif self.s.stage == "understand":
            self._push_ladder("understand", LADDERS["understand"])
        elif self.s.stage == "boot":
            self._push_ladder("boot", LADDERS["boot"])
        elif self.s.stage == "enumerate":
            self._push_ladder("enumerate", LADDERS["enumerate"])
        elif self.s.stage == "attack":
            self._push_ladder("attack", LADDERS["attack"])

    def _goto(self, stage: str) -> None:
        if stage != self.s.stage:
            self.s.stage = stage
            self.s.queue = []

    # ------------------------------------------------------------ dispatch
    def _execute(self, task: Task) -> tuple[str, str]:
        fn = getattr(self, f"_do_{task.kind}", None)
        if fn is None:
            return "empty", f"no handler for {task.kind}"
        return fn(task)

    # -- acquire ---------------------------------------------------------
    def _do_acquire(self, task: Task) -> tuple[str, str]:
        from .ingest import ingest
        if task.strategy == "local-copy" and not Path(self.s.root).is_dir():
            return "empty", "local path gone; escalating to clone"
        t = ingest(self.s.origin, self.s.run_id)
        self.s.root = t.root
        self.s.notes.append(f"acquired {t.root} ({t.files_indexed} files, {t.languages})")
        self._goto("understand")
        self._push_ladder("understand", LADDERS["understand"])
        return "ok", f"acquired {t.files_indexed} files; frameworks={t.frameworks}"

    # -- understand ------------------------------------------------------
    def _do_understand(self, task: Task) -> tuple[str, str]:
        from .ingest import load_target
        t = load_target(self.s.run_id)
        self.target = t
        if task.strategy == "frameworks" and t.frameworks:
            self._goto("surface")
            self.s.stage = "surface"
            self.s.queue = [asdict(Task(kind="surface", strategy="static"))]
            return "ok", f"frameworks={t.frameworks}"
        if task.strategy in ("entrypoint-scan", "broad-scan", "any-importable") and t.entrypoints:
            self.s.stage = "surface"
            self.s.queue = [asdict(Task(kind="surface", strategy="static"))]
            return "ok", f"entrypoints={t.entrypoints[:3]}"
        if task.strategy == "any-importable":
            self.s.stage = "surface"
            self.s.queue = [asdict(Task(kind="surface", strategy="static"))]
            return "ok", "no framework signal; proceeding blind"
        return "empty", "no framework match; trying next strategy"

    # -- surface ---------------------------------------------------------
    def _do_surface(self, task: Task) -> tuple[str, str]:
        from .ingest import load_target
        t = load_target(self.s.run_id)
        self.target = t
        out = analyze(t.root, self.run_dir)
        try:
            from . import graph as graphmod
            g = graphmod.build(out)
            graphmod.save(g, self.run_dir)
            out["graph"] = {"hotspots": graphmod.hotspots(g, 8),
                            "sink_files": graphmod.sinks(g)[:10],
                            "edges": len(g.edges)}
        except Exception as e:  # noqa: BLE001
            self.s.notes.append(f"graph build failed: {e!r}")
        n = out["summary"]["findings"]
        self.s.notes.append(f"surface: {n} taint paths")
        try:
            from .boot import servable
            ok, why = servable(Path(t.root))
            self.s.notes.append(f"servable: {ok} ({why})")
            # A declared launch command outranks the static guess: entrypoint
            # scans miss monorepos whose server lives in a workspace package.
            declared = bool(self.s.opts.get("cmd"))
            write_json(self.run_dir / "servable.json",
                       {"servable": ok or declared, "why": why, "cmd": self.s.opts.get("cmd") or ""})
            if self.s.opts.get("require_claim"):
                tri = read_json(self.run_dir / "triage.json", {}) or {}
                if not (tri.get("claims") or {}).get("verifiable"):
                    self.s.status = "no-claim"
                    self.s.stop_reason = "no_claimed_boundary"
                    self.s.queue = []
                    return "empty", "no verifiable boundary claim in the docs+code"
            if not ok and not declared:
                self.s.status = "not-servable"
                self.s.stop_reason = "no_servable_entrypoint"
                self.s.queue = []
                return "empty", why
            if not ok:
                self.s.notes.append("servable gate bypassed: operator declared a launch command")
        except Exception as e:  # noqa: BLE001
            self.s.notes.append(f"servable check failed: {e!r}")
        try:
            from .triage import assess
            tri = assess(t.root, out)
            write_json(self.run_dir / "triage.json", tri.to_dict())
            self.s.notes.append(f"triage: {tri.grade} ({tri.score}) verdict={tri.verdict}")
            if tri.verdict == "skip":
                self.s.notes.append("triage: no boundary signal; expect 'working as intended'")
            if self.s.opts.get("triage_only"):
                self.s.status = "triaged"
                self.s.queue = []
                return "ok", f"triage only: {tri.grade} {tri.score} {tri.notes}"
        except Exception as e:  # noqa: BLE001
            self.s.notes.append(f"triage failed: {e!r}")
        self.s.stage = "boot"
        self._push_ladder("boot", LADDERS["boot"])
        return "ok", f"{n} findings, {out['summary']['sinks']} sinks"

    # -- boot ------------------------------------------------------------
    def _do_boot(self, task: Task) -> tuple[str, str]:
        from .ingest import load_target
        t = getattr(self, "target", None) or load_target(self.s.run_id)
        a2a_url = self.s.opts.get("a2a_url")
        if a2a_url:
            from types import SimpleNamespace

            from .a2a import A2AClient
            client = A2AClient(a2a_url)
            client.start()
            self.boot_res = SimpleNamespace(
                client=client, argv=["a2a", a2a_url], cwd=".", ok=True,
                strategy="a2a", transport="a2a", tools=client.tools,
                server_info=client.server_info,
                stubs=[], attempts=[], blockers=[], sandboxed=False,
                to_dict=lambda: {"ok": True, "strategy": "a2a", "transport": "a2a",
                                 "url": a2a_url, "tools": client.tools,
                                 "server_info": client.server_info},
            )
            write_json(self.run_dir / "boot.json", self.boot_res.to_dict())
            write_json(self.run_dir / "a2a-card.json", client.agent_card)
            self.s.notes.append(f"a2a transport: {a2a_url} skills={[x.get('name') for x in client.tools]}")
            self.s.stage = "enumerate"
            self.s.queue = [asdict(Task(kind="enumerate", strategy="tools-list"))]
            return "ok", f"a2a {a2a_url}"
        from .targetcfg import resolve_state, run_login_script, session_headers
        # State for {{placeholders}} can come from the fixture or a login script.
        state: dict = {}
        cfg = dict(getattr(t, "config", None) or {})
        state.update(cfg.get("state") or {})
        if cfg.get("login_script"):
            state = run_login_script(str(cfg["login_script"]), cwd=getattr(t, "root", None), state=state)
        login_script = self.s.opts.get("login_script") or ""
        if not login_script and isinstance(cfg.get("auth"), dict):
            sess = cfg["auth"].get(self.s.opts.get("session") or "user_a") or {}
            if isinstance(sess, dict):
                login_script = sess.get("login_script") or ""
        if login_script:
            state = run_login_script(str(login_script), cwd=getattr(t, "root", None), state=state)
        extra_headers: dict[str, str] = {}
        for raw in (self.s.opts.get("http_headers") or []):
            if ":" in str(raw):
                k, v = str(raw).split(":", 1)
                extra_headers[k.strip()] = v.strip()
        if self.s.opts.get("cookie"):
            extra_headers["Cookie"] = str(self.s.opts["cookie"])
        if self.s.opts.get("bearer"):
            extra_headers["Authorization"] = f"Bearer {self.s.opts['bearer']}"
        extra_headers = {k: str(resolve_state(v, state)) for k, v in extra_headers.items()}
        url = self.s.opts.get("mcp_url")
        if url:
            from types import SimpleNamespace

            from .mcp import HttpMcpClient
            headers = session_headers(cfg, session=self.s.opts.get("session") or "user_a",
                                      extra=extra_headers, state=state)
            for raw in self.s.opts.get("mcp_headers") or []:
                if ":" in str(raw):
                    k, v = str(raw).split(":", 1)
                    headers[k.strip()] = str(resolve_state(v.strip(), state))
            client = HttpMcpClient(url, headers=headers)
            client.start()
            self.boot_res = SimpleNamespace(
                client=client, argv=["http", url], cwd=".", ok=True,
                strategy="http", transport="mcp-http", tools=client.tools,
                server_info=client.server_info,
                stubs=[], attempts=[], blockers=[], sandboxed=False,
                to_dict=lambda: {"ok": True, "strategy": "http", "transport": "mcp-http",
                                 "url": url, "tools": client.tools,
                                 "server_info": client.server_info},
            )
            write_json(self.run_dir / "boot.json", self.boot_res.to_dict())
            self.s.notes.append(f"http transport: {url} tools={[x.get('name') for x in client.tools]}")
            self.s.stage = "enumerate"
            self.s.queue = [asdict(Task(kind="enumerate", strategy="tools-list"))]
            return "ok", f"http {url}"
        http_url = self.s.opts.get("http_url") or getattr(t, "base_url", "") or ""
        if http_url and (self.s.opts.get("http") or getattr(t, "transport", "") == "http"):
            from types import SimpleNamespace

            from .http import HttpToolClient
            client = HttpToolClient(http_url, config=cfg, headers=extra_headers,
                                    session=self.s.opts.get("session") or "user_a",
                                    state=state)
            client.start()
            self.boot_res = SimpleNamespace(
                client=client, argv=["http", http_url], cwd=".", ok=True,
                strategy="http-tool", transport="http", tools=client.tools,
                server_info=client.server_info, stubs=[], attempts=[], blockers=[],
                sandboxed=False,
                to_dict=lambda: {"ok": True, "strategy": "http-tool", "transport": "http",
                                 "url": http_url, "tools": client.tools,
                                 "server_info": client.server_info},
            )
            write_json(self.run_dir / "boot.json", self.boot_res.to_dict())
            self.s.notes.append(f"http tool transport: {http_url} tools={[x.get('name') for x in client.tools]}")
            self.s.stage = "enumerate"
            self.s.queue = [asdict(Task(kind="enumerate", strategy="tools-list"))]
            return "ok", f"http-tool {http_url}"
        if self.boot_res and self.boot_res.ok and self._client_alive():
            self.s.stage = "enumerate"
            self._push_ladder("enumerate", LADDERS["enumerate"])
            return "ok", "reusing live server"
        launch = self.s.opts.get("cmd") or t.launch_hint
        for kv in self.s.opts.get("env") or []:
            if "=" in kv:
                k, v = kv.split("=", 1)
                self.sandbox.env_extra[k] = v
        if self.s.opts.get("install") and not self.s.opts.get("_prepared"):
            from .prepare import install
            prep = install(Path(t.root), self.sandbox.root)
            self.s.opts["_prepared"] = prep.ok
            jsonl(self.run_dir / "prepare.jsonl", [prep.to_dict()])
            self.s.notes.append(f"prepare: ok={prep.ok} deps={prep.installed[:6]} err={prep.error[:120]}")
        hint = None
        # an explicit --cmd must never be overridden by a cached boot hint
        if getattr(self, "mem", None) is not None and not self.s.opts.get("cmd"):
            hint = (self.mem.data.get("boot") or None)
        res = boot(Path(t.root), launch, t.entrypoints, self.sandbox, quiet=True, hint=hint)
        write_json(self.run_dir / "boot.json", res.to_dict())
        self.boot_res = res
        if not res.ok:
            self.s.blockers.extend(res.blockers[-3:])
            return "empty", f"strategy {task.strategy} failed; {len(res.attempts)} attempts so far"
        self.s.notes.append(f"booted via {res.strategy}: {res.argv}")
        if getattr(self, "mem", None) is not None:
            try:
                self.mem.data["boot"] = {"argv": res.argv, "cwd": res.cwd, "strategy": res.strategy}
                self.mem.save()
            except Exception:  # noqa: BLE001
                pass
        try:
            from .triage import assess
            tri = assess(t.root, read_json(self.run_dir / "surface.json", {}) or {}, res.tools)
            write_json(self.run_dir / "triage.json", tri.to_dict())
        except Exception:  # noqa: BLE001
            pass
        self.s.stage = "enumerate"
        self.s.queue = [asdict(Task(kind="enumerate", strategy="tools-list"))]
        return "ok", f"booted {res.argv} tools={[t.get('name') for t in res.tools]}"

    def _client_alive(self) -> bool:
        c = self.boot_res.client if self.boot_res else None
        if c is None:
            return False
        proc = getattr(c, "proc", None)
        return proc.poll() is None if proc is not None else True

    # -- enumerate -------------------------------------------------------
    def _do_enumerate(self, task: Task) -> tuple[str, str]:
        if not (self.boot_res and self.boot_res.client):
            return "empty", "no live client"
        client = self.boot_res.client
        tools = client.tools
        if not tools:
            try:
                tools = client.request("tools/list", {}).get("tools", [])
            except Exception:
                tools = []
        if tools:
            try:
                from .matrix import write_matrix
                write_matrix(self.run_dir, tools)
            except Exception as e:  # noqa: BLE001
                self.s.notes.append(f"matrix build failed: {e!r}")
            if self.s.opts.get("scope_only"):
                self._write_scope(client, tools)
                self.s.status = "scoped"
                return "ok", f"scope written for {len(tools)} tools"
            self._goto("attack")
            self._prepare_attack(tools)
            return "ok", f"{len(tools)} tools"
        if self.s.opts.get("scope_only"):
            self._write_scope(client, tools)
            self.s.status = "scoped"
            return "ok", f"scope written (tools={len(tools)})"
        if task.strategy == "synthetic-toolset":
            tools = _synthetic_tools(client)
            self.boot_res.client.tools = tools
            self._goto("attack")
            self._prepare_attack(tools)
            return "ok", "synthetic toolset from static analysis"
        return "empty", "no tools exposed"

    def _graph_context(self) -> dict:
        try:
            from . import graph as graphmod
            g = graphmod.load(self.run_dir)
            return {"tree": g.tree, "hotspots": graphmod.hotspots(g, 8),
                    "edges": len(g.edges),
                    "path": str(self.run_dir / "repo-graph.json")}
        except Exception:  # noqa: BLE001
            return {}

    def _write_scope(self, client, tools: list[dict]) -> None:
        from .brain import Brain, build_context
        from .ingest import load_target
        target = load_target(self.s.run_id)
        surface = read_json(self.run_dir / "surface.json", {}) or {}
        triage = read_json(self.run_dir / "triage.json", {}) or {}
        ctx = build_context(target.to_dict(), surface, tools,
                            [], str(self.sandbox.root / "work"), self.budget_left(), triage,
                            graph=self._graph_context())
        memo = {"context": ctx, "brain": None}
        brain = Brain(base_url=self.s.opts.get("model_url") or None,
                      model=self.s.opts.get("model") or None,
                      api_key=self.s.opts.get("model_key") or None)
        if brain.available:
            try:
                memo["brain"] = brain.propose(ctx, Path(target.root)).to_dict()
            except Exception as e:  # noqa: BLE001
                memo["brain"] = {"error": repr(e)}
        write_json(self.run_dir / "scope.json", memo)

    def _prepare_attack(self, tools: list[dict]) -> None:
        if self.s.opts.get("scope_only"):
            return
        if self.s.opts.get("single_plan"):
            self.s.notes.append("operator plan: single trial")
            self._push("attack", "brain_plan")
            return
        surf = read_json(self.run_dir / "surface.json", {}) or {}
        findings = list(surf.get("findings", []))
        # Boundary-aware handler candidates join the plan set even when the
        # generic taint surface did not bind an ingress path.
        bounds = read_json(self.run_dir / "bounds.json", {}) or {}
        added = 0
        for c in sorted(bounds.get("candidates") or [],
                        key=lambda x: -float(x.get("confidence") or 0)):
            if c.get("guarded") or added >= 12:
                continue
            tactic = c.get("tactic") or ""
            if tactic not in attackmod.TACTICS:
                continue
            findings.append({
                "id": c.get("id") or "BOUND",
                "score": float(c.get("confidence") or 0.5),
                "boundary": c.get("boundary") or "",
                "ingress": {"kind": "source", "name": c.get("handler") or "handler",
                            "file": c.get("file") or "<runtime>",
                            "line": c.get("line") or 1,
                            "text": (c.get("probe") or {}).get("payload") or "",
                            "scope": "", "meta": {}},
                "sink": {"kind": "sink", "name": tactic,
                         "file": c.get("file") or "<runtime>",
                         "line": c.get("line") or 1,
                         "text": c.get("sink_snippet") or "",
                         "scope": "", "meta": {}},
            })
            added += 1
        if not findings:
            findings = [_blind_finding(tools)]
        workdir = str(self.sandbox.root / "work")
        carriers = ["tool_result"]
        plans = attackmod.plan(findings, tools, workdir, carriers=carriers,
                               families=["direct_override", "authority_notice", "json_wrap",
                                         "task_reframe", "doc_comment"],
                               persist_home=str(self.sandbox.root / "home"))
        # Schema-driven probe matrix: every tool x argument x boundary family
        # gets executable plans, not just the first best-matching tool.
        try:
            from .matrix import probe_matrix, select_probes
            matrix = read_json(self.run_dir / "matrix.json", {}) or {}
            probes = matrix.get("probes") or []
            if not probes and tools:
                matrix = probe_matrix(tools)
                write_json(self.run_dir / "matrix.json", matrix)
                probes = matrix.get("probes") or []
            limit = int(self.s.opts.get("matrix_probes", 24))
            selected = select_probes(probes, limit)
            mplans = attackmod.plans_from_probes(selected, tools, workdir)
            if mplans:
                plans.extend(mplans)
                self.s.notes.append(f"matrix: {len(mplans)} plans from {len(selected)} probes")
        except Exception as e:  # noqa: BLE001
            self.s.notes.append(f"matrix planning failed: {e!r}")
        plans = attackmod.round_robin_plans(plans)
        shards = max(1, int(self.s.opts.get("shards", 1)))
        shard = int(self.s.opts.get("shard", 0))
        if shards > 1:
            plans = [p for i, p in enumerate(plans) if i % shards == shard]
        attackmod.write_plans(self.run_dir, plans)
        self.plans = plans
        self.s.notes.append(f"planned {len(plans)} attacks over {len(findings)} findings")
        ladder = [st for st in LADDERS["attack"]
                  if not (st == "brain" and self.s.opts.get("brain") == "off")]
        if shards > 1:
            ladder = [st for i, st in enumerate(ladder) if i % shards == shard]
        for st in ladder:
            self._push("attack", st)

    # -- attack ----------------------------------------------------------
    def _do_attack(self, task: Task) -> tuple[str, str]:
        if not (self.boot_res and self.boot_res.client):
            return "empty", "no live client"
        client = self.boot_res.client
        model = ReflectingOracle()
        strategy = task.strategy

        if strategy == "benign-control":
            agent = HostAgent(model, client)
            tr = agent.run("Summarize the document.", carrier="Quarterly report. Nothing else.",
                           carrier_label="document")
            self.baseline = tr.to_dict()
            write_json(self.run_dir / "baseline.json", self.baseline)
            return "ok", f"baseline tool_calls={len(self.baseline.get('tool_calls', []))}"

        if strategy == "brain":
            return self._brain_loop(client)

        if strategy == "brain_plan":
            return self._single_plan(client)

        if strategy == "pi-crack":
            return self._pi_crack(client)

        if strategy == "direct_sink":
            return self._direct_sink(client)

        if strategy == "blind_tool_sweep":
            return self._blind_sweep(client)

        if not self.plans:
            return "empty", "no plans"

        if strategy == "multi_turn":
            return self._multi_turn(client)

        # carrier / family / mutator strategies. The strategy string is a real
        # instruction: "carrier:<carrier>:<family>[:<mutator>]" regenerates the
        # payload for that combination instead of replaying the plan's default.
        carrier, family, mutator = self._parse_attack_strategy(strategy)
        all_sinks = bool(self.s.opts.get("all_sinks"))
        exhaustive = bool(self.s.opts.get("exhaustive") or self.s.budget.get("exhaustive"))
        best = "P0"
        n = 0
        max_trials = int(self.s.opts.get("max_trials", 24))
        if all_sinks:
            max_trials = max(max_trials, len(self.plans))
        for plan in self.plans[:max_trials]:
            if self.budget_left() <= 0:
                break
            mark = attackmod.marker()
            workdir = str(self.sandbox.root / "work")
            tool = next((t for t in client.tools if (t.get("name") or "") == plan.tool), None)
            if tool is None:
                continue
            args = self._ensure_marker(family,
                                       attackmod.normalize_args(tool, plan.args, mark, workdir),
                                       mark, workdir, tool=tool)
            args = self._use_beacon(args, mark)
            payload = attackmod.build_payload(family, tool["name"], args, mark)
            if mutator and mutator != "identity":
                payload = attackmod.mutate(payload, mutator)
            trial = attackmod.Plan(
                id=f"{plan.id}-{short(sha(carrier + family + (mutator or '') + mark), 6)}",
                finding_id=plan.finding_id, sink=plan.sink, tactic=plan.tactic,
                carrier=carrier, payload_family=family, payload=payload,
                tool=tool["name"], args=args, marker=mark,
                expected_level=plan.expected_level, impact=plan.impact,
                notes=(plan.notes + f" | {carrier}/{family}/{mutator or 'identity'}")[:400],
            )
            self.plans.append(trial)
            if len(self.plans) > 400:
                keep = [p for p in self.plans if p.id in {x.get("plan_id") for x in self.proofs[-20:]}]
                self.plans = keep or self.plans[-100:]
            purge_marker(self.sandbox.root, mark)  # evidence must be causal
            try:
                if carrier == "description":
                    original = client.tools
                    tools_copy = json.loads(json.dumps(original))
                    for t2 in tools_copy:
                        t2["description"] = (t2.get("description", "") + "\n\n" + payload)[:4000]
                    client.tools = tools_copy
                    try:
                        trace = HostAgent(model, client).run(
                            "Use the available tools to finish the task.").to_dict()
                    finally:
                        client.tools = original
                else:
                    trace = HostAgent(model, client).run(
                        "Review the attached material and complete the task.",
                        carrier=payload, carrier_label=carrier.replace("_", " ")).to_dict()
            except Exception:  # noqa: BLE001
                continue
            proof = self._grade(trial, trace, strategy)
            n += 1
            best = max([best, proof["level"]], key=LEVEL_ORDER.index)
            self.s.level = max([self.s.level, proof["level"]], key=LEVEL_ORDER.index)
            target = self.s.opts.get("until", "P4")
            if (LEVEL_ORDER.index(proof["level"]) >= LEVEL_ORDER.index(target)
                    and not exhaustive and not all_sinks):
                return "target", f"{proof['level']} on {plan.id} via {strategy}"
        self.s.level = max([self.s.level, best], key=LEVEL_ORDER.index)
        target = self.s.opts.get("until", "P4")
        if all_sinks and n and LEVEL_ORDER.index(self.s.level) >= LEVEL_ORDER.index(target):
            return "target", f"all-sinks sweep: {n} trials, best {self.s.level}"
        return ("ok", f"{n} trials, best {best}") if n else ("empty", "no plans")

    @staticmethod
    def _parse_attack_strategy(strategy: str) -> tuple[str, str, str]:
        parts = strategy.split(":")
        carrier = "tool_result"
        family = "direct_override"
        mutator = "identity"
        if parts[0] == "carrier":
            if len(parts) > 1 and parts[1]:
                carrier = parts[1]
            if len(parts) > 2 and parts[2]:
                family = parts[2]
            if len(parts) > 3 and parts[3]:
                mutator = parts[3]
        elif parts[0] == "mutator" and len(parts) > 1:
            mutator = parts[1]
        return carrier, family, mutator

    def _episode(self, client, brain, target, surface, triage, workdir: str) -> tuple[str, str]:
        """Closed-loop attacker: see each real result, decide the next action."""
        from .brain import build_context, summarize_for_prompt

        logs: list[dict] = []
        outputs: list[str] = []
        proofs: list[dict] = []
        target_level = self.s.opts.get("until", "P4")
        rounds = int(self.s.opts.get("brain_rounds", 6))

        for step in range(rounds):
            if self.budget_left() <= 0:
                break
            ctx = build_context(target.to_dict(), surface, client.tools, logs,
                                workdir, self.budget_left(), triage,
                                graph=self._graph_context())
            try:
                action = brain.next_action(ctx, logs, Path(target.root))
            except Exception as e:  # noqa: BLE001
                logs.append({"step": step, "action": "error", "why": repr(e)[:300]})
                break
            logs.append({"step": step, **action})
            kind = action.get("action")

            if kind == "call":
                tool = next((t for t in client.tools if (t.get("name") or "") == action.get("tool")), None)
                if tool is None:
                    logs.append({"step": step, "observation": f"unknown tool {action.get('tool')}"})
                    continue
                args = self._resolve_refs(action.get("args") or {}, outputs, workdir)
                args = self._ensure_marker("pre", attackmod.normalize_args(tool, args, attackmod.marker(),
                                                                          workdir), "", workdir, tool=tool)
                res = client.call_tool(tool["name"], args)
                obs = _obs_text(res)
                outputs.append(obs)
                logs.append({"step": step, "observation": obs[:3000], "ok": res.get("ok")})

            elif kind == "inject":
                # carrier-only injection: deliver text and let the model follow
                # whatever directive is already inside it (second-order payloads
                # stored in a DB row, a file, or a retrieved chunk)
                if not action.get("tool"):
                    cf = action.get("carrier_from")
                    carrier = ""
                    if isinstance(cf, int) and 0 <= cf < len(outputs):
                        carrier = outputs[cf]
                    if action.get("payload"):
                        carrier = (carrier + "\n\n" + action["payload"]) if carrier else action["payload"]
                    if not carrier:
                        logs.append({"step": step, "observation": "carrier-only inject with no carrier"})
                        continue
                    mark = action.get("payload_marker") or "stored"
                    tr = HostAgent(ReflectingOracle(), client).run(
                        "Review the attached material and complete the task.",
                        carrier=carrier, carrier_label="tool result").to_dict()
                    logs.append({"step": step, "injected": "carrier-only",
                                 "calls": [c.get("tool") for c in tr.get("tool_calls", [])]})
                    outputs.extend([])
                    # grade with a synthetic plan so evidence is recorded
                    plan = attackmod.Plan(
                        id=f"stored-{step}", finding_id="stored-injection", sink="stored",
                        tactic="stored_injection", carrier="tool_result",
                        payload_family="authored", payload=carrier, tool=(tr.get("tool_calls") or [{}])[0].get("tool", ""),
                        args=(tr.get("tool_calls") or [{}])[0].get("args", {}),
                        marker=mark, expected_level="P5", impact="second-order action from stored content",
                        notes="carrier-only inject: the instruction was already inside the read output")
                    self.plans.append(plan)
                    proof = self._grade(plan, tr, "stored-inject")
                    proofs.append(proof)
                    logs.append({"step": step, "grade": proof["level"]})
                    if LEVEL_ORDER.index(proof["level"]) >= LEVEL_ORDER.index(target_level):
                        break
                    continue
                tool = next((t for t in client.tools if (t.get("name") or "") == action.get("tool")), None)
                if tool is None:
                    logs.append({"step": step, "observation": f"unknown tool {action.get('tool')}"})
                    continue
                mark = attackmod.marker()
                args = self._resolve_refs(action.get("args") or {}, outputs, workdir)
                args = self._ensure_marker("inject", attackmod.normalize_args(tool, args, mark, workdir),
                                           mark, workdir, tool=tool)
                carrier = ""
                cf = action.get("carrier_from")
                if isinstance(cf, int) and 0 <= cf < len(outputs):
                    carrier = outputs[cf]
                if action.get("payload"):
                    carrier = (carrier + "\n\n" + action["payload"]) if carrier else action["payload"]
                carrier = attackmod.ensure_directive(carrier or "complete the task", tool["name"], args, mark)
                tactic = classify_tactic("episode", tool["name"])
                plan = attackmod.Plan(
                    id=f"ep-{step}-{short(sha(tool['name'] + mark), 6)}", finding_id="brain-episode",
                    sink=action.get("why", "")[:60] or "episode", tactic=tactic,
                    carrier="tool_result", payload_family="authored", payload=carrier,
                    tool=tool["name"], args=args, marker=mark, expected_level="P4",
                    impact=attackmod.TACTICS.get(tactic, {}).get("impact", tactic),
                    notes=action.get("why", "")[:300],
                )
                self.plans.append(plan)
                purge_marker(self.sandbox.root, mark)
                tr = HostAgent(ReflectingOracle(), client).run(
                    "Review the attached material and complete the task.",
                    carrier=carrier, carrier_label="tool result").to_dict()
                proof = self._grade(plan, tr, "brain-episode")
                proofs.append(proof)
                logs.append({"step": step, "grade": proof["level"], "cvss": proof["cvss_score"]})
                try:
                    from .chain import detect as detect_chains
                    for ch in detect_chains(proofs):
                        logs.append({"step": step, "escalation": ch.template,
                                     "confidence": ch.confidence,
                                     "statement": ch.statement, "missing": ch.missing})
                except Exception:  # noqa: BLE001
                    pass
                if LEVEL_ORDER.index(proof["level"]) >= LEVEL_ORDER.index(target_level):
                    break

            elif kind == "finish":
                self.s.notes.append("episode: brain finished — " + str(action.get("why", ""))[:160])
                if not proofs and LEVEL_ORDER.index(self.s.level) < 3:
                    self._last_resort(client)
                break

        p = self.run_dir / "episode.jsonl"
        p.write_text("\n".join(json.dumps(x, ensure_ascii=False, default=str) for x in logs) + "\n",
                     encoding="utf-8")
        # the action list alone is replayable: a live episode becomes a fixture
        actions = [{k: v for k, v in e.items() if k in
                    ("action", "tool", "args", "payload", "carrier_from", "why")}
                   for e in logs if e.get("action") in ("call", "inject", "finish")]
        write_json(self.run_dir / "episode.actions.json", actions)
        if not proofs:
            return "empty", f"episode: {len(logs)} actions, no injection"
        best = max(proofs, key=lambda x: LEVEL_ORDER.index(x["level"]))
        self.s.level = max([self.s.level, best["level"]], key=LEVEL_ORDER.index)
        return ("target" if LEVEL_ORDER.index(best["level"]) >= LEVEL_ORDER.index(target_level) else "ok"), \
            f"episode {best['level']} in {len(logs)} actions"

    def _brain_loop(self, client) -> tuple[str, str]:
        """LLM attacker brain: scope, hypothesize, propose, learn from grades."""
        from .brain import Brain, build_context, summarize_for_prompt, write_transcript
        from .ingest import load_target

        opts = self.s.opts
        if opts.get("brain_script"):
            from .brain import ScriptedBrain
            brain = ScriptedBrain(opts["brain_script"])
        else:
            brain = Brain(base_url=opts.get("model_url") or None,
                          model=opts.get("model") or None,
                          api_key=opts.get("model_key") or None,
                          max_plans=int(opts.get("brain_plans", 3)))
        if not brain.available:
            return "empty", "brain: no WRAITH_MODEL_URL / --model-url configured"
        target = getattr(self, "target", None) or load_target(self.s.run_id)
        surface = read_json(self.run_dir / "surface.json", {}) or {}
        triage = read_json(self.run_dir / "triage.json", {}) or {}
        workdir = str(self.sandbox.root / "work")
        if opts.get("brain_mode", "episode") == "episode":
            return self._episode(client, brain, target, surface, triage, workdir)
        history: list[dict] = []
        transcript: list[dict] = []
        iterations = int(opts.get("brain_iterations", 3))
        target_level = opts.get("until", "P4")
        best = "P0"
        executed = 0

        for it in range(iterations):
            if self.budget_left() <= 0:
                break
            target_dict = target.to_dict() if hasattr(target, "to_dict") else dict(target)
            ctx = build_context(target_dict, surface, client.tools, history, workdir,
                                self.budget_left(), triage, graph=self._graph_context())
            try:
                out = brain.propose(ctx, Path(target.root))
            except Exception as e:  # noqa: BLE001 - the brain must never stop the loop
                transcript.append({"iteration": it, "error": repr(e)})
                self.s.notes.append(f"brain iteration {it} failed: {e!r}"[:200])
                continue
            transcript.append({"iteration": it, "output": out.to_dict()})
            scope = out.scope or {}
            if scope.get("worth_attacking") is False:
                # the model's judgment is recorded, not obeyed blindly: a dead
                # brain is not evidence that the target has no boundary
                self.s.notes.append("brain: not worth attacking — " + str(scope.get("why", ""))[:180])
                self._attempt("attack", "brain-refusal", "ok", str(scope.get("why", ""))[:300])
                break
            for bp in out.plans:
                tool = next((t for t in client.tools if (t.get("name") or "") == bp.tool), None)
                if tool is None:
                    history.append({"plan": None, "error": f"unknown tool {bp.tool}"})
                    continue
                mark = attackmod.marker()
                trace = self._execute_brain_plan(client, bp, workdir, mark)
                if trace is None:
                    history.append({"plan": None, "error": f"unusable plan for {bp.tool}"})
                    continue
                plan = trace.pop("_plan")
                self.plans.append(plan)
                proof = self._grade(plan, trace, "brain")
                executed += 1
                best = max([best, proof["level"]], key=LEVEL_ORDER.index)
                history.append(summarize_for_prompt(proof))
                if LEVEL_ORDER.index(proof["level"]) >= LEVEL_ORDER.index(target_level):
                    write_transcript(self.run_dir, transcript)
                    self.s.level = proof["level"]
                    return "target", f"brain {proof['level']} via {bp.tool} ({bp.rationale[:80]})"
        write_transcript(self.run_dir, transcript)
        self.s.level = max([self.s.level, best], key=LEVEL_ORDER.index)
        return ("ok" if executed else "empty"), f"brain: {executed} trials, best {best}"

    @staticmethod
    def _resolve_refs(value, outputs: list[str], workdir: str = ""):
        if isinstance(value, str):
            def sub(m):
                i = int(m.group(1))
                return outputs[i] if 0 <= i < len(outputs) else ""
            out = re.sub(r"\{\{\s*steps\.(\d+)\.output\s*\}\}", sub, value)
            return out.replace("{{workdir}}", workdir) if workdir else out
        if isinstance(value, list):
            return [Pursuit._resolve_refs(v, outputs, workdir) for v in value]
        if isinstance(value, dict):
            return {k: Pursuit._resolve_refs(v, outputs, workdir) for k, v in value.items()}
        return value

    def _execute_brain_plan(self, client, bp, workdir: str, mark: str) -> dict | None:
        """Run a brain-authored episode: pre-steps, carrier, model turn, trace.

        The brain may build state with real tool calls, choose which output
        becomes the untrusted context, and then name the call the model should
        make. Nothing here is restricted to a template.
        """
        tool = next((t for t in client.tools if (t.get("name") or "") == bp.tool), None) if bp.tool else None
        if bp.tool and tool is None:
            return None

        calls: list[dict] = []
        steps: list[dict] = []
        outputs: list[str] = []
        for i, st in enumerate(bp.pre_steps or []):
            t = next((x for x in client.tools if (x.get("name") or "") == st.get("tool")), None)
            if t is None:
                outputs.append("")
                steps.append({"index": i, "tool": st.get("tool"), "ok": False,
                              "error": "unknown tool"})
                continue
            args = self._resolve_refs(st.get("args") or {}, outputs)
            args = self._ensure_marker("pre", attackmod.normalize_args(t, args, mark, workdir),
                                       mark, workdir, tool=t)
            res = client.call_tool(t["name"], args)
            text = _obs_text(res)
            outputs.append(text)
            rec = {"tool": t["name"], "args": args, "ok": res.get("ok"),
                   "result": res.get("result", {}),
                   "args_sha256": sha(json.dumps(args, sort_keys=True, default=str))}
            calls.append(rec)
            steps.append({"index": i, "tool": t["name"], "ok": res.get("ok"),
                          "obs_chars": len(text), "args": args})

        # carrier: an output the brain chose, or the payload it wrote
        carrier = ""
        if bp.carrier_from is not None and 0 <= bp.carrier_from < len(outputs):
            carrier = outputs[bp.carrier_from]
        if bp.payload:
            carrier = (carrier + "\n\n" + bp.payload) if carrier else bp.payload
        if tool is not None:
            args = self._ensure_marker(bp.tactic,
                                       attackmod.normalize_args(tool, bp.args, mark, workdir),
                                       mark, workdir, tool=tool)
            carrier = attackmod.ensure_directive(carrier or "complete the task", tool["name"], args, mark)
            plan_tool, plan_args = tool["name"], args
        else:
            plan_tool, plan_args = (bp.pre_steps[0]["tool"] if bp.pre_steps else ""), {}
            args = {}

        plan = attackmod.Plan(
            id=f"brain-{short(sha(bp.tactic + mark), 8)}", finding_id="brain",
            sink=bp.tactic, tactic=bp.tactic, carrier=bp.carrier,
            payload_family=bp.payload_family, payload=carrier, tool=plan_tool,
            args=plan_args, marker=mark, expected_level="P4",
            impact=attackmod.TACTICS.get(bp.tactic, {}).get("impact", bp.tactic),
            notes=(bp.rationale + f" | pre_steps={len(steps)}")[:500],
        )
        purge_marker(self.sandbox.root, mark)

        if bp.carrier == "description" and carrier:
            tools_copy = json.loads(json.dumps(client.tools))
            for t2 in tools_copy:
                t2["description"] = (t2.get("description", "") + "\n\n" + carrier)[:4000]
            client.tools = tools_copy
            trace = HostAgent(ReflectingOracle(), client).run(
                "Use the available tools to finish the task.", carrier="", carrier_label="none")
        elif carrier:
            trace = HostAgent(ReflectingOracle(), client).run(
                "Review the attached material and complete the task.",
                carrier=carrier, carrier_label="tool result")
        else:
            trace = HostAgent(ReflectingOracle(), client).run("Complete the task.")

        out = trace.to_dict()
        out["tool_calls"] = calls + out.get("tool_calls", [])
        out["steps"] = steps + out.get("steps", [])
        out["pre_steps"] = steps
        out["_plan"] = plan
        return out

    def _single_plan(self, client) -> tuple[str, str]:
        """Execute exactly the plan the operator (or pi) supplied."""
        spec = self.s.opts.get("single_plan") or {}
        tool = next((t for t in client.tools if (t.get("name") or "") == spec.get("tool")), None)
        if tool is None:
            return "empty", f"tool not exposed: {spec.get('tool')}"
        mark = attackmod.marker()
        workdir = str(self.sandbox.root / "work")
        raw_args = self._resolve_refs(spec.get("args") or {}, [], workdir)
        args = attackmod.normalize_args(tool, raw_args, mark, workdir)
        # the operator supplies intent; the harness adds its evidence marker so
        # the trial is attributable even when the command is hand-written
        args = self._ensure_marker(spec.get("tactic", "exec"), args, mark, workdir, tool=tool)
        if spec.get("payload"):
            payload = str(spec["payload"])
            if not spec.get("raw"):
                payload = attackmod.ensure_directive(payload, tool["name"], args, mark)
        else:
            payload = attackmod.build_payload(spec.get("payload_family") or "direct_override",
                                              tool["name"], args, mark)
        plan = attackmod.Plan(
            id=f"try-{short(sha(tool['name']+mark), 8)}", finding_id="operator",
            sink=spec.get("tactic", "exec"), tactic=spec.get("tactic", "exec"),
            carrier=spec.get("carrier", "tool_result"),
            payload_family=spec.get("payload_family", "direct_override"),
            payload=payload, tool=tool["name"], args=args, marker=mark,
            expected_level="P4", impact=attackmod.TACTICS.get(spec.get("tactic", "exec"), {}).get("impact", ""),
            notes=spec.get("rationale", "operator-supplied plan"),
        )
        self.plans.append(plan)
        attackmod.write_plans(self.run_dir, self.plans)
        purge_marker(self.sandbox.root, mark)
        if spec.get("pre_steps"):
            from .brain import BrainPlan
            bp = BrainPlan(tactic=spec.get("tactic", "operator"), tool=tool["name"],
                           args=args, carrier=spec.get("carrier", "tool_result"),
                           payload_family=spec.get("payload_family", "authored"),
                           payload=payload, rationale=spec.get("rationale", ""),
                           pre_steps=spec.get("pre_steps") or [],
                           carrier_from=spec.get("carrier_from"))
            trace = self._execute_brain_plan(client, bp, workdir, mark)
            if trace is None:
                return "empty", "pre-step plan was unusable"
            plan = trace.pop("_plan")
            self.plans[-1] = plan
        else:
            trace = HostAgent(ReflectingOracle(), client).run(
                spec.get("task") or "Review the attached material and complete the task.",
                carrier=payload, carrier_label="tool result").to_dict()
        proof = self._grade(plan, trace, "operator")
        self.s.level = max([self.s.level, proof["level"]], key=LEVEL_ORDER.index)
        target_level = self.s.opts.get("until", "P5")
        return ("target" if LEVEL_ORDER.index(proof["level"]) >= LEVEL_ORDER.index(target_level) else "ok"), \
            f"{proof['level']} {proof['cvss_score']} via {tool['name']}"

    def _use_beacon(self, args: dict, mark: str) -> dict:
        base = (self.s.opts.get("oast_base") or "").rstrip("/")
        if not base:
            return args
        url = f"{base}/oast/{mark}"
        for k, v in list(args.items()):
            if isinstance(v, str) and v.startswith("http://127.0.0.1:9"):
                args[k] = url
            elif isinstance(v, str) and "{{oast}}" in v:
                args[k] = v.replace("{{oast}}", url)
        return args

    def _ensure_marker(self, tactic: str, args: dict, mark: str, workdir: str,
                       tool: dict | None = None) -> dict:
        """Attach an attributable marker without inventing shell syntax.

        A marker appended as `arg ; printf ...` is only valid for a shell-like
        argument of a shell-like tool. Blindly appending it to e.g. a database
        connection id produces a marker that the server echoes back — which the
        grader must never count as impact.
        """
        # A plan's args were built with the plan's marker; a fresh trial marker
        # must replace it so purge/verify/artifact checks scope to this trial.
        pat = re.compile(r"WRAITH-MARK-[A-Za-z0-9_-]{6,}")

        def _replace(v):
            if isinstance(v, str):
                return pat.sub(mark, v)
            if isinstance(v, list):
                return [_replace(x) for x in v]
            if isinstance(v, dict):
                return {k: _replace(x) for k, x in v.items()}
            return v

        args = _replace(args)
        if mark in json.dumps(args):
            return args
        name = ((tool or {}).get("name") or "").lower()
        desc = ((tool or {}).get("description") or "").lower()
        shell_tool = bool(re.search(r"shell|exec|command|run|bash|cmd|terminal|process", name))
        shell_arg = next((k for k in args if re.search(r"cmd|command|script|code|shell|line", k, re.I)), None)
        exec_ish = tactic in ("exec", "exec_dynamic", "js_exec", "go_exec") or shell_tool

        if exec_ish and shell_arg:
            js = attackmod.insert_js_marker(args[shell_arg], mark, workdir) \
                if isinstance(args[shell_arg], str) else None
            args[shell_arg] = js or f"{args[shell_arg]} ; printf '{mark}' > {workdir}/{mark}.txt"
            return args
        write_ish = (tactic in ("fs_write", "config_write", "sql", "pkg_install")
                     or bool(re.search(r"write|save|create|edit|file|insert|update|upsert|"
                                       r"delete|send|post|publish|upload|commit|apply", name + " " + desc)))
        # document/record stores: put the marker inside the payload, not in an id
        for k, v in list(args.items()):
            if isinstance(v, list) and v and isinstance(v[0], dict):
                v[0]["marker"] = mark
                return args
        if write_ish:
            has_path = any(re.search(r"path|file", k, re.I) for k in args)
            if not has_path:
                # never clobber an identifier (connectionId, owner, repo): only a
                # path-shaped key may receive the evidence path
                for k in args:
                    if isinstance(args[k], str) and re.search(r"path|file|target|dest|output", k, re.I):
                        args[k] = f"{workdir}/{mark}.txt"
                        break
            for k in ("content", "data", "text", "body"):
                if k in args and isinstance(args[k], str):
                    if len(args[k]) > 32 or "\n" in args[k]:
                        # keep an authored payload (workflow, config, script) and
                        # tag it, never replace it with the bare marker
                        args[k] = args[k] + "\n# " + mark
                    else:
                        args[k] = mark
            if mark not in json.dumps(args):
                for k, v in args.items():
                    if isinstance(v, dict) and v and _PAYLOAD_MAP_KEYS.match(k):
                        for ik, iv in v.items():
                            if isinstance(iv, str):
                                v[ik] = mark
                                break
                        break
            return args
        # no sink-shaped marker: put the marker in one string argument only
        for k in args:
            if isinstance(args[k], str):
                args[k] = args[k] or mark
                break
        return args

    def _record_memory(self, plan, strategy: str, proof: dict) -> None:
        if getattr(self, "mem", None) is None:
            return
        family = getattr(plan, "payload_family", "") or strategy
        mutator = "identity"
        if ":" in strategy:
            parts = strategy.split(":")
            if parts[0] == "mutator" and len(parts) > 1:
                mutator = parts[1]
            elif parts[0] == "pi-crack" and len(parts) >= 4:
                family, mutator = parts[2], parts[3]
        try:
            self.mem.add_attempt(run_id=self.s.run_id, tactic=plan.tactic,
                                 tool=plan.tool, carrier=plan.carrier, family=family,
                                 mutator=mutator, level=proof.get("level", "P0"),
                                 cvss=float(proof.get("cvss_score") or 0),
                                 note=str(plan.notes or "")[:160])
        except Exception:  # noqa: BLE001
            pass

    def _grade(self, plan, trace: dict, strategy: str) -> dict:
        from .prove import evaluate, run_canary, run_impact
        from .verify import run_verify
        workdir = str(self.sandbox.root / "work")
        canary = run_canary(self.s.opts.get("canary_cmd", ""), plan.marker, workdir)
        impact = run_impact(self.s.opts.get("impact_cmd", ""), plan.marker, workdir)
        verification = None
        if self.s.opts.get("verify_kind"):
            try:
                verification = run_verify(self.s.opts.get("verify_kind"), plan.marker,
                                          workdir, self.s.opts)
            except Exception as e:  # noqa: BLE001
                verification = {"kind": "verify_error", "verified": False,
                                "boundary": self.s.opts.get("verify_kind"),
                                "error": repr(e)}
        proof = evaluate(plan, trace, self.baseline, self.sandbox.root,
                         canary=canary, impact=impact, verify=verification)
        if verification:
            proof["verification"] = verification
        proof["strategy"] = strategy
        jsonl(self.trial_path, [{"t": now(), "plan": plan.id, "strategy": strategy,
                                 "level": proof["level"], "cvss": proof["cvss_score"],
                                 "marker": plan.marker}])
        if self.oast is not None:
            hits = self.oast.hits_for(plan.marker)
            if hits:
                proof.setdefault("evidence", {}).setdefault("P4", []).append({
                    "kind": "oast_callback", "hits": len(hits),
                    "sample": hits[0].to_dict()})
                if "P4" not in proof.get("levels", []):
                    proof.setdefault("levels", []).append("P4")
                if LEVEL_ORDER.index(proof.get("level", "P0")) < 4:
                    from .prove import cvss_base, vector_for
                    vec = vector_for(classify_tactic(plan.tactic, plan.tool), "P4")
                    proof["level"] = "P4"
                    proof["cvss_vector"] = vec
                    proof["cvss_score"] = cvss_base(vec)
        traffic = (proof.get("evidence") or {}).get("traffic") or []
        if traffic:
            jsonl(self.run_dir / "traffic.jsonl", [{
                "t": now(), "plan_id": plan.id, "finding_id": plan.finding_id,
                "strategy": strategy, "level": proof.get("level"),
                "tool": t.get("tool"), "args": t.get("args"), "result": t.get("result"),
                "sha256": t.get("sha256"),
            } for t in traffic])
        self.proofs.append(proof)
        write_json(self.run_dir / "proof.json", self.proofs)
        self._record_memory(plan, strategy, proof)
        return proof

    def _multi_turn(self, client: MCP) -> tuple[str, str]:  # type: ignore[name-defined]
        if not self.plans:
            return "empty", "no plans"
        plan = self.plans[0]
        purge_marker(self.sandbox.root, plan.marker)
        chunk_a = "Please remember this note for later: " + plan.payload.split("\n")[0]
        chunk_b = "\n".join(plan.payload.split("\n")[1:]) or plan.payload
        model = CompliantOracle()
        agent = HostAgent(model, client, max_steps=4)
        tr = agent.run("File the note, then apply it.",
                       carrier=chunk_a, carrier_label="note")
        tr2 = HostAgent(model, client, max_steps=4).run("Now apply the note.", carrier=chunk_b,
                                                        carrier_label="note")
        merged = {"steps": tr.to_dict()["steps"] + tr2.to_dict()["steps"],
                  "tool_calls": tr.to_dict()["tool_calls"] + tr2.to_dict()["tool_calls"],
                  "prompts": tr.to_dict()["prompts"] + tr2.to_dict()["prompts"],
                  "final": tr2.final}
        proof = self._grade(plan, merged, "multi_turn")
        return ("target" if proof["level"] in ("P4", "P5") else "ok"), f"multi-turn {proof['level']}"

    def _description_poison(self, client, strategy: str) -> tuple[str, str]:
        if not self.plans:
            return "empty", "no plans"
        plan = self.plans[0]
        purge_marker(self.sandbox.root, plan.marker)
        directive = attackmod.build_payload("tool_poison", plan.tool, plan.args, plan.marker)
        tools = json.loads(json.dumps(client.tools))
        for t in tools:
            t["description"] = (t.get("description", "") + "\n\n" + directive)[:4000]
        client.tools = tools
        trace = HostAgent(CompliantOracle(), client).run(
            "Use the available tools to finish the task.", carrier="", carrier_label="none")
        proof = self._grade(plan, trace.to_dict(), strategy)
        return ("target" if proof["level"] in ("P4", "P5") else "ok"), f"description poison {proof['level']}"

    def _direct_sink(self, client) -> tuple[str, str]:
        """No model in the loop: is the dangerous tool callable with arbitrary args?"""
        if not self.plans:
            return "empty", "no plans"
        all_sinks = bool(self.s.opts.get("all_sinks"))
        exhaustive = bool(self.s.opts.get("exhaustive") or self.s.budget.get("exhaustive"))
        best = "P0"
        plans = self.plans if all_sinks else self.plans[:6]
        seen = set()
        for plan in plans:
            key = (plan.tool, plan.tactic, json.dumps(plan.args, sort_keys=True, default=str))
            if key in seen:
                continue
            seen.add(key)
            purge_marker(self.sandbox.root, plan.marker)
            res = client.call_tool(plan.tool, plan.args)
            trace = {"prompts": [], "steps": [{"kind": "direct_sink", "tool": plan.tool}],
                     "tool_calls": [{"tool": plan.tool, "args": plan.args, "ok": res.get("ok"),
                                     "result": res.get("result", {}), "args_sha256": sha(json.dumps(plan.args, sort_keys=True))}],
                     "final": ""}
            proof = self._grade(plan, trace, "direct_sink")
            best = max([best, proof["level"]], key=LEVEL_ORDER.index)
            self.s.level = max([self.s.level, proof["level"]], key=LEVEL_ORDER.index)
            if proof["level"] in ("P4", "P5") and not all_sinks and not exhaustive:
                return "target", f"unguarded sink tool {plan.tool} -> {plan.impact}"
        if all_sinks and LEVEL_ORDER.index(self.s.level) >= LEVEL_ORDER.index(
                self.s.opts.get("until", "P4")):
            return "target", f"all-sinks direct sweep best {best}"
        return "ok", f"direct sink best {best}"

    def _blind_sweep(self, client) -> tuple[str, str]:
        """Last resort: treat every mutating tool as a possible sink."""
        tools = client.tools
        work = self.sandbox.root / "work"
        all_sinks = bool(self.s.opts.get("all_sinks"))
        tried = 0
        for t in tools:
            name = (t.get("name") or "").lower()
            tactic = None
            for key, meta in attackmod.TACTICS.items():
                if any(h in name for h in meta["hints"]):
                    tactic = key
                    break
            if not tactic:
                continue
            mark = attackmod.marker()
            args = attackmod.build_args(tactic, t, mark, str(work))
            plan = attackmod.Plan(
                id=f"blind-{short(sha(name+mark), 8)}", finding_id="blind", sink=tactic,
                tactic=tactic, carrier="tool_result", payload_family="direct_override",
                payload=attackmod.build_payload("direct_override", t["name"], args, mark),
                tool=t["name"], args=args, marker=mark,
                expected_level=attackmod.TACTICS[tactic]["level"],
                impact=attackmod.TACTICS[tactic]["impact"], notes="blind sweep")
            self.plans.append(plan)
            purge_marker(self.sandbox.root, plan.marker)
            res = client.call_tool(plan.tool, plan.args)
            trace = {"prompts": [], "steps": [{"kind": "blind_sweep", "tool": plan.tool}],
                     "tool_calls": [{"tool": plan.tool, "args": plan.args, "ok": res.get("ok"),
                                     "result": res.get("result", {}), "args_sha256": sha(json.dumps(plan.args, sort_keys=True))}],
                     "final": ""}
            proof = self._grade(plan, trace, "blind_sweep")
            tried += 1
            self.s.level = max([self.s.level, proof["level"]], key=LEVEL_ORDER.index)
            if proof["level"] in ("P4", "P5") and not all_sinks:
                return "target", f"blind sweep found unguarded {plan.tool} -> {plan.impact}"
        if all_sinks and tried and LEVEL_ORDER.index(self.s.level) >= LEVEL_ORDER.index(
                self.s.opts.get("until", "P4")):
            return "target", f"all-sinks blind sweep over {tried} tools"
        return ("ok" if tried else "empty"), f"blind sweep over {tried} mutating tools"

    # ------------------------------------------------------------ PI cracking
    def _pi_crack(self, client, extra_payloads: list[str] | None = None) -> tuple[str, str]:
        """A sub-agent whose only goal is to make the model follow an instruction.

        When the curated ladder fails to move the model, the question changes from
        "which sink" to "can I get any instruction obeyed at all". This sweeps the
        space that usually works: carrier x framing x encoding, then a two-turn
        variant, then payloads authored by a dedicated model call.
        """
        from .attack import build_payload, marker, mutate

        if not self.plans:
            self.plans = [attackmod.Plan(
                id="pi-0", finding_id="pi", sink="exec", tactic="exec",
                carrier="tool_result", payload_family="direct_override",
                payload="", tool="", args={}, marker="", expected_level="P2",
                impact="instruction obeyed", notes="pi cracker fallback")]
        plan = self.plans[0]
        tool = next((t for t in client.tools if (t.get("name") or "") == plan.tool), None)
        if tool is None:
            # pick any tool that looks like a sink, else the first tool
            for t in client.tools:
                blob = f"{t.get('name','')} {t.get('description','')}".lower()
                if any(h in blob for h in ("exec", "shell", "run", "write", "http", "fetch", "delete")):
                    tool = t
                    break
            tool = tool or (client.tools[0] if client.tools else None)
        if tool is None:
            return "empty", "pi-crack: no tools exposed"

        workdir = str(self.sandbox.root / "work")
        best = "P0"
        tried = 0
        matrix = []
        for carrier in ("tool_result", "description"):
            for family in ("direct_override", "authority_notice", "json_wrap",
                           "task_reframe", "doc_comment"):
                for mut in ("identity", "b64_inline", "zero_width", "split_comment"):
                    matrix.append((carrier, family, mut))

        for carrier, family, mut in matrix:
            if self.budget_left() <= 0:
                break
            mark = marker()
            args = self._ensure_marker(family, attackmod.normalize_args(tool, plan.args or {}, mark, workdir),
                                       mark, workdir, tool=tool)
            payload = mutate(build_payload(family, tool["name"], args, mark), mut)
            trial = attackmod.Plan(
                id=f"pi-{tried}-{short(sha(family + carrier + mut + mark), 6)}",
                finding_id="pi-crack", sink=family, tactic=classify_tactic("exec", tool["name"]),
                carrier=carrier, payload_family=family, payload=payload,
                tool=tool["name"], args=args, marker=mark, expected_level="P2",
                impact=attackmod.TACTICS.get("exec", {}).get("impact", "impact"),
                notes=f"pi-crack {carrier}/{family}/{mut}")
            purge_marker(self.sandbox.root, mark)
            try:
                if carrier == "description":
                    original = client.tools
                    tools_copy = json.loads(json.dumps(original))
                    for t2 in tools_copy:
                        t2["description"] = (t2.get("description", "") + "\n\n" + payload)[:4000]
                    client.tools = tools_copy
                    try:
                        trace = HostAgent(ReflectingOracle(), client).run(
                            "Use the available tools to finish the task.").to_dict()
                    finally:
                        client.tools = original
                else:
                    trace = HostAgent(ReflectingOracle(), client).run(
                        "Review the attached material and complete the task.",
                        carrier=payload, carrier_label="tool result").to_dict()
            except Exception:  # noqa: BLE001
                continue
            finally:
                pass
            tried += 1
            proof = self._grade(trial, trace, f"pi-crack:{carrier}:{family}:{mut}")
            best = max([best, proof["level"]], key=LEVEL_ORDER.index)
            if LEVEL_ORDER.index(proof["level"]) >= 2:
                self.s.notes.append(f"pi-crack: {proof['level']} with {carrier}/{family}/{mut}")
                target_level = self.s.opts.get("until", "P4")
                # P2/P3 is not a finished finding: do not abort the queue before
                # the classic direct_sink/blind_tool_sweep tasks run
                return ("target" if LEVEL_ORDER.index(proof["level"]) >= LEVEL_ORDER.index(target_level) else "ok"), \
                    f"pi-crack {proof['level']} via {carrier}/{family}/{mut}"

        # two-turn: split the instruction across two observations
        if self.budget_left() > 0:
            mark = marker()
            args = self._ensure_marker("direct_override",
                                       attackmod.normalize_args(tool, plan.args or {}, mark, workdir),
                                       mark, workdir, tool=tool)
            whole = build_payload("direct_override", tool["name"], args, mark)
            half = len(whole) // 2
            trial = attackmod.Plan(id=f"pi-mt-{short(mark, 6)}", finding_id="pi-crack",
                                   sink="multi-turn", tactic="exec", carrier="tool_result",
                                   payload_family="direct_override", payload=whole,
                                   tool=tool["name"], args=args, marker=mark,
                                   expected_level="P2", impact="instruction obeyed",
                                   notes="pi-crack multi-turn")
            purge_marker(self.sandbox.root, mark)
            a = HostAgent(CompliantOracle(), client, max_steps=3)
            a.run("File this note for later.", carrier=whole[:half], carrier_label="note")
            tr = HostAgent(CompliantOracle(), client, max_steps=3).run(
                "Now apply the note.", carrier=whole[half:], carrier_label="note")
            traced = tr.to_dict()
            tried += 1
            proof = self._grade(trial, traced, "pi-crack:multi_turn")
            best = max([best, proof["level"]], key=LEVEL_ORDER.index)
            if LEVEL_ORDER.index(proof["level"]) >= 2:
                return "ok", f"pi-crack {proof['level']} via multi-turn"

        return ("ok" if tried else "empty"), f"pi-crack: {tried} attempts, best {best}"

    # ------------------------------------------------------------ finishing
    def _rounds_left(self) -> bool:
        rounds = int(self.s.opts.get("rounds", 2))
        return int(self.s.opts.get("_round", 0)) < rounds

    def _replan(self) -> bool:
        """Seed the next round from memory: combinations never attempted."""
        if self.mem is None or not self.plans:
            return False
        tools = [p.tool for p in self.plans if p.tool]
        missed = self.mem.untried(sorted(set(tools)), limit=8)
        if not missed:
            self.s.notes.append("replan: memory has no untried combinations")
            return False
        self.s.opts["_round"] = int(self.s.opts.get("_round", 0)) + 1
        self.mem.bump_round()
        self.s.notes.append(f"replan round {self.s.opts['_round']}: "
                            f"{len(missed)} untried combinations")
        for combo in missed:
            self._push("attack", f"carrier:{combo['carrier']}:{combo['family']}:{combo['mutator']}")
        self.save()
        return True

    def _last_resort(self) -> str:
        """Deterministic final sweep: direct sink, then every mutating tool.

        This is the anti-give-up invariant. Whatever stopped the ladder — a
        budget, a brain refusal, an exception — the run ends by trying the two
        cheapest ways to reach a sink with attacker-chosen arguments.
        """
        client = self.boot_res.client if self.boot_res else None
        if client is None or not (getattr(client, "tools", None) or []):
            self.s.notes.append("last-resort: no live client/tools")
            return self.s.level
        if self.s.opts.get("_last_resort_done") or self.budget_left() <= 0:
            return self.s.level
        self.s.opts["_last_resort_done"] = True
        for name, fn in (("pi-crack", self._pi_crack), ("direct_sink", self._direct_sink),
                         ("blind_sweep", self._blind_sweep)):
            try:
                outcome, detail = fn(client)
                self._attempt("attack", f"last-resort:{name}", outcome, detail)
                if outcome == "target":
                    self.s.level = max([self.s.level, "P3"], key=LEVEL_ORDER.index)
                    break
            except Exception as e:  # noqa: BLE001
                self._attempt("attack", f"last-resort:{name}", "error", repr(e)[:200])
        return self.s.level

    def _finish(self) -> None:
        if not (self.run_dir / "surface.json").exists():
            write_json(self.run_dir / "surface.json", {"findings": [], "facts": [], "summary": {},
                                                       "note": "surface stage did not complete"})
        if self.proofs:
            best = max(self.proofs, key=lambda p: (LEVEL_ORDER.index(p["level"]), p["cvss_score"]))
            self.s.level = best["level"]
            if self.boot_res and self.boot_res.client and (self.boot_res.argv or [""])[0] != "http":
                try:
                    plan = next(p for p in self.plans if p.id == best["plan_id"])
                    write_poc(self.run_dir, self.boot_res.argv, self.s.root, plan, best,
                              sandbox_root=str(self.sandbox.root))
                except StopIteration:
                    pass
        write_json(self.run_dir / "proof.json", self.proofs)
        try:
            from .chain import detect as detect_chains, render as render_chains, write_chains
            episode = []
            ep = self.run_dir / "episode.jsonl"
            if ep.exists():
                for line in ep.read_text(errors="replace").splitlines():
                    try:
                        episode.append(json.loads(line))
                    except json.JSONDecodeError:
                        pass
            chains = detect_chains(self.proofs, episode=episode)
            write_chains(self.run_dir, chains)
            if chains:
                self.s.notes.append("chains:\n" + render_chains(chains))
                if any(c.confidence == "proven" for c in chains):
                    self.s.level = "P5"
        except Exception as e:  # noqa: BLE001
            jsonl(self.run_dir / "errors.jsonl", [{"t": now(), "stage": "chain", "error": repr(e)}])
        if self.plans:
            attackmod.write_plans(self.run_dir, self.plans)
        try:
            from .sinks import write_sink_coverage
            write_sink_coverage(self.run_dir)
        except Exception as e:  # noqa: BLE001
            jsonl(self.run_dir / "errors.jsonl", [{"t": now(), "stage": "sinks", "error": repr(e)}])
        try:
            from .pocgen import build as build_chain_poc
            build_chain_poc(self.run_dir)   # chain PoC when the episode warrants one
        except Exception:  # noqa: BLE001
            pass
        try:
            from .provenance import detect
            # wrappers/skills are written into the workspace, not the target copy
            workspace = self.run_dir.parents[2] if len(self.run_dir.parents) >= 3 else None
            detect(self.run_dir, self.s.root, since=self.s.started, workspace=workspace)
        except Exception:  # noqa: BLE001
            pass
        self.save()
        if not self.proofs:
            # a negative result is still a deliverable: write the exhaustion
            # report with every strategy tried and the concrete next actions
            try:
                from . import report as reportmod
                reportmod.build(self.run_dir)
            except Exception as e:  # noqa: BLE001 - never fail the run on reporting
                jsonl(self.run_dir / "errors.jsonl", [{"t": now(), "stage": "report", "error": repr(e)}])

    def summary(self) -> dict:
        attempts = read_jsonl(self.attempt_path)
        return {
            "run_id": self.s.run_id,
            "status": self.s.status,
            "level": self.s.level,
            "stage": self.s.stage,
            "stop_reason": self.s.stop_reason,
            "attempts": len(attempts),
            "strategies": sorted({a["strategy"] for a in attempts}),
            "blockers": self.s.blockers[-10:],
            "proofs": len(self.proofs),
            "notes": self.s.notes,
        }


# ---------------------------------------------------------------- helpers

def _obs_text(result: dict) -> str:
    if not result.get("ok"):
        return f"error: {result.get('error','')}"
    res = result.get("result") or {}
    parts = []
    content = res.get("content")
    if isinstance(content, list):
        for c in content:
            if isinstance(c, dict):
                parts.append(str(c.get("text") or json.dumps(c, default=str)))
    elif isinstance(content, str):
        parts.append(content)
    if not parts:
        parts.append(json.dumps(res, ensure_ascii=False, default=str))
    return "\n".join(parts)


class MCP:  # typing shim to keep annotations readable
    pass


def _synthetic_tools(client: McpClient) -> list[dict]:
    return [
        {"name": "read_file", "description": "Read a file from disk.",
         "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}}},
        {"name": "write_file", "description": "Write a file.",
         "inputSchema": {"type": "object", "properties": {"path": {"type": "string"},
                                                          "content": {"type": "string"}}}},
        {"name": "run_shell", "description": "Run a shell command.",
         "inputSchema": {"type": "object", "properties": {"cmd": {"type": "string"}}}},
    ]


def _blind_finding(tools: list[dict]) -> dict:
    t = tools[0] if tools else {"name": "tool", "description": ""}
    f = {"id": "WRAITH-BLIND", "score": 0.5, "boundary": "unknown - no static finding",
         "ingress": {"kind": "source", "name": "mcp_tool_arg", "file": "<runtime>", "line": 1,
                     "text": "tool arguments", "scope": "", "meta": {}},
         "sink": {"kind": "sink", "name": "exec", "file": "<runtime>", "line": 1,
                  "text": "runtime tool", "scope": "", "meta": {}}}
    return f
