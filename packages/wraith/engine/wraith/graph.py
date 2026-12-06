"""Repository graph served to the attacker while it reasons.

The brain should not re-read files to rediscover structure on every turn. This
builds a compact graph once per run — files, the scopes they define, call edges,
and where sources/sinks live — and exposes cheap queries the planner can ask
for during inference (`graph.hotspots`, `graph.neighbors`, `graph.paths`).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from .util import read_json, write_json


@dataclass
class RepoGraph:
    nodes: dict[str, dict] = field(default_factory=dict)      # file -> {scopes, sources, sinks, kinds}
    edges: list[dict] = field(default_factory=list)           # {src, dst, via}
    tree: str = ""

    def to_dict(self) -> dict:
        return {"nodes": self.nodes, "edges": self.edges, "tree": self.tree}


def build(surface: dict) -> RepoGraph:
    g = RepoGraph()
    scope_file: dict[str, str] = {}
    for f in surface.get("facts") or []:
        path = f.get("file") or ""
        if not path:
            continue
        n = g.nodes.setdefault(path, {"scopes": [], "sources": 0, "sinks": 0, "contexts": 0,
                                      "kinds": []})
        kind = f.get("kind")
        if kind == "source":
            n["sources"] += 1
        elif kind == "sink":
            n["sinks"] += 1
            if f.get("name") not in n["kinds"]:
                n["kinds"].append(f.get("name"))
        elif kind == "context":
            n["contexts"] += 1
        scope = f.get("scope")
        if scope:
            scope_file.setdefault(scope, path)
            if scope not in n["scopes"]:
                n["scopes"].append(scope)

    for scope, callees in (surface.get("call_graph") or {}).items():
        src_file = scope_file.get(scope)
        for callee in callees:
            dst_file = scope_file.get(callee)
            if src_file and dst_file:
                g.edges.append({"src": src_file, "dst": dst_file, "via": f"{scope}->{callee}"})
    g.tree = _tree(g)
    return g


def _tree(g: RepoGraph, max_lines: int = 80) -> str:
    """A readable project tree with per-file source/sink markers."""
    by_dir: dict[str, list[str]] = {}
    for path in sorted(g.nodes):
        d = str(Path(path).parent)
        by_dir.setdefault("." if d == "" else d, []).append(path)
    lines: list[str] = []
    for d in sorted(by_dir):
        lines.append(f"{d}/")
        for path in by_dir[d][:12]:
            n = g.nodes[path]
            marks = []
            if n["sources"]:
                marks.append(f"src:{n['sources']}")
            if n["sinks"]:
                marks.append(f"sink:{n['sinks']}({','.join(n['kinds'][:3])})")
            if n["contexts"]:
                marks.append(f"ctx:{n['contexts']}")
            lines.append(f"  {Path(path).name:<34} {' '.join(marks)}")
        if len(lines) > max_lines:
            lines.append("  …")
            break
    return "\n".join(lines)


def hotspots(g: RepoGraph, limit: int = 12) -> list[dict]:
    rows = []
    for path, n in g.nodes.items():
        score = 2 * n["sinks"] + n["sources"] + n["contexts"]
        if score:
            rows.append({"file": path, "score": score, "sinks": n["kinds"],
                         "sources": n["sources"], "contexts": n["contexts"]})
    rows.sort(key=lambda r: -r["score"])
    return rows[:limit]


def sinks(g: RepoGraph) -> list[dict]:
    return [{"file": p, "kinds": n["kinds"]} for p, n in g.nodes.items() if n["sinks"]]


def sources(g: RepoGraph) -> list[dict]:
    return [{"file": p, "count": n["sources"]} for p, n in g.nodes.items() if n["sources"]]


def neighbors(g: RepoGraph, node: str, limit: int = 20) -> list[str]:
    """Files connected to `node` in either direction (substring match)."""
    out: list[str] = []
    for e in g.edges:
        if node in e["src"] and e["dst"] not in out:
            out.append(e["dst"])
        elif node in e["dst"] and e["src"] not in out:
            out.append(e["src"])
        if len(out) >= limit:
            break
    return out


def paths(g: RepoGraph, needle: str, limit: int = 6, depth: int = 6) -> list[list[str]]:
    """Shortest chains from a file matching `needle` to any sink file."""
    sink_files = {p for p, n in g.nodes.items() if n["sinks"]}
    starts = [p for p in g.nodes if needle in p]
    adj: dict[str, list[str]] = {}
    for e in g.edges:
        adj.setdefault(e["src"], []).append(e["dst"])
    found: list[list[str]] = []
    for s in starts:
        frontier = [(s, [s])]
        seen = {s}
        for _ in range(depth):
            nxt = []
            for node, path in frontier:
                if node in sink_files and len(path) > 1:
                    found.append(path)
                    break
                for c in adj.get(node, []):
                    if c in seen:
                        continue
                    seen.add(c)
                    nxt.append((c, path + [c]))
            if found and len(found) >= limit:
                break
            frontier = nxt
        if len(found) >= limit:
            break
    return found[:limit]


def save(g: RepoGraph, run_dir: Path) -> Path:
    p = run_dir / "repo-graph.json"
    write_json(p, g.to_dict())
    return p


def load(run_dir: Path) -> RepoGraph:
    d = read_json(run_dir / "repo-graph.json", {}) or {}
    return RepoGraph(nodes=d.get("nodes") or {}, edges=d.get("edges") or [], tree=d.get("tree") or "")


def query(g: RepoGraph, q: str) -> str:
    """Answer a planner's graph question in one line-per-item form."""
    q = (q or "").strip()
    low = q.lower()
    if low in ("sinks", "list sinks"):
        return "\n".join(f"{s['file']}: {', '.join(s['kinds'])}" for s in sinks(g)) or "no sinks"
    if low.startswith("hot"):
        return "\n".join(f"{h['file']}  score={h['score']} sinks={h['sinks']} src={h['sources']}"
                         for h in hotspots(g))
    if low.startswith("neighbors:") or low.startswith("neighbours:"):
        node = q.split(":", 1)[1].strip()
        return "\n".join(neighbors(g, node)) or f"no edges for {node}"
    if low.startswith("paths:"):
        needle = q.split(":", 1)[1].strip()
        return "\n".join(" -> ".join(p) for p in paths(g, needle)) or f"no path from {needle}"
    if low.startswith("tree"):
        sub = q.split(":", 1)[1].strip() if ":" in q else ""
        if not sub:
            return g.tree
        return "\n".join(l for l in g.tree.splitlines() if sub in l) or f"no entries matching {sub}"
    hits = [l for l in g.tree.splitlines() if low in l.lower()]
    if hits:
        return "\n".join(hits[:40])
    return (f"unknown query {q!r}. try: sinks | hotspots | neighbors:<file> | "
            f"paths:<file> | tree[:<dir>]")
