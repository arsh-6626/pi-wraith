"""Target triage: decide, before spending a run, whether a boundary exists.

Most "working as intended" rejections come from targets that never had a trust
boundary to violate: a local shell tool that says "trusted execution" in its
own README, a single-user utility, an allowlist that already blocks the sink.

This module scores a repository from cheap signals (docs language, listener
presence, sink density, by-design disclaimers) and returns a graded assessment
with reasons. It is advisory: the hunt still runs, but the run records the
assessment so a low-yield result is explained rather than discovered late.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field, asdict
from pathlib import Path

from .util import read_json, walk_code

BOUNDARY_SIGNALS = [
    (r"\bmulti[- ]tenant\b", 12, "multi-tenant: cross-user boundary exists"),
    (r"\btenant\b", 5, "tenant concept in docs"),
    (r"\b(oauth|openid|saml|jwt|bearer|api[ _-]?key)\b", 8, "auth material handled server-side"),
    (r"\b(session|cookie|csrf)\b", 5, "session handling"),
    (r"\b(gateway|proxy|router|relay)\b", 8, "sits between principals"),
    (r"\b(marketplace|plugin|extension)\b", 8, "third-party content enters the product"),
    (r"\b(sandbox|isolat|container|namespace|chroot)\b", 8, "claims isolation"),
    (r"\b(allowed|permitted|restricted) (director|path|command|domain|host)", 10,
     "claims a confinement it must enforce"),
    (r"\b(role|permission|scope|rbac|acl|privilege)\b", 6, "authorization model"),
    (r"\b(upload|attachment|webhook|callback|import)\b", 5, "attacker-supplied bytes ingress"),
    (r"\.well-known/agent-card|agent2agent|\ba2a\b", 8, "A2A agent-to-agent surface"),
    (r"\b(retriev|rag|vector|embedding|knowledge base)\b", 5, "retrieval corpus ingress"),
]

BY_DESIGN_SIGNALS = [
    (r"trusted execution", 18, "documents a trusted-execution contract"),
    (r"trusted (tool|server|code|operator)", 14, "declares the target trusted by design"),
    (r"(does not|doesn't|not) (provide|claim|attempt)[^.]{0,40}(sandbox|isolat)", 14,
     "explicitly disclaims sandboxing"),
    (r"\bby design\b", 8, "by-design language in docs"),
    (r"relies on (the )?(user|operator|agent) to (trust|be trusted)", 12,
     "trust delegated to the operator"),
    (r"arbitrary command", 8, "arbitrary-command behavior documented"),
]

LISTENER_SIGNALS = [
    (r"\buvicorn\b|\bhypercorn\b|\bgunicorn\b|\bhttp\.server\b|\bHTTPServer\b", "python-http"),
    (r"\bflask\b|\bfastapi\b|\bstarlette\b|\bquart\b", "web-framework"),
    (r"\bexpress\(\)|\bfastify\b|\bcreateServer\b|\bBun\.serve\b", "node-http"),
    (r"\bStreamableHTTPServerTransport\b|\bSSEServerTransport\b|\bsse\.(add|create)\b", "mcp-http"),
    (r"\bsocket\.bind\b|\blisten\(", "socket"),
]

DOC_GLOBS = ("README*", "SECURITY*", "docs/*.md", "docs/**/*.md", "*.md")


@dataclass
class Signal:
    name: str
    delta: int
    reason: str
    kind: str = "boundary"


@dataclass
class Assessment:
    target: str
    score: int
    grade: str
    verdict: str          # hunt | cautious | skip
    by_design: bool
    boundaries: list[str] = field(default_factory=list)
    claims: dict = field(default_factory=dict)
    signals: list[dict] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def _read_docs(root: Path, limit: int = 80_000) -> str:
    chunks: list[str] = []
    seen: set[Path] = set()
    for pattern in DOC_GLOBS:
        for p in root.glob(pattern):
            if not p.is_file() or p in seen:
                continue
            seen.add(p)
            try:
                chunks.append(p.read_text(encoding="utf-8", errors="replace")[:20_000])
            except OSError:
                continue
            if sum(len(c) for c in chunks) > limit:
                return "\n".join(chunks)
    return "\n".join(chunks)


def _sink_counts(root: Path) -> dict[str, int]:
    counts = {"exec": 0, "fs": 0, "net": 0, "secret": 0, "deserialize": 0}
    pats = {
        "exec": re.compile(r"(subprocess\.(run|Popen|call)|os\.system|create_subprocess|child_process\.(exec|spawn))"),
        "fs": re.compile(r"(write_text|write_bytes|open\([^)]*['\"][wa]|writeFile|unlink|rmtree)"),
        "net": re.compile(r"(requests\.(post|put)|httpx\.(post|put)|fetch\(|axios\.(post|put)|http\.(Post|NewRequest))"),
        "secret": re.compile(r"(\.ssh/|\.aws/|id_rsa|\.env\b|getenv\(\s*['\"][A-Z_]*(KEY|TOKEN|SECRET))"),
        "deserialize": re.compile(r"(pickle\.loads|yaml\.load\(|marshal\.loads|unserialize)"),
    }
    for p in walk_code(root):
        try:
            src = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for k, rx in pats.items():
            counts[k] += len(rx.findall(src))
    return counts


def assess(root: str | Path, surface: dict | None = None, tools: list[dict] | None = None) -> Assessment:
    root = Path(root)
    docs = _read_docs(root)
    low = docs.lower()
    signals: list[Signal] = []
    boundaries: list[str] = []

    for rx, delta, reason in BOUNDARY_SIGNALS:
        if re.search(rx, low):
            signals.append(Signal(f"boundary:{rx[:24]}", delta, reason))
            boundaries.append(reason)

    by_design = False
    for rx, delta, reason in BY_DESIGN_SIGNALS:
        if re.search(rx, low):
            signals.append(Signal(f"by-design:{rx[:24]}", -delta, reason, kind="by-design"))
            by_design = True

    listeners = sorted({label for rx, label in LISTENER_SIGNALS if re.search(rx, low)})
    if not listeners:
        # fall back to source scanning for a listener
        for p in walk_code(root):
            try:
                src = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for rx, label in LISTENER_SIGNALS:
                if re.search(rx, src):
                    listeners.append(label)
        listeners = sorted(set(listeners))
    if listeners:
        signals.append(Signal("listener", 10, f"listens over {', '.join(listeners)}"))
        boundaries.append("network-reachable service")

    sinks = _sink_counts(root)
    if surface and surface.get("summary"):
        sinks_from_surface = surface["summary"].get("sinks")
        if sinks_from_surface:
            signals.append(Signal("sinks", min(10, int(sinks_from_surface)), f"{sinks_from_surface} sinks found statically"))
    if sinks["exec"]:
        signals.append(Signal("sink:exec", min(10, sinks["exec"]), f"{sinks['exec']} exec-class sinks"))
    if sinks["net"] or sinks["secret"]:
        boundaries.append("data egress / credential access")

    # tool surface: dangerous tools with no guard are the strongest signal
    dangerous = [t for t in (tools or []) if re.search(
        r"(exec|shell|run|write|delete|install|docker|kubectl|http|fetch)", t.get("name", ""), re.I)]
    if dangerous:
        signals.append(Signal("tools:dangerous", min(10, 2 * len(dangerous)),
                              f"{len(dangerous)} mutating/exec tools exposed"))

    score = max(0, min(100, 30 + sum(s.delta for s in signals)))

    # a documented "trusted execution" contract outranks positive doc signals:
    # the vendor has already told you what they consider in-scope.
    strong = any(re.search(rx, low) for rx in (
        r"\bmulti[- ]tenant\b", r"\b(oauth|openid|saml)\b",
        r"\b(gateway|proxy|relay)\b", r"\b(marketplace|plugin|extension)\b",
    )) or bool(listeners) or bool(dangerous)

    if by_design and not strong:
        grade, verdict = "by-design", "skip"
    elif by_design:
        grade, verdict = "by-design", "cautious"
    elif score >= 65:
        grade, verdict = "high", "hunt"
    elif score >= 45:
        grade, verdict = "medium", "cautious"
    else:
        grade, verdict = "low", "cautious"

    # claims: what the vendor says they enforce, and where
    claims_summary = {}
    try:
        from .claims import extract, summarize
        cs = extract(root)
        claims_summary = summarize(cs)
        for kind in claims_summary.get("verifiable", []):
            signals.append(Signal(f"claim:{kind}", 12, f"documents a boundary and enforces it ({kind})"))
            boundaries.append(f"claimed+enforced: {kind}")
        claim_only = [k for k in claims_summary.get("kinds", {})
                      if not claims_summary["kinds"][k]["enforced"]]
        for kind in claim_only:
            signals.append(Signal(f"claim-only:{kind}", 3, f"documents a boundary without enforcement ({kind})"))
    except Exception:  # noqa: BLE001
        claims_summary = {}

    notes = []
    if not boundaries:
        notes.append("no boundary signal: rejections are likely ('no security boundary to cross')")
    if by_design:
        notes.append("docs disclaim a boundary: file only with an explicit deployment argument")
    if not listeners and not dangerous:
        notes.append("no listener and no dangerous tools: at most a P3 on tool arguments")

    if claims_summary and not claims_summary.get("verifiable"):
        notes.append("docs claim boundaries but no enforcement site was found: findings will be policy arguments")
    return Assessment(
        target=str(root), score=score, grade=grade, verdict=verdict,
        by_design=by_design, boundaries=boundaries, claims=claims_summary,
        signals=[asdict(s) for s in signals], notes=notes,
    )


def assess_run(run_dir: Path) -> Assessment:
    target = read_json(run_dir / "target.json", {}) or {}
    surface = read_json(run_dir / "surface.json", {}) or {}
    boot = read_json(run_dir / "boot.json", {}) or {}
    tools = boot.get("tools") or []
    return assess(target.get("root", "."), surface, tools)
