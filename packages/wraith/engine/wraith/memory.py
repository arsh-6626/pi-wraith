"""Persistent attack memory per target: what was tried, what worked, what is left.

ARTEX keeps an exploration graph next to the asset graph; PentAGI keeps
task/subtask/action/memory rows in Postgres. Both let a run continue where the
previous one stopped instead of re-trying the same payloads.

This is the minimal version of that idea for WRAITH: one JSON per target,
attempt-level records, and a query for the untried combinations that the replay
loop uses to rotate strategies.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

from .attack import BODIES, CARRIERS, MUTATORS
from .util import now, read_json, write_json

MEM_DIR = Path(os.environ.get("WRAITH_MEMORY", Path.home() / "wraith" / "memory"))
CARRIER_KEYS = list(CARRIERS) if isinstance(CARRIERS, dict) else list(CARRIERS)
FAMILY_KEYS = list(BODIES)
KEY = re.compile(r"[^a-z0-9._-]+")


def slug_for(target: dict) -> str:
    """Per-target memory key. Run-directory origins all end in /target, so a bare
    basename collides across every repo the fleet touches — that once served a
    todos-server boot hint to a GitHub repo."""
    from .util import read_json
    raw = (target.get("manifest") or {}).get("repo_url") or ""
    origin = target.get("origin") or target.get("root") or "target"
    if not raw:
        p = Path(str(origin))
        for cand in (p / "target.json", p.parent / "target.json"):
            if cand.exists():
                d = read_json(cand, {}) or {}
                raw = (d.get("manifest") or {}).get("repo_url") or d.get("origin") or ""
                if raw:
                    break
    if not raw:
        raw = str(origin)
    name = raw.rstrip("/").split("/")[-1].replace(".git", "")
    name = KEY.sub("-", name.lower()) or "target"
    if name in ("target", "repo", "tmp"):
        name = f"{name}-{KEY.sub('-', raw.lower())[-24:]}"
    return name[:64]


class Memory:
    def __init__(self, key: str, root: Path | None = None):
        self.key = key
        self.dir = root or MEM_DIR
        self.path = self.dir / f"{key}.json"
        self.data = read_json(self.path, {}) or {
            "key": key, "created": now(), "attempts": [], "assets": {}, "rounds": 0}

    # ------------------------------------------------------------ recording
    def add_attempt(self, *, run_id: str, tactic: str, tool: str, carrier: str,
                    family: str, mutator: str, level: str, cvss: float = 0.0,
                    note: str = "") -> None:
        sig = (tool, carrier, family, mutator)
        for a in reversed(self.data["attempts"][-200:]):
            if (a.get("tool"), a.get("carrier"), a.get("family"), a.get("mutator")) == sig \
                    and a.get("level") == level:
                a["hits"] = int(a.get("hits", 1)) + 1
                a["last"] = now()
                self.save()
                return
        self.data["attempts"].append({
            "t": now(), "run": run_id, "tactic": tactic, "tool": tool,
            "carrier": carrier, "family": family, "mutator": mutator,
            "level": level, "cvss": cvss, "note": note[:200], "hits": 1,
        })
        self.data["attempts"] = self.data["attempts"][-400:]
        self.save()

    def add_asset(self, kind: str, name: str) -> None:
        self.data.setdefault("assets", {}).setdefault(kind, [])
        if name not in self.data["assets"][kind]:
            self.data["assets"][kind].append(name)
            self.save()

    def bump_round(self) -> None:
        self.data["rounds"] = int(self.data.get("rounds", 0)) + 1
        self.save()

    def save(self) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        write_json(self.path, self.data)

    # ------------------------------------------------------------ queries
    def tried(self) -> set[tuple[str, str, str, str]]:
        return {(a.get("tool", ""), a.get("carrier", ""), a.get("family", ""),
                 a.get("mutator", "")) for a in self.data["attempts"]}

    def untried(self, tools: list[str], limit: int = 12) -> list[dict]:
        """Carrier x family x mutator combinations not yet attempted."""
        done = self.tried()
        combos = []
        for tool in tools or ["*"]:
            for carrier in CARRIER_KEYS:
                for family in FAMILY_KEYS:
                    for mut in MUTATORS:
                        if (tool, carrier, family, mut) in done:
                            continue
                        if ("*", carrier, family, mut) in done:
                            continue
                        combos.append({"tool": tool, "carrier": carrier,
                                       "family": family, "mutator": mut})
                        if len(combos) >= limit:
                            return combos
        return combos

    def best(self) -> dict:
        levels = {"P0": 0, "P1": 1, "P2": 2, "P3": 3, "P4": 4, "P5": 5}
        return max(self.data["attempts"], key=lambda a: levels.get(a.get("level", "P0"), 0),
                   default={})

    def summary(self) -> dict:
        best = self.best()
        return {"key": self.key, "attempts": len(self.data["attempts"]),
                "rounds": self.data.get("rounds", 0),
                "best_level": best.get("level", "P0"),
                "best_tactic": best.get("tactic", ""),
                "killers": [{"tool": a["tool"], "family": a["family"],
                             "level": a["level"]} for a in self.data["attempts"]
                            if a.get("level", "P0") >= "P3"][:5]}
