"""Durable per-target funnel state and conversion metrics.

Discovery runs are not the whole pipeline: a target moves through
``scouted -> candidates -> proving -> verified -> packaged -> submitted ->
triaged -> closed``.  This module stores that state in SQLite with an atomic
per-target lock so multiple workers cannot spend a target twice, and computes
funnel conversion rates from both state and run directories.
"""
from __future__ import annotations

import os
import sqlite3
import time
from pathlib import Path

from .prove import LEVEL_ORDER
from .util import now, read_json

STAGES = ["scouted", "candidates", "proving", "verified", "packaged",
          "submitted", "triaged", "closed"]

SCHEMA = """
CREATE TABLE IF NOT EXISTS target_state (
  target TEXT PRIMARY KEY,
  repo TEXT,
  archetype TEXT,
  stage TEXT NOT NULL DEFAULT 'scouted',
  run_id TEXT,
  level TEXT,
  gate TEXT,
  prior_art INTEGER DEFAULT 0,
  submitted INTEGER DEFAULT 0,
  report_id TEXT,
  result TEXT,
  notes TEXT,
  updated REAL
);
CREATE TABLE IF NOT EXISTS target_locks (
  target TEXT PRIMARY KEY,
  owner TEXT NOT NULL,
  acquired REAL NOT NULL,
  expires REAL NOT NULL
);
"""

DEFAULT_DB = Path(os.environ.get("WRAITH_STATE", Path.home() / ".wraith" / "state.db"))


def _stage_index(stage: str) -> int:
    return STAGES.index(stage) if stage in STAGES else 0


class TargetStore:
    def __init__(self, path: Path | str | None = None):
        self.path = Path(path or DEFAULT_DB)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(self.path), timeout=30)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        self.db.commit()

    def target_key(self, repo: str) -> str:
        s = (repo or "").strip().lower()
        for prefix in ("https://github.com/", "http://github.com/", "git@github.com:"):
            if s.startswith(prefix):
                s = s[len(prefix):]
                break
        if s.endswith(".git"):
            s = s[:-4]
        return s.strip("/")

    def get(self, repo: str) -> dict | None:
        row = self.db.execute("SELECT * FROM target_state WHERE target=?",
                              (self.target_key(repo),)).fetchone()
        return dict(row) if row else None

    def all(self, stage: str | None = None) -> list[dict]:
        q = "SELECT * FROM target_state"
        args: tuple = ()
        if stage:
            q += " WHERE stage=?"
            args = (stage,)
        q += " ORDER BY updated DESC"
        return [dict(r) for r in self.db.execute(q, args).fetchall()]

    def advance(self, repo: str, stage: str, **fields) -> dict:
        """Upsert a target and move it forward (never silently backwards)."""
        if stage not in STAGES:
            raise ValueError(f"unknown funnel stage: {stage}")
        key = self.target_key(repo)
        cur = self.get(key)
        old_stage = cur["stage"] if cur else None
        if old_stage and _stage_index(stage) < _stage_index(old_stage):
            stage = old_stage
        data = {
            "repo": fields.get("repo", (cur or {}).get("repo") or repo),
            "archetype": fields.get("archetype", (cur or {}).get("archetype") or ""),
            "stage": stage,
            "run_id": fields.get("run_id", (cur or {}).get("run_id") or ""),
            "level": fields.get("level", (cur or {}).get("level") or ""),
            "gate": fields.get("gate", (cur or {}).get("gate") or ""),
            "prior_art": int(fields.get("prior_art",
                                        (cur or {}).get("prior_art") or 0)),
            "submitted": int(fields.get("submitted",
                                        (cur or {}).get("submitted") or 0)),
            "report_id": fields.get("report_id", (cur or {}).get("report_id") or ""),
            "result": fields.get("result", (cur or {}).get("result") or ""),
            "notes": fields.get("notes", (cur or {}).get("notes") or ""),
            "updated": time.time(),
        }
        with self.db:
            self.db.execute(
                """INSERT INTO target_state
                   (target, repo, archetype, stage, run_id, level, gate, prior_art,
                    submitted, report_id, result, notes, updated)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(target) DO UPDATE SET
                     repo=excluded.repo, archetype=excluded.archetype,
                     stage=excluded.stage, run_id=excluded.run_id,
                     level=excluded.level, gate=excluded.gate,
                     prior_art=excluded.prior_art, submitted=excluded.submitted,
                     report_id=excluded.report_id, result=excluded.result,
                     notes=excluded.notes, updated=excluded.updated""",
                (key, data["repo"], data["archetype"], data["stage"], data["run_id"],
                 data["level"], data["gate"], data["prior_art"], data["submitted"],
                 data["report_id"], data["result"], data["notes"], data["updated"]))
        return data

    # ------------------------------------------------------------ locking
    def acquire_lock(self, repo: str, owner: str, ttl: int = 3600) -> bool:
        key = self.target_key(repo)
        now_t = time.time()
        with self.db:
            row = self.db.execute("SELECT * FROM target_locks WHERE target=?",
                                  (key,)).fetchone()
            if row and float(row["expires"]) > now_t and row["owner"] != owner:
                return False
            self.db.execute(
                """INSERT INTO target_locks (target, owner, acquired, expires)
                   VALUES (?,?,?,?)
                   ON CONFLICT(target) DO UPDATE SET
                     owner=excluded.owner, acquired=excluded.acquired,
                     expires=excluded.expires""",
                (key, owner, now_t, now_t + ttl))
        return True

    def release_lock(self, repo: str, owner: str | None = None) -> bool:
        key = self.target_key(repo)
        with self.db:
            if owner:
                cur = self.db.execute("DELETE FROM target_locks WHERE target=? AND owner=?",
                                      (key, owner))
            else:
                cur = self.db.execute("DELETE FROM target_locks WHERE target=?", (key,))
            return cur.rowcount > 0

    def lock_owner(self, repo: str) -> str | None:
        row = self.db.execute("SELECT * FROM target_locks WHERE target=?",
                              (self.target_key(repo),)).fetchone()
        if row and float(row["expires"]) > time.time():
            return row["owner"]
        return None

    def counts(self) -> dict:
        rows = self.db.execute(
            "SELECT stage, COUNT(*) n FROM target_state GROUP BY stage").fetchall()
        out = {s: 0 for s in STAGES}
        for r in rows:
            out[r["stage"]] = r["n"]
        return out


def funnel_metrics(runs_root: Path | None = None, store: TargetStore | None = None) -> dict:
    """Conversion metrics from per-target state and (optionally) run dirs."""
    store = store or TargetStore()
    counts = store.counts()
    targets = store.all()
    submitted = sum(1 for t in targets if t.get("submitted"))
    triaged = sum(1 for t in targets if t.get("stage") in ("triaged", "closed"))
    accepted = sum(1 for t in targets if t.get("result") in ("accepted", "fixed", "cve"))
    runs = []
    if runs_root and Path(runs_root).exists():
        for d in Path(runs_root).iterdir():
            if not d.is_dir():
                continue
            proofs = read_json(d / "proof.json", []) or []
            if not proofs:
                continue
            best = max(proofs, key=lambda p: (
                LEVEL_ORDER.index(p.get("level", "P0")),
                float(p.get("cvss_score") or 0)))
            gate = read_json(d / "disclosure-gate.json", {}) or {}
            prov = read_json(d / "provenance.json", {}) or {}
            disp = read_json(d / "disposition.json", {}) or {}
            runs.append({
                "run_id": d.name,
                "level": best.get("level", "P0"),
                "cvss": float(best.get("cvss_score") or 0),
                "clean": not bool(prov.get("harness_authored")),
                "gate": gate.get("verdict") or "unchecked",
                "submitted": disp.get("current") in ("reported", "acknowledged", "fixed"),
                "stage": disp.get("current") or "open",
            })
    clean = [r for r in runs if r["clean"]]
    p4 = [r for r in clean if LEVEL_ORDER.index(r["level"]) >= 4]
    ready = [r for r in clean if r["gate"] == "ready"]
    metrics = {
        "generated_at": now(),
        "stages": counts,
        "targets": len(targets),
        "submitted": submitted,
        "triaged": triaged,
        "accepted": accepted,
        "conversion": {
            "candidate_to_verified": round(counts["verified"] / max(1, counts["candidates"] + counts["verified"] + counts["proving"]), 3),
            "verified_to_packaged": round(counts["packaged"] / max(1, counts["verified"] + counts["packaged"]), 3),
            "packaged_to_submitted": round(counts["submitted"] / max(1, counts["packaged"] + counts["submitted"]), 3),
            "submitted_to_triaged": round(triaged / max(1, submitted), 3) if submitted else None,
            "runs": len(runs),
            "clean_p4": len(p4),
            "gate_ready": len(ready),
        },
        "runs": {
            "total": len(runs),
            "clean": len(clean),
            "clean_p4_p5": len(p4),
            "gate_ready": len(ready),
            "submitted": sum(1 for r in runs if r["submitted"]),
        },
    }
    return metrics


def render_funnel(metrics: dict) -> str:
    s = metrics.get("stages") or {}
    c = metrics.get("conversion") or {}
    r = metrics.get("runs") or {}
    lines = [
        "target funnel: " + "  ".join(f"{k}={s.get(k, 0)}" for k in STAGES),
        f"submitted={metrics.get('submitted', 0)} triaged={metrics.get('triaged', 0)} "
        f"accepted={metrics.get('accepted', 0)}",
        f"runs: total={r.get('total', 0)} clean={r.get('clean', 0)} "
        f"clean_P4+={r.get('clean_p4_p5', 0)} gate_ready={r.get('gate_ready', 0)} "
        f"submitted={r.get('submitted', 0)}",
        "conversion: " + " ".join(f"{k}={v}" for k, v in c.items()),
    ]
    return "\n".join(lines)
