"""SQLite-backed job queue for long-running, resumable campaigns.

ARTEX persists tasks in Postgres and runs worker goroutines per task; PentAGI
persists task/subtask rows and resumes. This is the stdlib version: one SQLite
file, atomic claims, shardable jobs, and a daemon that can be restarted at any
point without losing work.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from pathlib import Path

DEFAULT = Path(os.environ.get("WRAITH_QUEUE", Path.home() / "wraith" / "queue.db"))

SCHEMA = """
CREATE TABLE IF NOT EXISTS jobs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  target TEXT NOT NULL,
  authorized TEXT,
  lab INTEGER DEFAULT 0,
  budget INTEGER DEFAULT 420,
  shard INTEGER DEFAULT 0,
  shards INTEGER DEFAULT 1,
  install INTEGER DEFAULT 0,
  status TEXT DEFAULT 'queued',          -- queued|running|done|failed|cancelled
  run_id TEXT,
  level TEXT,
  cvss REAL,
  worker TEXT,
  attempts INTEGER DEFAULT 0,
  error TEXT,
  created REAL,
  started REAL,
  finished REAL
);
CREATE INDEX IF NOT EXISTS jobs_status ON jobs(status, id);
"""


class Queue:
    def __init__(self, path: Path | str = DEFAULT):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(self.path), timeout=30, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        self.db.commit()
        self._lock = threading.RLock()

    # ------------------------------------------------------------ producer
    def add(self, target: str, *, authorized: str | None = None, lab: bool = False,
            budget: int = 420, shards: int = 1, install: bool = False) -> list[int]:
        ids = []
        with self._lock, self.db:
            for shard in range(max(1, shards)):
                cur = self.db.execute(
                    "INSERT INTO jobs (target, authorized, lab, budget, shard, shards, install, created)"
                    " VALUES (?,?,?,?,?,?,?,?)",
                    (target, authorized, int(lab), budget, shard, max(1, shards), int(install), time.time()))
                ids.append(cur.lastrowid)
        return ids

    # ------------------------------------------------------------ consumer
    def claim(self, worker: str) -> dict | None:
        with self._lock:
            return self._claim_locked(worker)

    def _claim_locked(self, worker: str) -> dict | None:
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row = self.db.execute(
                "SELECT * FROM jobs WHERE status='queued' ORDER BY id LIMIT 1").fetchone()
            if row is None:
                self.db.commit()
                return None
            self.db.execute(
                "UPDATE jobs SET status='running', worker=?, started=?, attempts=attempts+1"
                " WHERE id=? AND status='queued'", (worker, time.time(), row["id"]))
            self.db.commit()
            return dict(row)
        except Exception:
            self.db.rollback()
            raise

    def finish(self, job_id: int, *, status: str, run_id: str | None = None,
               level: str | None = None, cvss: float | None = None, error: str = "") -> None:
        with self._lock, self.db:
            self.db.execute(
                "UPDATE jobs SET status=?, run_id=?, level=?, cvss=?, error=?, finished=?"
                " WHERE id=?", (status, run_id, level, cvss, error[:500], time.time(), job_id))

    def requeue_stale(self, older_than_s: int = 3600) -> int:
        cutoff = time.time() - older_than_s
        with self._lock, self.db:
            cur = self.db.execute(
                "UPDATE jobs SET status='queued', worker=NULL WHERE status='running' AND started<?",
                (cutoff,))
        return cur.rowcount

    # ------------------------------------------------------------ queries
    def list(self, status: str | None = None, limit: int = 50) -> list[dict]:
        q = "SELECT * FROM jobs" + (" WHERE status=?" if status else "") + " ORDER BY id DESC LIMIT ?"
        args = (status, limit) if status else (limit,)
        return [dict(r) for r in self.db.execute(q, args)]

    def stats(self) -> dict:
        rows = self.db.execute("SELECT status, COUNT(*) n FROM jobs GROUP BY status").fetchall()
        return {r["status"]: r["n"] for r in rows}
