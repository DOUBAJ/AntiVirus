"""SQLite storage: scans, results, threats, actions, updates, errors, settings.

Thread-safe (one connection guarded by a lock, WAL journal). Only non-clean results
are stored per file (threats, errors, skipped) plus exact counters per scan, so a full
disk scan does not create a multi-gigabyte database.
"""
from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from doubaj.core.models import FileResult, ScanType, Verdict

SCHEMA_VERSION = 1

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_type TEXT NOT NULL,
    targets TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    state TEXT NOT NULL,
    files_scanned INTEGER NOT NULL DEFAULT 0,
    threats INTEGER NOT NULL DEFAULT 0,
    errors INTEGER NOT NULL DEFAULT 0,
    skipped INTEGER NOT NULL DEFAULT 0,
    duration REAL NOT NULL DEFAULT 0,
    engine TEXT
);
CREATE TABLE IF NOT EXISTS scan_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    path TEXT NOT NULL,
    verdict TEXT NOT NULL,
    size INTEGER,
    detail TEXT,
    scanned_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS threats (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER REFERENCES scans(id) ON DELETE SET NULL,
    source TEXT NOT NULL,
    path TEXT NOT NULL,
    name TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    engine TEXT NOT NULL,
    confirmed INTEGER NOT NULL,
    verdict TEXT NOT NULL,
    detected_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'detected',
    quarantine_id TEXT
);
CREATE TABLE IF NOT EXISTS actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    detail TEXT,
    user_confirmed INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS updates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    component TEXT NOT NULL,
    success INTEGER NOT NULL,
    version TEXT,
    message TEXT
);
CREATE TABLE IF NOT EXISTS errors (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    source TEXT NOT NULL,
    message TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_threats_status ON threats(status);
CREATE INDEX IF NOT EXISTS idx_results_scan ON scan_results(scan_id);
"""

THREAT_STATUSES = {"detected", "quarantined", "restored", "deleted", "ignored", "false_positive"}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Database:
    def __init__(self, path: Path | str):
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.path, check_same_thread=False, timeout=30)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        with self._lock:
            self._conn.execute("PRAGMA foreign_keys = ON")
            if self.path != ":memory:":
                self._conn.execute("PRAGMA journal_mode = WAL")
            self._conn.executescript(SCHEMA)
            self._conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @contextmanager
    def _tx(self):
        with self._lock:
            try:
                yield self._conn
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

    def _all(self, sql: str, params: Iterable[Any] = ()) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self._conn.execute(sql, tuple(params)).fetchall()]

    def integrity_ok(self) -> bool:
        with self._lock:
            return self._conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"

    # ------------------------------------------------------------- scans
    def start_scan(self, scan_type: ScanType, targets: list[str], engine: str = "") -> int:
        with self._tx() as c:
            cur = c.execute("INSERT INTO scans(scan_type, targets, started_at, state, engine) "
                            "VALUES (?,?,?,?,?)",
                            (scan_type.value, json.dumps(targets, ensure_ascii=False), now_iso(),
                             "running", engine))
            return cur.lastrowid

    def add_result(self, scan_id: int, r: FileResult, source: str = "scan") -> None:
        """Store a non-clean result; threats also go to the threats table."""
        if r.verdict == Verdict.CLEAN:
            return
        detail = r.error or ", ".join(d.name for d in r.detections)
        with self._tx() as c:
            c.execute("INSERT INTO scan_results(scan_id, path, verdict, size, detail, scanned_at) "
                      "VALUES (?,?,?,?,?,?)",
                      (scan_id, r.path, r.verdict.value, r.size, detail, r.scanned_at.isoformat(timespec="seconds")))
        if r.is_threat:
            self.add_threat(r, source=source, scan_id=scan_id)

    def finish_scan(self, scan_id: int, summary) -> None:
        with self._tx() as c:
            c.execute("UPDATE scans SET finished_at=?, state=?, files_scanned=?, threats=?, errors=?, "
                      "skipped=?, duration=? WHERE id=?",
                      (now_iso(), summary.state, summary.files_scanned, len(summary.threats),
                       len(summary.errors), len(summary.skipped), round(summary.duration, 2), scan_id))

    def scans(self, limit: int = 500) -> list[dict]:
        return self._all("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,))

    def scan_results(self, scan_id: int) -> list[dict]:
        return self._all("SELECT * FROM scan_results WHERE scan_id=? ORDER BY id", (scan_id,))

    # ------------------------------------------------------------- threats
    def add_threat(self, r: FileResult, source: str, scan_id: int | None = None) -> int:
        d = r.detections[0]
        with self._tx() as c:
            cur = c.execute(
                "INSERT INTO threats(scan_id, source, path, name, category, severity, engine, confirmed, "
                "verdict, detected_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (scan_id, source, r.path, d.name, d.category.value, d.severity.value, d.engine,
                 int(d.confirmed), r.verdict.value, r.scanned_at.isoformat(timespec="seconds")))
            return cur.lastrowid

    def set_threat_status(self, threat_id: int, status: str, quarantine_id: str | None = None) -> None:
        if status not in THREAT_STATUSES:
            raise ValueError(f"statut inconnu: {status}")
        with self._tx() as c:
            c.execute("UPDATE threats SET status=?, quarantine_id=COALESCE(?, quarantine_id) WHERE id=?",
                      (status, quarantine_id, threat_id))

    def threats(self, status: str | None = None) -> list[dict]:
        if status:
            return self._all("SELECT * FROM threats WHERE status=? ORDER BY id DESC", (status,))
        return self._all("SELECT * FROM threats ORDER BY id DESC")

    def threat_counts_by_category(self) -> dict[str, int]:
        return {r["category"]: r["n"] for r in
                self._all("SELECT category, COUNT(*) n FROM threats GROUP BY category ORDER BY n DESC")}

    # ------------------------------------------------------------- actions / updates / errors
    def log_action(self, action: str, target: str, detail: str = "", user_confirmed: bool = False) -> None:
        with self._tx() as c:
            c.execute("INSERT INTO actions(at, action, target, detail, user_confirmed) VALUES (?,?,?,?,?)",
                      (now_iso(), action, target, detail, int(user_confirmed)))

    def actions(self) -> list[dict]:
        return self._all("SELECT * FROM actions ORDER BY id DESC")

    def log_update(self, component: str, success: bool, version: str = "", message: str = "") -> None:
        with self._tx() as c:
            c.execute("INSERT INTO updates(at, component, success, version, message) VALUES (?,?,?,?,?)",
                      (now_iso(), component, int(success), version, message))

    def updates(self) -> list[dict]:
        return self._all("SELECT * FROM updates ORDER BY id DESC")

    def last_successful_update(self, component: str) -> dict | None:
        rows = self._all("SELECT * FROM updates WHERE component=? AND success=1 ORDER BY id DESC LIMIT 1",
                         (component,))
        return rows[0] if rows else None

    def log_error(self, source: str, message: str) -> None:
        with self._tx() as c:
            c.execute("INSERT INTO errors(at, source, message) VALUES (?,?,?)", (now_iso(), source, message))

    def errors(self) -> list[dict]:
        return self._all("SELECT * FROM errors ORDER BY id DESC")

    # ------------------------------------------------------------- settings
    def set_setting(self, key: str, value: Any) -> None:
        with self._tx() as c:
            c.execute("INSERT INTO settings(key, value) VALUES (?,?) "
                      "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                      (key, json.dumps(value, ensure_ascii=False)))

    def get_setting(self, key: str, default: Any = None) -> Any:
        rows = self._all("SELECT value FROM settings WHERE key=?", (key,))
        return json.loads(rows[0]["value"]) if rows else default

    # ------------------------------------------------------------- dashboard
    def stats(self) -> dict:
        with self._lock:
            c = self._conn
            files = c.execute("SELECT COALESCE(SUM(files_scanned),0) FROM scans").fetchone()[0]
            threats = c.execute("SELECT COUNT(*) FROM threats").fetchone()[0]
            quarantined = c.execute("SELECT COUNT(*) FROM threats WHERE status='quarantined'").fetchone()[0]
            last_scan = c.execute("SELECT finished_at FROM scans WHERE finished_at IS NOT NULL "
                                  "ORDER BY id DESC LIMIT 1").fetchone()
        last_db = self.last_successful_update("clamav")
        return {"files_scanned": files, "threats": threats, "quarantined": quarantined,
                "last_scan": last_scan[0] if last_scan else None,
                "last_clamav_update": last_db["at"] if last_db else None}
