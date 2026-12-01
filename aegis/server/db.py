"""Platform persistence: users, research jobs, job logs.

Shares the same SQLite file as the engine's ``aegis.core.db.Store`` (so jobs,
findings and evidence live together) but owns only the additive ``users`` / ``jobs``
/ ``job_logs`` tables. Uses short-lived connections (one per call) with WAL so Flask
request threads and background job workers can read/write concurrently.
"""
from __future__ import annotations

import contextlib
import sqlite3
import time
import uuid
from typing import Any

_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY, username TEXT UNIQUE, email TEXT,
    password_hash TEXT, role TEXT, created REAL);
CREATE TABLE IF NOT EXISTS jobs (
    id TEXT PRIMARY KEY, user_id TEXT, kind TEXT, target TEXT, filename TEXT,
    sha256 TEXT, profile TEXT, status TEXT, stage TEXT, progress INTEGER,
    session_id TEXT, created REAL, started REAL, finished REAL, error TEXT);
CREATE TABLE IF NOT EXISTS job_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT, job_id TEXT, ts REAL, level TEXT, msg TEXT);
"""

JOB_STATUSES = ("queued", "running", "done", "failed", "cancelled")


def _id() -> str:
    return uuid.uuid4().hex[:12]


class PlatformStore:
    def __init__(self, path: str = "instance/aegis.db"):
        self.path = path
        with self._conn() as c:
            c.executescript(_SCHEMA)

    @contextlib.contextmanager
    def _conn(self):
        conn = sqlite3.connect(self.path, timeout=30)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA busy_timeout=30000")
            yield conn
            conn.commit()
        finally:
            conn.close()

    # --- users ---
    def create_user(self, username: str, email: str, password_hash: str,
                    role: str = "researcher") -> str:
        uid = _id()
        with self._conn() as c:
            c.execute("INSERT INTO users VALUES (?,?,?,?,?,?)",
                      (uid, username, email, password_hash, role, time.time()))
        return uid

    def user_by_name(self, username: str) -> dict[str, Any] | None:
        with self._conn() as c:
            r = c.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        return dict(r) if r else None

    def user_by_id(self, uid: str) -> dict[str, Any] | None:
        with self._conn() as c:
            r = c.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
        return dict(r) if r else None

    def user_count(self) -> int:
        with self._conn() as c:
            return c.execute("SELECT COUNT(*) n FROM users").fetchone()["n"]

    # --- jobs ---
    def create_job(self, user_id: str, kind: str, target: str, *, filename: str = "",
                   sha256: str = "", profile: str = "default", session_id: str = "") -> str:
        jid = _id()
        with self._conn() as c:
            c.execute("INSERT INTO jobs VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                      (jid, user_id, kind, target, filename, sha256, profile,
                       "queued", "queued", 0, session_id, time.time(), None, None, None))
        return jid

    def update_job(self, job_id: str, **fields) -> None:
        if not fields:
            return
        cols = ", ".join(f"{k}=?" for k in fields)
        with self._conn() as c:
            c.execute(f"UPDATE jobs SET {cols} WHERE id=?", (*fields.values(), job_id))

    def job(self, job_id: str) -> dict[str, Any] | None:
        with self._conn() as c:
            r = c.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
        return dict(r) if r else None

    def jobs_for(self, user_id: str, limit: int = 100) -> list[dict[str, Any]]:
        with self._conn() as c:
            rows = c.execute("SELECT * FROM jobs WHERE user_id=? ORDER BY created DESC LIMIT ?",
                             (user_id, limit)).fetchall()
        return [dict(r) for r in rows]

    def job_owned_by(self, job_id: str, user_id: str) -> bool:
        j = self.job(job_id)
        return bool(j and j["user_id"] == user_id)

    # --- job logs ---
    def add_log(self, job_id: str, level: str, msg: str) -> None:
        with self._conn() as c:
            c.execute("INSERT INTO job_logs(job_id,ts,level,msg) VALUES (?,?,?,?)",
                      (job_id, time.time(), level, msg))

    def logs_for(self, job_id: str, limit: int = 500) -> list[dict[str, Any]]:
        with self._conn() as c:
            rows = c.execute("SELECT * FROM job_logs WHERE job_id=? ORDER BY ts LIMIT ?",
                             (job_id, limit)).fetchall()
        return [dict(r) for r in rows]

    # --- cross-table reads (engine tables live in the same DB file) ---
    def evidence_for_session(self, session_id: str, limit: int = 1000) -> list[dict[str, Any]]:
        with self._conn() as c:
            try:
                rows = c.execute("SELECT * FROM evidence WHERE session_id=? ORDER BY created LIMIT ?",
                                 (session_id, limit)).fetchall()
            except sqlite3.OperationalError:
                return []
        return [dict(r) for r in rows]
