"""Read-only data access for the dashboard.

Opens the engine's SQLite database in read-only mode (``mode=ro``) so the UI can
never alter research data. All shapes mirror ``aegis.core.db``.
"""
from __future__ import annotations

import json
import os
import sqlite3
from typing import Any

# Order used for sorting/legend across the UI.
CLASS_ORDER = ["CONFIRMED", "POTENTIAL", "KNOWN", "UNRESOLVED", "NOT_REACHABLE", "FALSE_POSITIVE"]


def _connect(db_path: str) -> sqlite3.Connection:
    if not os.path.exists(db_path):
        raise FileNotFoundError(
            f"Aegis database not found at {db_path!r}. "
            f"Seed it first: python3 scripts/seed_dashboard_db.py")
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def _rows(conn, sql, args=()) -> list[dict[str, Any]]:
    return [dict(r) for r in conn.execute(sql, args).fetchall()]


class Repo:
    """Read-only repository over an Aegis SQLite database."""

    def __init__(self, db_path: str):
        self.db_path = db_path

    # --- sessions ---
    def sessions(self) -> list[dict[str, Any]]:
        with _connect(self.db_path) as c:
            return _rows(c, "SELECT * FROM sessions ORDER BY created DESC")

    def latest_session(self) -> dict[str, Any] | None:
        s = self.sessions()
        return s[0] if s else None

    def session(self, sid: str) -> dict[str, Any] | None:
        with _connect(self.db_path) as c:
            rows = _rows(c, "SELECT * FROM sessions WHERE id=?", (sid,))
        return rows[0] if rows else None

    # --- targets / findings / evidence ---
    def targets(self, sid: str) -> list[dict[str, Any]]:
        with _connect(self.db_path) as c:
            rows = _rows(c, "SELECT * FROM targets WHERE session_id=? ORDER BY created", (sid,))
        for r in rows:
            try:
                r["scope"] = json.loads(r.get("scope") or "[]")
            except (ValueError, TypeError):
                r["scope"] = []
            r["authorized"] = bool(r.get("authorized"))
        return rows

    def findings(self, sid: str) -> list[dict[str, Any]]:
        with _connect(self.db_path) as c:
            rows = _rows(c, "SELECT * FROM findings WHERE session_id=? ORDER BY created", (sid,))
        for r in rows:
            r["reproduced"] = bool(r.get("reproduced"))
            try:
                r["evidence_ids"] = json.loads(r.get("evidence_ids") or "[]")
            except (ValueError, TypeError):
                r["evidence_ids"] = []
        rows.sort(key=lambda f: CLASS_ORDER.index(f["classification"])
                  if f["classification"] in CLASS_ORDER else 99)
        return rows

    def finding(self, fid: str) -> dict[str, Any] | None:
        with _connect(self.db_path) as c:
            rows = _rows(c, "SELECT * FROM findings WHERE id=?", (fid,))
        if not rows:
            return None
        r = rows[0]
        r["reproduced"] = bool(r.get("reproduced"))
        try:
            r["evidence_ids"] = json.loads(r.get("evidence_ids") or "[]")
        except (ValueError, TypeError):
            r["evidence_ids"] = []
        return r

    def evidence(self, ids: list[str]) -> list[dict[str, Any]]:
        if not ids:
            return []
        qs = ",".join("?" * len(ids))
        with _connect(self.db_path) as c:
            return _rows(c, f"SELECT * FROM evidence WHERE id IN ({qs}) ORDER BY created", tuple(ids))

    def counts(self, sid: str) -> dict[str, int]:
        with _connect(self.db_path) as c:
            rows = c.execute(
                "SELECT classification, COUNT(*) c FROM findings WHERE session_id=? "
                "GROUP BY classification", (sid,)).fetchall()
        return {r["classification"]: r["c"] for r in rows}

    def logs(self, sid: str, limit: int = 100) -> list[dict[str, Any]]:
        with _connect(self.db_path) as c:
            return _rows(c, "SELECT * FROM logs WHERE session_id=? ORDER BY created DESC LIMIT ?",
                         (sid, limit))
