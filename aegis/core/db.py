"""SQLite persistence for research sessions, targets, hypotheses, findings, evidence."""
from __future__ import annotations

import json
import sqlite3
import time
from typing import Any

from .models import Target, Hypothesis, Finding, Evidence, Classification, Domain

_SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY, name TEXT, created REAL, config TEXT);
CREATE TABLE IF NOT EXISTS targets (
    id TEXT PRIMARY KEY, session_id TEXT, name TEXT, domain TEXT,
    scope TEXT, authorized INTEGER, commit_sha TEXT, notes TEXT, created REAL);
CREATE TABLE IF NOT EXISTS hypotheses (
    id TEXT PRIMARY KEY, session_id TEXT, target_id TEXT, title TEXT, domain TEXT,
    location TEXT, attacker_input TEXT, execution_path TEXT, preconditions TEXT,
    cwe TEXT, created REAL);
CREATE TABLE IF NOT EXISTS evidence (
    id TEXT PRIMARY KEY, session_id TEXT, kind TEXT, summary TEXT, data TEXT, created REAL);
CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY, session_id TEXT, target_id TEXT, hypothesis_id TEXT,
    title TEXT, domain TEXT, classification TEXT, cwe TEXT, severity TEXT,
    location TEXT, impact TEXT, remediation TEXT, reproduced INTEGER,
    evidence_ids TEXT, created REAL);
CREATE TABLE IF NOT EXISTS logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT, phase TEXT, msg TEXT, created REAL);
"""

_MAX_EVIDENCE = 200_000  # cap stored raw evidence to keep the DB sane


class Store:
    def __init__(self, path: str = "aegis.db"):
        self.conn = sqlite3.connect(path)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(_SCHEMA)
        self.conn.commit()

    # --- sessions ---
    def create_session(self, sid: str, name: str, config: dict[str, Any]) -> None:
        self.conn.execute("INSERT OR REPLACE INTO sessions VALUES (?,?,?,?)",
                          (sid, name, time.time(), json.dumps(config)))
        self.conn.commit()

    def log(self, sid: str, phase: str, msg: str) -> None:
        self.conn.execute("INSERT INTO logs(session_id,phase,msg,created) VALUES (?,?,?,?)",
                          (sid, phase, msg, time.time()))
        self.conn.commit()

    # --- targets ---
    def add_target(self, sid: str, t: Target) -> str:
        self.conn.execute(
            "INSERT OR REPLACE INTO targets VALUES (?,?,?,?,?,?,?,?,?)",
            (t.id, sid, t.name, t.domain.value, json.dumps(t.scope),
             int(t.authorized), t.commit, t.notes, t.created))
        self.conn.commit()
        return t.id

    # --- hypotheses ---
    def add_hypothesis(self, sid: str, h: Hypothesis) -> str:
        self.conn.execute(
            "INSERT OR REPLACE INTO hypotheses VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (h.id, sid, h.target_id, h.title, h.domain.value, h.location,
             h.attacker_input, h.execution_path, h.preconditions, h.cwe, h.created))
        self.conn.commit()
        return h.id

    # --- evidence ---
    def add_evidence(self, sid: str, e: Evidence) -> str:
        self.conn.execute("INSERT OR REPLACE INTO evidence VALUES (?,?,?,?,?,?)",
                          (e.id, sid, e.kind, e.summary, e.data[:_MAX_EVIDENCE], e.created))
        self.conn.commit()
        return e.id

    # --- findings ---
    def add_finding(self, sid: str, f: Finding) -> str:
        self.conn.execute(
            "INSERT OR REPLACE INTO findings VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (f.id, sid, f.target_id, f.hypothesis_id, f.title, f.domain.value,
             f.classification.value, f.cwe, f.severity, f.location, f.impact,
             f.remediation, int(f.reproduced), json.dumps(f.evidence_ids), f.created))
        self.conn.commit()
        return f.id

    def findings(self, sid: str) -> list[dict[str, Any]]:
        rows = self.conn.execute("SELECT * FROM findings WHERE session_id=? ORDER BY created",
                                 (sid,)).fetchall()
        return [dict(r) for r in rows]

    def counts(self, sid: str) -> dict[str, int]:
        rows = self.conn.execute(
            "SELECT classification, COUNT(*) c FROM findings WHERE session_id=? GROUP BY classification",
            (sid,)).fetchall()
        return {r["classification"]: r["c"] for r in rows}

    def close(self) -> None:
        self.conn.close()
