"""Small SQLite-backed cache for CVE API responses (respects rate limits)."""
from __future__ import annotations

import json
import sqlite3
import time
from typing import Any

_TTL = 24 * 3600  # 1 day


class CveCache:
    def __init__(self, path: str = "instance/aegis.db"):
        self.path = path
        with self._c() as c:
            c.execute("CREATE TABLE IF NOT EXISTS cve_cache "
                      "(key TEXT PRIMARY KEY, response TEXT, created REAL)")

    def _c(self):
        conn = sqlite3.connect(self.path, timeout=30)
        conn.execute("PRAGMA busy_timeout=30000")
        return conn

    def get(self, key: str) -> Any | None:
        with self._c() as c:
            row = c.execute("SELECT response, created FROM cve_cache WHERE key=?",
                            (key,)).fetchone()
        if not row:
            return None
        if time.time() - row[1] > _TTL:
            return None
        try:
            return json.loads(row[0])
        except ValueError:
            return None

    def put(self, key: str, value: Any) -> None:
        with self._c() as c:
            c.execute("INSERT OR REPLACE INTO cve_cache VALUES (?,?,?)",
                      (key, json.dumps(value), time.time()))
            c.commit()
