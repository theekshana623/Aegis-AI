"""CISA Known Exploited Vulnerabilities (KEV) catalog.

Downloads the KEV JSON feed (CVEs confirmed exploited in the wild) and lets the
scanner flag any matched CVE as actively exploited — the strongest prioritization
signal. Cached via the shared CveCache; refreshed on a TTL.
"""
from __future__ import annotations

from dataclasses import dataclass

KEV_URL = ("https://www.cisa.gov/sites/default/files/feeds/"
           "known_exploited_vulnerabilities.json")


@dataclass
class KevEntry:
    cve: str
    vendor: str
    product: str
    name: str
    due_date: str


class KevCatalog:
    def __init__(self, session=None, cache=None, timeout: int = 20):
        self._session = session
        self.cache = cache
        self.timeout = timeout
        self._index: dict[str, KevEntry] | None = None

    def _sess(self):
        if self._session is None:
            import requests
            self._session = requests.Session()
        return self._session

    def _load(self) -> dict[str, KevEntry]:
        if self._index is not None:
            return self._index
        data = None
        if self.cache:
            data = self.cache.get("kev:catalog")
        if data is None:
            try:
                r = self._sess().get(KEV_URL, timeout=self.timeout)
                if r.status_code == 200:
                    data = r.json()
                    if self.cache:
                        self.cache.put("kev:catalog", data)
            except Exception:  # noqa: BLE001 — unreachable => empty catalog (no false claims)
                data = None
        self._index = {}
        for v in (data or {}).get("vulnerabilities", []) or []:
            cid = v.get("cveID")
            if cid:
                self._index[cid.upper()] = KevEntry(
                    cve=cid, vendor=v.get("vendorProject", ""), product=v.get("product", ""),
                    name=v.get("vulnerabilityName", ""), due_date=v.get("dueDate", ""))
        return self._index

    def is_known_exploited(self, cve_id: str | None) -> bool:
        if not cve_id:
            return False
        return cve_id.upper() in self._load()

    def entry(self, cve_id: str | None) -> KevEntry | None:
        if not cve_id:
            return None
        return self._load().get(cve_id.upper())

    def count(self) -> int:
        return len(self._load())
