"""NVD 2.0 client — look up CVEs by id or by product+version keyword.

Used for (a) direct CVE-id lookups in chat, and (b) firmware version-string candidate
matching. NVD without an API key is rate-limited (5 req / 30s); we back off and cache.
A pluggable ``session`` lets tests inject a fake transport.
"""
from __future__ import annotations

import os
import time
from dataclasses import dataclass, field

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"


@dataclass
class NvdCve:
    cve: str
    summary: str
    severity: str
    cvss: float | None
    source: str = "NVD"
    cpe_matches: list[str] = field(default_factory=list)


def _metric(metrics: dict) -> tuple[str, float | None]:
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        arr = metrics.get(key) or []
        if arr:
            data = arr[0].get("cvssData", {})
            score = data.get("baseScore")
            sev = (arr[0].get("baseSeverity") or data.get("baseSeverity")
                   or "").lower() or "unknown"
            return sev, score
    return "unknown", None


def _parse(item: dict) -> NvdCve:
    c = item.get("cve", item)
    cid = c.get("id", "?")
    descs = c.get("descriptions", [])
    summary = next((d["value"] for d in descs if d.get("lang") == "en"), "")[:300]
    sev, score = _metric(c.get("metrics", {}))
    return NvdCve(cve=cid, summary=summary, severity=sev, cvss=score)


class NvdClient:
    def __init__(self, session=None, cache=None, api_key: str | None = None, timeout: int = 20):
        self._session = session
        self.cache = cache
        self.api_key = api_key or os.environ.get("NVD_API_KEY")
        self.timeout = timeout

    def _sess(self):
        if self._session is None:
            import requests
            self._session = requests.Session()
        return self._session

    def _headers(self):
        return {"apiKey": self.api_key} if self.api_key else {}

    def _get(self, params: dict) -> dict:
        r = self._sess().get(NVD_API, params=params, headers=self._headers(), timeout=self.timeout)
        if r.status_code == 403 and not self.api_key:
            time.sleep(6)  # unauthenticated rate limit backoff
            r = self._sess().get(NVD_API, params=params, headers=self._headers(), timeout=self.timeout)
        return r.json() if r.status_code == 200 else {}

    def by_id(self, cve_id: str) -> NvdCve | None:
        key = f"nvd:id:{cve_id}"
        if self.cache and (c := self.cache.get(key)) is not None:
            return NvdCve(**c) if c else None
        try:
            data = self._get({"cveId": cve_id})
        except Exception:  # noqa: BLE001
            return None
        vulns = data.get("vulnerabilities") or []
        res = _parse(vulns[0]) if vulns else None
        if self.cache:
            self.cache.put(key, res.__dict__ if res else {})
        return res

    def search(self, product: str, version: str, limit: int = 5) -> list[NvdCve]:
        """Keyword search product+version. Candidates only — must be verified."""
        key = f"nvd:kw:{product}:{version}"
        if self.cache and (c := self.cache.get(key)) is not None:
            return [NvdCve(**x) for x in c]
        params = {"keywordSearch": f"{product} {version}", "resultsPerPage": limit}
        try:
            data = self._get(params)
        except Exception:  # noqa: BLE001
            return []
        out = [_parse(v) for v in (data.get("vulnerabilities") or [])][:limit]
        if self.cache:
            self.cache.put(key, [x.__dict__ for x in out])
        return out
