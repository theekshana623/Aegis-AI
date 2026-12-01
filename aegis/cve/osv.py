"""OSV.dev client — map (ecosystem, name, version) components to known vulnerabilities.

OSV aggregates GitHub Security Advisories, PyPA, RustSec, npm, Go, etc. and cross-links
CVE ids. Network calls go through ``requests``; a pluggable ``session`` allows tests to
inject a fake transport (no live calls in CI).
"""
from __future__ import annotations

from dataclasses import dataclass, field

OSV_QUERY = "https://api.osv.dev/v1/query"
OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/"


@dataclass
class Vuln:
    id: str                       # OSV id (e.g. GHSA-.., PYSEC-..)
    cve: str | None               # first CVE alias if any
    summary: str
    severity: str                 # critical/high/medium/low/unknown
    cvss: float | None
    fixed: list[str] = field(default_factory=list)
    source: str = "OSV"


def _severity_from_cvss(score: float | None) -> str:
    if score is None:
        return "unknown"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "info"


def _parse_vuln(v: dict) -> Vuln:
    aliases = v.get("aliases", []) or []
    cve = next((a for a in aliases if a.startswith("CVE-")), None)
    cvss = None
    for s in v.get("severity", []) or []:
        # CVSS vector string -> we only surface a numeric baseScore if present elsewhere
        if isinstance(s, dict) and s.get("score"):
            try:
                cvss = float(s["score"])
            except (ValueError, TypeError):
                cvss = _cvss_from_vector(str(s["score"]))
    # database_specific severity label (GHSA)
    label = (v.get("database_specific", {}) or {}).get("severity", "")
    fixed = []
    for aff in v.get("affected", []) or []:
        for rng in aff.get("ranges", []) or []:
            for ev in rng.get("events", []) or []:
                if ev.get("fixed"):
                    fixed.append(ev["fixed"])
    sev = _severity_from_cvss(cvss) if cvss is not None else (label.lower() or "unknown")
    return Vuln(id=v.get("id", "?"), cve=cve, summary=(v.get("summary") or
                v.get("details", ""))[:300], severity=sev, cvss=cvss,
                fixed=sorted(set(fixed)), source="OSV")


def _cvss_from_vector(vec: str) -> float | None:
    # OSV sometimes puts a CVSS vector in "score"; we can't recompute it cheaply, so
    # leave numeric score None and rely on the label. (Honest: no fabricated number.)
    return None


class OsvClient:
    def __init__(self, session=None, cache=None, timeout: int = 15):
        self._session = session
        self.cache = cache
        self.timeout = timeout

    def _sess(self):
        if self._session is None:
            import requests
            self._session = requests.Session()
        return self._session

    def query(self, ecosystem: str, name: str, version: str) -> list[Vuln]:
        key = f"osv:{ecosystem}:{name}:{version}"
        if self.cache:
            cached = self.cache.get(key)
            if cached is not None:
                return [Vuln(**v) for v in cached]
        payload = {"version": version, "package": {"name": name, "ecosystem": ecosystem}}
        try:
            r = self._sess().post(OSV_QUERY, json=payload, timeout=self.timeout)
            if r.status_code != 200:
                return []
            vulns = [_parse_vuln(v) for v in (r.json().get("vulns") or [])]
        except Exception:  # noqa: BLE001 — network failure => no CVEs claimed
            return []
        if self.cache:
            self.cache.put(key, [v.__dict__ for v in vulns])
        return vulns

    def by_id(self, vuln_id: str) -> Vuln | None:
        try:
            r = self._sess().get(OSV_VULN + vuln_id, timeout=self.timeout)
            if r.status_code != 200:
                return None
            return _parse_vuln(r.json())
        except Exception:  # noqa: BLE001
            return None
