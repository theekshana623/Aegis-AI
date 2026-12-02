"""CVE scanning orchestration: detect components -> query OSV/NVD -> engine findings.

Dependency CVEs (exact name@version matched in an advisory DB) are recorded as KNOWN.
Firmware version-string matches are recorded as POTENTIAL ("candidate, verify"). The
raw advisory JSON is attached as evidence. Nothing is fabricated: a network failure
yields zero findings, never a guess.
"""
from __future__ import annotations

from dataclasses import dataclass

from ..core.models import Finding, Evidence, Classification, Domain
from . import manifests, firmware_cve
from .osv import OsvClient
from .nvd import NvdClient
from .kev import KevCatalog


@dataclass
class CveHit:
    cve: str | None
    advisory_id: str
    component: str          # name@version
    severity: str
    summary: str
    fixed: list[str]
    source: str             # OSV / GHSA / NVD / nuclei
    candidate: bool         # True => version-string heuristic (verify)
    kev: bool = False       # CVE is in the CISA Known-Exploited catalog


def _apply_kev(hits: list["CveHit"], kev: KevCatalog | None) -> list["CveHit"]:
    if not kev:
        return hits
    for h in hits:
        if h.cve and kev.is_known_exploited(h.cve):
            h.kev = True
    return hits


def _osv_source(advisory_id: str) -> str:
    return "OSV·GHSA" if advisory_id.startswith("GHSA-") else "OSV"


def scan_components(components, osv: OsvClient | None = None,
                    kev: KevCatalog | None = None) -> list[CveHit]:
    """Match known dependency components against OSV. Returns KNOWN-grade hits."""
    osv = osv or OsvClient()
    hits: list[CveHit] = []
    for comp in components:
        for v in osv.query(comp.ecosystem, comp.name, comp.version):
            hits.append(CveHit(cve=v.cve, advisory_id=v.id,
                               component=f"{comp.name}@{comp.version}",
                               severity=v.severity, summary=v.summary,
                               fixed=v.fixed, source=_osv_source(v.id), candidate=False))
    return _apply_kev(hits, kev)


def coverage(components, hits: list[CveHit]) -> dict:
    """Honest coverage summary: what was queried, matched, and the caveats."""
    matched = {h.component for h in hits}
    all_comp = {f"{c.name}@{c.version}" for c in components}
    return {
        "sources": ["OSV.dev (GHSA/PyPA/RustSec/npm/Go/…)", "CISA KEV"],
        "components_detected": len(all_comp),
        "components_with_cves": len(matched),
        "components_clean_or_unmatched": sorted(all_comp - matched),
        "kev_flagged": sum(1 for h in hits if h.kev),
        "caveats": ("Matches are version-range based via OSV; a clean result is not proof of "
                    "safety (advisory DBs are incomplete and only pinned versions are checked)."),
    }


def scan_firmware_strings(strings_list, osv: OsvClient | None = None,
                          nvd: NvdClient | None = None, kev: KevCatalog | None = None,
                          max_lookups: int = 8) -> list[CveHit]:
    """Version-string components -> NVD/OSV candidate CVEs (POTENTIAL / verify)."""
    osv = osv or OsvClient()
    nvd = nvd or NvdClient()
    hits: list[CveHit] = []
    comps = firmware_cve.extract_components(strings_list)[:max_lookups]
    for hit in comps:
        for c in nvd.search(hit.product, hit.version, limit=3):
            hits.append(CveHit(cve=c.cve, advisory_id=c.cve, component=f"{hit.product} {hit.version}",
                               severity=c.severity, summary=c.summary, fixed=[],
                               source="NVD", candidate=True))
    return _apply_kev(hits, kev)


def parse_and_scan(text: str, filename: str = "", osv: OsvClient | None = None):
    """Parse a manifest/SBOM then scan. Returns (components, hits)."""
    components = manifests.parse(text, filename)
    return components, scan_components(components, osv=osv)


# --- mapping to engine findings ---
def hit_to_finding(hit: CveHit, target_id: str) -> Finding:
    cls = Classification.POTENTIAL if hit.candidate else Classification.KNOWN
    tag = "[KEV] " if hit.kev else ""
    title = f"{tag}{hit.cve or hit.advisory_id}: {hit.component}"
    if hit.candidate:
        title += " (version-string candidate — verify)"
    remediation = (f"Upgrade past {', '.join(hit.fixed)}." if hit.fixed
                   else "Confirm the component/version and apply the vendor's fix.")
    if hit.kev:
        remediation = "ACTIVELY EXPLOITED (CISA KEV) — prioritize. " + remediation
    return Finding(title=title, domain=Domain.WEB if hit.source == "nuclei" else Domain.EMBEDDED,
                   classification=cls, target_id=target_id, cwe=None,
                   severity=hit.severity, location=hit.component,
                   impact=hit.summary, remediation=remediation)


def record_hits(engine, target_id: str, hits: list[CveHit]) -> int:
    seen = set()
    n = 0
    for h in hits:
        key = (h.cve or h.advisory_id, h.component)
        if key in seen:
            continue
        seen.add(key)
        kev_note = " [CISA KEV: actively exploited]" if h.kev else ""
        ev = Evidence("nuclei" if h.source == "nuclei" else "sca",
                      f"{h.source}: {h.cve or h.advisory_id} on {h.component} ({h.severity}){kev_note}",
                      (h.summary + ("\nfixed: " + ", ".join(h.fixed) if h.fixed else ""))[:2000])
        f = hit_to_finding(h, target_id)
        engine.record_finding(f, [ev])
        n += 1
    return n
