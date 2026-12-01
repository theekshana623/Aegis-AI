"""CISA KEV catalog + scanner cross-reference (fake transport, no live calls)."""
import os, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from aegis.cve.kev import KevCatalog
from aegis.cve import scanner
from aegis.cve.manifests import Component
from aegis.cve.osv import Vuln


class _Resp:
    status_code = 200
    def __init__(self, payload): self._p = payload
    def json(self): return self._p


class _Session:
    def __init__(self, payload): self._p = payload
    def get(self, url, timeout=None): return _Resp(self._p)


_KEV = {"count": 2, "vulnerabilities": [
    {"cveID": "CVE-2021-44228", "vendorProject": "Apache", "product": "Log4j2",
     "vulnerabilityName": "Log4Shell", "dueDate": "2021-12-24"},
    {"cveID": "CVE-2014-0160", "vendorProject": "OpenSSL", "product": "OpenSSL",
     "vulnerabilityName": "Heartbleed", "dueDate": "2022-05-03"}]}


def test_kev_parse_and_lookup():
    kev = KevCatalog(session=_Session(_KEV))
    assert kev.count() == 2
    assert kev.is_known_exploited("CVE-2021-44228") is True
    assert kev.is_known_exploited("cve-2014-0160") is True   # case-insensitive
    assert kev.is_known_exploited("CVE-2099-0001") is False
    e = kev.entry("CVE-2021-44228")
    assert e.vendor == "Apache" and e.product == "Log4j2"


class _FakeOsv:
    def query(self, eco, name, version):
        if "log4j" not in name:
            return []
        return [Vuln(id="GHSA-1", cve="CVE-2021-44228", summary="Log4Shell",
                     severity="critical", cvss=10.0, fixed=["2.15.0"]),
                Vuln(id="GHSA-2", cve="CVE-2099-9999", summary="other", severity="low",
                     cvss=2.0, fixed=[])]


def test_scanner_flags_kev():
    kev = KevCatalog(session=_Session(_KEV))
    hits = scanner.scan_components(
        [Component("Maven", "org.apache.logging.log4j:log4j-core", "2.14.1")],
        osv=_FakeOsv(), kev=kev)
    kevhits = [h for h in hits if h.kev]
    assert len(kevhits) == 1 and kevhits[0].cve == "CVE-2021-44228"
    # KEV flag reaches the finding title + remediation
    f = scanner.hit_to_finding(kevhits[0], "t")
    assert "[KEV]" in f.title and "ACTIVELY EXPLOITED" in f.remediation


def test_coverage_summary():
    comps = [Component("Maven", "org.apache.logging.log4j:log4j-core", "2.14.1"),
             Component("PyPI", "safe-pkg", "9.9.9")]
    hits = scanner.scan_components(comps, osv=_FakeOsv(), kev=KevCatalog(session=_Session(_KEV)))
    cov = scanner.coverage(comps, hits)
    assert cov["components_detected"] == 2 and cov["kev_flagged"] == 1
    assert "safe-pkg@9.9.9" in cov["components_clean_or_unmatched"]
    assert "CISA KEV" in cov["sources"]


def test_ghsa_source_label():
    from aegis.cve.scanner import _osv_source
    assert _osv_source("GHSA-abcd") == "OSV·GHSA" and _osv_source("PYSEC-1") == "OSV"


if __name__ == "__main__":
    for n, fn in sorted(globals().items()):
        if n.startswith("test_"):
            fn(); print("PASS", n)
    print("OK")
