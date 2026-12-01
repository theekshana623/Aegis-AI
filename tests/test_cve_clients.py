"""OSV + NVD clients with a fake HTTP transport (no live network in CI)."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from aegis.cve.osv import OsvClient
from aegis.cve.nvd import NvdClient


class _Resp:
    def __init__(self, status, payload):
        self.status_code = status
        self._payload = payload
    def json(self):
        return self._payload


class _Session:
    def __init__(self, payload):
        self._payload = payload
        self.calls = 0
    def post(self, url, json=None, timeout=None):
        self.calls += 1
        return _Resp(200, self._payload)
    def get(self, url, params=None, headers=None, timeout=None):
        self.calls += 1
        return _Resp(200, self._payload)


_OSV_JSON = {"vulns": [{
    "id": "GHSA-xxxx", "aliases": ["CVE-2021-28957"],
    "summary": "XSS in widgetlib", "severity": [{"type": "CVSS_V3", "score": 7.5}],
    "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.2.3"}]}]}]}]}


def test_osv_parses_cve_and_fix():
    osv = OsvClient(session=_Session(_OSV_JSON))
    vulns = osv.query("npm", "widgetlib", "1.0.0")
    assert len(vulns) == 1
    v = vulns[0]
    assert v.cve == "CVE-2021-28957" and "1.2.3" in v.fixed and v.severity == "high"


_NVD_JSON = {
    "vulnerabilities": [
        {"cve": {
            "id": "CVE-2014-0160",
            "descriptions": [{"lang": "en", "value": "Heartbleed"}],
            "metrics": {"cvssMetricV31": [
                {"cvssData": {"baseScore": 7.5}, "baseSeverity": "HIGH"}
            ]},
        }}
    ]
}


def test_nvd_by_id():
    nvd = NvdClient(session=_Session(_NVD_JSON))
    c = nvd.by_id("CVE-2014-0160")
    assert c and c.cve == "CVE-2014-0160" and c.severity == "high" and c.cvss == 7.5


def test_nvd_search_returns_candidates():
    nvd = NvdClient(session=_Session(_NVD_JSON))
    out = nvd.search("OpenSSL", "1.0.1", limit=3)
    assert out and out[0].cve == "CVE-2014-0160"


def test_osv_cache_roundtrip(tmp_path=None):
    import tempfile
    from aegis.cve.cache import CveCache
    cache = CveCache(tempfile.mktemp(suffix=".db"))
    sess = _Session(_OSV_JSON)
    osv = OsvClient(session=sess, cache=cache)
    osv.query("npm", "widgetlib", "1.0.0")
    first = sess.calls
    osv.query("npm", "widgetlib", "1.0.0")   # served from cache -> no new call
    assert sess.calls == first


if __name__ == "__main__":
    for n, fn in sorted(globals().items()):
        if n.startswith("test_"):
            fn(); print("PASS", n)
    print("OK")
