"""CVE scanner: component scan -> findings; firmware version-string -> candidates."""
import os, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from aegis.core.engine import Engine
from aegis.core.db import Store
from aegis.core.models import Target, Domain, Classification
from aegis.core.scope import Authorizer
from aegis.cve import scanner, firmware_cve
from aegis.cve.manifests import Component
from aegis.cve.osv import Vuln
from aegis.cve.nvd import NvdCve


class _FakeOsv:
    def query(self, ecosystem, name, version):
        return [Vuln(id="GHSA-1", cve="CVE-2020-8203", summary="proto pollution",
                     severity="high", cvss=7.4, fixed=["4.17.19"], source="OSV")]


class _FakeNvd:
    def search(self, product, version, limit=5):
        return [NvdCve(cve="CVE-2014-0160", summary="Heartbleed", severity="high", cvss=7.5)]


def test_scan_components_maps_to_known_findings():
    eng = Engine("c", store=Store(tempfile.mktemp(suffix=".db")), authorizer=Authorizer())
    tid = eng.add_target(Target("deps", Domain.EMBEDDED, authorized=True))
    hits = scanner.scan_components([Component("npm", "lodash", "4.17.4")], osv=_FakeOsv())
    assert hits and hits[0].cve == "CVE-2020-8203" and not hits[0].candidate
    scanner.record_hits(eng, tid, hits)
    f = eng.summary()["findings"][0]
    assert f["classification"] == "KNOWN" and f["severity"] == "high" and "lodash@4.17.4" in f["location"]


def test_firmware_version_extraction():
    hits = firmware_cve.extract_components(["OpenSSL 1.0.1f  12 Mar 2014", "BusyBox v1.21.1"])
    pairs = {(h.product, h.version) for h in hits}
    assert ("OpenSSL", "1.0.1f") in pairs and ("BusyBox", "1.21.1") in pairs


def test_firmware_scan_marks_candidates_potential():
    eng = Engine("c", store=Store(tempfile.mktemp(suffix=".db")), authorizer=Authorizer())
    tid = eng.add_target(Target("fw", Domain.EMBEDDED, authorized=True))
    hits = scanner.scan_firmware_strings(["OpenSSL 1.0.1f"], osv=_FakeOsv(), nvd=_FakeNvd())
    assert hits and hits[0].candidate is True
    scanner.record_hits(eng, tid, hits)
    f = eng.summary()["findings"][0]
    assert f["classification"] == "POTENTIAL" and "verify" in f["title"].lower()


def test_no_fabrication_on_empty():
    # a component with no advisories yields no findings
    class _Empty:
        def query(self, *a): return []
    hits = scanner.scan_components([Component("PyPI", "safe-pkg", "1.0.0")], osv=_Empty())
    assert hits == []


if __name__ == "__main__":
    for n, fn in sorted(globals().items()):
        if n.startswith("test_"):
            fn(); print("PASS", n)
    print("OK")
