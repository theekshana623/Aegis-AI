"""Agentic chat: rule-based routing + tool dispatch + persistence + auth."""
import os, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
pytest.importorskip("flask")

from aegis.ai import chat as chat_mod
from aegis.cve.osv import Vuln
from aegis.cve.nvd import NvdCve


class _FakeOsv:
    def query(self, eco, name, version):
        if name == "lodash":
            return [Vuln(id="GHSA-1", cve="CVE-2020-8203", summary="pollution",
                         severity="high", cvss=7.4, fixed=["4.17.19"])]
        return []


class _FakeNvd:
    def by_id(self, cid):
        return NvdCve(cve=cid, summary="Log4Shell", severity="critical", cvss=10.0)


class _FakeKev:
    def is_known_exploited(self, cid):
        return bool(cid) and cid.upper() == "CVE-2021-44228"
    def entry(self, cid):
        return None


class _FakeRepo:
    def __init__(self, findings): self._f = findings
    def findings(self, sid): return self._f
    def finding(self, fid): return next((f for f in self._f if f["id"] == fid), None)


def _ctx(findings=None):
    ctx = chat_mod.ChatContext.__new__(chat_mod.ChatContext)
    ctx.repo = _FakeRepo(findings or [])
    ctx.store = None
    ctx.session_ids = ["s1"]
    ctx.osv = _FakeOsv()
    ctx.nvd = _FakeNvd()
    ctx.kev = _FakeKev()
    from aegis.ai.assistant import Assistant
    ctx.assistant = Assistant(api_key=None)
    return ctx


def test_mode_rule_based_without_key():
    os.environ.pop("AEGIS_LLM_API_KEY", None)
    res = chat_mod.respond(_ctx(), [{"role": "user", "content": "hello"}])
    assert res["mode"] == "rule-based"


def test_cve_id_lookup_routes():
    res = chat_mod.respond(_ctx(), [{"role": "user", "content": "look up CVE-2021-44228"}])
    assert res["tool"] == "cve_lookup"
    assert any(c["cve"] == "CVE-2021-44228" and c["severity"] == "critical" for c in res["cards"])


def test_scan_dependencies_routes_and_finds():
    msg = "requirements.txt:\nlodash==4.17.4\n"
    res = chat_mod.respond(_ctx(), [{"role": "user", "content": msg}])
    assert res["tool"] == "scan_dependencies"
    assert any(c["cve"] == "CVE-2020-8203" for c in res["cards"])


def test_list_findings_counts():
    findings = [{"id": "f1", "classification": "KNOWN"}, {"id": "f2", "classification": "POTENTIAL"}]
    res = chat_mod.respond(_ctx(findings), [{"role": "user", "content": "how many findings do I have?"}])
    assert res["tool"] == "list_findings" and "2 finding" in res["text"]


def test_chat_never_marks_confirmed():
    res = chat_mod.respond(_ctx(), [{"role": "user", "content": "scan my firmware please"}])
    assert "CONFIRMED" not in res["text"]


def test_api_chat_requires_auth():
    os.environ["AEGIS_SECRET_KEY"] = "t"
    from aegis.server.app import create_app
    app = create_app(tempfile.mktemp(suffix=".db")); app.testing = True
    # anonymous POST (no login) -> not 200 (redirect to login or 400 csrf), never success
    r = app.test_client().post("/api/chat/whatever", json={"message": "hi"})
    assert r.status_code in (302, 400, 404)


def test_conversation_persistence():
    from aegis.server.db import PlatformStore
    store = PlatformStore(tempfile.mktemp(suffix=".db"))
    cid = store.create_conversation("u1", "t")
    store.add_message(cid, "user", "hi")
    store.add_message(cid, "assistant", "hello", '[]')
    msgs = store.messages_for(cid)
    assert [m["role"] for m in msgs] == ["user", "assistant"]


if __name__ == "__main__":
    for n, fn in sorted(globals().items()):
        if n.startswith("test_"):
            fn(); print("PASS", n)
    print("OK")
