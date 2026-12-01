"""Chat Increment-3: FAQ, code review, streaming endpoint, chat file upload, auth."""
import io, os, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
pytest.importorskip("flask")

from aegis.ai import chat as chat_mod
from aegis.ai.faq import answer_faq
from aegis.cve.osv import Vuln
from aegis.cve.nvd import NvdCve


class _FakeOsv:
    def query(self, e, n, v):
        return [Vuln(id="GHSA-1", cve="CVE-2021-44228", summary="x", severity="critical",
                     cvss=10.0, fixed=["2.15.0"])] if n == "log4j" else []


class _FakeNvd:
    def by_id(self, c):
        return NvdCve(cve=c, summary="y", severity="high", cvss=8.0)


class _FakeKev:
    def is_known_exploited(self, c): return bool(c) and c.upper() == "CVE-2021-44228"
    def entry(self, c): return None


def _ctx():
    ctx = chat_mod.ChatContext.__new__(chat_mod.ChatContext)
    ctx.repo = None; ctx.store = None; ctx.session_ids = []
    ctx.osv = _FakeOsv(); ctx.nvd = _FakeNvd(); ctx.kev = _FakeKev()
    from aegis.ai.assistant import Assistant
    ctx.assistant = Assistant(api_key=None)
    return ctx


def test_faq_answers_common_topics():
    assert "injection" in (answer_faq("what is SQL injection?") or "").lower()
    assert answer_faq("what's the weather") is None


def test_router_faq_and_code():
    os.environ.pop("AEGIS_LLM_API_KEY", None)
    r = chat_mod.respond(_ctx(), [{"role": "user", "content": "explain xss please"}])
    assert r["tool"] == "faq"
    code = "void f(char*a){ char b[8]; strcpy(b,a); system(a); }"
    r2 = chat_mod.respond(_ctx(), [{"role": "user", "content": code}])
    assert r2["tool"] == "explain_code" and "CWE" in r2["text"]


def test_stream_respond_yields_delta_then_done():
    os.environ.pop("AEGIS_LLM_API_KEY", None)
    events = list(chat_mod.stream_respond(_ctx(), [{"role": "user", "content": "what is ssrf"}]))
    assert events[0][0] == "delta" and events[-1][0] == "done"
    assert events[-1][1]["mode"] == "rule-based"


def _app():
    os.environ["AEGIS_SECRET_KEY"] = "t"
    from aegis.server.app import create_app
    app = create_app(tempfile.mktemp(suffix=".db")); app.testing = True
    return app


def _login(c):
    tok = c.get("/register").get_data(as_text=True).split('name="_csrf" value="')[1].split('"')[0]
    c.post("/register", data={"_csrf": tok, "username": "tester", "password": "password123"},
           follow_redirects=True)
    return c.get("/").headers["Location"].rsplit("/", 1)[-1]


def test_stream_endpoint_requires_auth():
    app = _app()
    r = app.test_client().post("/api/chat/x/stream", json={"message": "hi"})
    assert r.status_code in (302, 400, 404)


def test_stream_endpoint_sse():
    app = _app(); c = app.test_client(); cid = _login(c)
    tok = c.get("/c/" + cid).get_data(as_text=True).split('name="_csrf" value="')[1].split('"')[0]
    r = c.post(f"/api/chat/{cid}/stream", json={"message": "what is xss"},
               headers={"X-CSRF-Token": tok})
    assert r.headers["Content-Type"].startswith("text/event-stream")
    body = r.get_data(as_text=True)
    assert '"delta"' in body and '"done"' in body


def test_chat_upload_code_runs_review():
    app = _app(); c = app.test_client(); cid = _login(c)
    tok = c.get("/c/" + cid).get_data(as_text=True).split('name="_csrf" value="')[1].split('"')[0]
    r = c.post(f"/api/chat/{cid}/upload",
               data={"file": (io.BytesIO(b"char b[8]; strcpy(b,a); system(a);"), "x.c")},
               headers={"X-CSRF-Token": tok}, content_type="multipart/form-data")
    assert r.status_code == 200 and "CWE" in r.get_json()["text"]


def test_chat_upload_firmware_starts_job():
    app = _app(); c = app.test_client(); cid = _login(c)
    tok = c.get("/c/" + cid).get_data(as_text=True).split('name="_csrf" value="')[1].split('"')[0]
    r = c.post(f"/api/chat/{cid}/upload",
               data={"file": (io.BytesIO(b"\x7fELF\x02\x01\x01rawfirmware"), "fw.bin")},
               headers={"X-CSRF-Token": tok}, content_type="multipart/form-data")
    j = r.get_json()
    assert "tracked analysis job" in j["text"] and any(c.get("type") == "link" for c in j["cards"])


if __name__ == "__main__":
    for n, fn in sorted(globals().items()):
        if n.startswith("test_"):
            fn(); print("PASS", n)
    print("OK")
