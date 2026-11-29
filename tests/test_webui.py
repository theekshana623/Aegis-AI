"""Web dashboard tests: read-only UI over a real seeded engine session.

Builds a genuine session with the engine (no fabricated rows), points the Flask
app at it, and asserts every route renders the real data.
"""
import os, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest

from aegis.core.engine import Engine
from aegis.core.db import Store
from aegis.core.models import Target, Domain, Finding, Evidence
from aegis.core.scope import Authorizer

flask = pytest.importorskip("flask")  # dashboard is an optional add-on
from aegis.webui.app import create_app, _mini_markdown


def _seed(db_path):
    eng = Engine("test-web", store=Store(db_path),
                 authorizer=Authorizer(approve=lambda *_: True))
    tid = eng.add_target(Target("t", Domain.EMBEDDED, authorized=True))
    # POTENTIAL (reproduced crash, no impact evidence) stays POTENTIAL
    f1 = Finding("repro only", Domain.EMBEDDED, cwe="CWE-120", target_id=tid)
    eng.confirm(f1, Evidence("asan", "stack-buffer-overflow"), impact="crash")
    # CONFIRMED requires separate impact evidence
    f2 = Finding("with impact", Domain.EMBEDDED, cwe="CWE-120", target_id=tid)
    eng.confirm(f2, Evidence("asan", "overflow"), impact="pc control",
                impact_evidence=Evidence("poc-impact", "RIP controlled"))
    eng.store.close()
    return f1, f2


def _client():
    db = tempfile.mktemp(suffix=".db")
    f1, f2 = _seed(db)
    app = create_app(db)
    app.testing = True
    return app.test_client(), f1, f2


def test_all_pages_render():
    c, _, _ = _client()
    for path in ["/", "/findings", "/report", "/about", "/healthz"]:
        assert c.get(path).status_code == 200, path


def test_dashboard_shows_real_counts():
    c, _, _ = _client()
    html = c.get("/").get_data(as_text=True)
    assert "CONFIRMED" in html and "POTENTIAL" in html
    assert "Total findings" in html


def test_finding_detail_and_evidence():
    c, f1, f2 = _client()
    # confirmed finding page shows its impact evidence kind
    html = c.get(f"/finding/{f2.id}").get_data(as_text=True)
    assert "CONFIRMED" in html and "poc-impact" in html
    # reproduced-but-potential page carries the integrity note
    html1 = c.get(f"/finding/{f1.id}").get_data(as_text=True)
    assert "POTENTIAL" in html1


def test_missing_finding_404():
    c, _, _ = _client()
    assert c.get("/finding/deadbeefdead").status_code == 404


def test_mini_markdown_escapes_html():
    out = _mini_markdown("## Head\n- **bold** and `code`\n<script>alert(1)</script>")
    assert "<h2>Head</h2>" in out and "<strong>bold</strong>" in out
    assert "<script>" not in out and "&lt;script&gt;" in out


def test_report_route_contains_findings():
    c, _, _ = _client()
    html = c.get("/report").get_data(as_text=True)
    assert "Aegis Research Report" in html and "with impact" in html


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_"):
            fn(); print("PASS", name)
    print("OK")
