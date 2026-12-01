"""Report generation: Markdown, JSON, and PDF (WeasyPrint)."""
import json, os, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
pytest.importorskip("flask")

from aegis.core.engine import Engine
from aegis.core.db import Store
from aegis.core.models import Target, Domain, Finding, Evidence
from aegis.core.scope import Authorizer
from aegis.webui.data import Repo
from aegis.server import reports


def _session(db):
    eng = Engine("rep", store=Store(db), authorizer=Authorizer())
    tid = eng.add_target(Target("t", Domain.EMBEDDED, authorized=True))
    f = Finding("memcpy OOB", Domain.EMBEDDED, cwe="CWE-120", target_id=tid, location="p.c:1")
    eng.confirm(f, Evidence("asan", "stack-buffer-overflow"), impact="crash",
                impact_evidence=Evidence("poc-impact", "pc control"))
    eng.store.close()
    return eng.sid


def test_markdown_and_json():
    db = tempfile.mktemp(suffix=".db"); sid = _session(db); repo = Repo(db)
    md = reports.to_markdown(repo, sid)
    assert "# Aegis Research Report" in md and "memcpy OOB" in md
    data = json.loads(reports.to_json(repo, sid))
    assert data["session"] == sid and data["counts"]


def test_pdf_bytes():
    pytest.importorskip("weasyprint")
    db = tempfile.mktemp(suffix=".db"); sid = _session(db); repo = Repo(db)
    pdf = reports.to_pdf(repo, sid)
    assert pdf[:5] == b"%PDF-" and len(pdf) > 500


if __name__ == "__main__":
    for n, fn in sorted(globals().items()):
        if n.startswith("test_"):
            fn(); print("PASS", n)
    print("OK")
