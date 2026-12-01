"""AI assistant: rule-based fallback works with no key; never confirms a finding."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from aegis.ai.assistant import Assistant
from aegis.embedded import clang_ast
import tempfile


def test_mode_is_rule_based_without_key(monkeypatch=None):
    os.environ.pop("AEGIS_LLM_API_KEY", None)
    a = Assistant(api_key=None)
    assert a.mode == "rule-based"


def test_triage_crash_classifies_and_warns():
    a = Assistant(api_key=None)
    r = a.triage_crash("ERROR: AddressSanitizer: stack-buffer-overflow WRITE")
    assert r["source"] == "rule-based"
    assert "stack buffer overflow" in r["text"].lower()
    assert "not" in r["text"].lower() and "exploitab" in r["text"].lower()


def test_trace_callers_uses_callgraph():
    p = tempfile.mktemp(suffix=".c")
    open(p, "w").write("int helper(int a){return a+1;}\n"
                       "void parse(unsigned n){int x=helper(n);(void)x;}\n")
    analysis = clang_ast.analyze_c_source(p)
    a = Assistant(api_key=None)
    r = a.trace_callers(analysis, "helper")
    assert "parse" in r["text"]


def test_never_asserts_confirmed():
    a = Assistant(api_key=None)
    finding = {"title": "x", "classification": "POTENTIAL", "cwe": "CWE-120",
               "location": "p.c:1", "reproduced": True, "impact": "", "remediation": ""}
    for cap in ("explain_path", "draft_report"):
        r = (a.explain_path(finding) if cap == "explain_path" else a.draft_report(finding))
        # the assistant may mention the word, but must never claim it IS confirmed
        assert "classification (unchanged)" in r["text"].lower() or "CONFIRMED" not in r["text"]
        assert "hypothes" in r["disclaimer"].lower()


if __name__ == "__main__":
    for n, fn in sorted(globals().items()):
        if n.startswith("test_"):
            fn(); print("PASS", n)
    print("OK")
