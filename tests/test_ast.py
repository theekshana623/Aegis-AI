"""Clang AST analysis + fallback tests."""
import os, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from aegis.embedded import clang_ast

_C = r'''
int helper(int a){ return a+1; }
void parse_frame(char *in, unsigned len){
    char buf[8];
    memcpy(buf, in, len);
    int n = helper(len);
    int r = 100 / n; (void)r;
}
'''


def test_ast_functions_params_callgraph():
    p = tempfile.mktemp(suffix=".c"); open(p, "w").write(_C)
    a = clang_ast.analyze_c_source(p)
    assert a.engine == "clang-ast"
    names = {f.name for f in a.functions}
    assert {"helper", "parse_frame"} <= names
    pf = next(f for f in a.functions if f.name == "parse_frame")
    assert any(pname == "len" for _, pname in pf.params)       # param captured
    assert "helper" in a.callgraph.get("parse_frame", [])      # call graph


def test_ast_sink_and_div_detection():
    p = tempfile.mktemp(suffix=".c"); open(p, "w").write(_C)
    a = clang_ast.analyze_c_source(p)
    cwes = {f.cwe for f in a.findings}
    assert "CWE-120" in cwes and "CWE-369" in cwes


def test_regex_fallback_when_clang_unavailable(monkeypatch=None):
    # Force the clang path off -> regex engine must still find the sink.
    p = tempfile.mktemp(suffix=".c")
    open(p, "w").write("#include <string.h>\nvoid good(char*a,char*b){ strcpy(a,b); }\n")
    orig = clang_ast.clang_available
    clang_ast.clang_available = lambda: False
    try:
        a = clang_ast.analyze_c_source(p)
        assert a.engine == "regex-fallback"
        assert any(f.cwe == "CWE-120" for f in a.findings)
    finally:
        clang_ast.clang_available = orig


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_"):
            fn(); print("PASS", name)
    print("OK")
