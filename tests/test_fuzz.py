"""Fuzzing: candidate identification, harness generation, and (integration) a real
libFuzzer crash on a deliberately-vulnerable fixture. Fixtures are NEVER real-world findings.
"""
import os, sys, tempfile, shutil
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from aegis.embedded import clang_ast, fuzz

_VULN_FIXTURE = '''#include <string.h>
volatile int SINK;
int parse_frame(const char *in, unsigned len){
    char buf[8];
    memcpy(buf, in, len);     /* FIXTURE: stack overflow when len>8 */
    SINK = buf[0] ^ buf[7];
    return SINK;
}
'''


def _fixture():
    d = tempfile.mkdtemp(); p = os.path.join(d, "proto.c"); open(p, "w").write(_VULN_FIXTURE)
    return d, p


def test_identify_candidate_buffer_and_length():
    _, p = _fixture()
    a = clang_ast.analyze_c_source(p)
    cands = fuzz.identify_candidates(a)
    c = next(c for c in cands if c.func == "parse_frame")
    assert c.buffer_param[1] == "in"
    assert c.len_param and c.len_param[1] == "len"
    assert c.self_contained is True       # no non-stdlib deps


def test_harness_documents_dependencies():
    _, p = _fixture()
    a = clang_ast.analyze_c_source(p)
    c = fuzz.identify_candidates(a)[0]
    h = fuzz.generate_harness(c)
    assert "LLVMFuzzerTestOneInput" in h
    assert "REQUIRED REVIEW" in h and "Dependencies" in h   # never assumes safe-to-run


def test_integration_libfuzzer_finds_overflow():
    if not (shutil.which("clang++") and shutil.which("clang")):
        print("SKIP: clang toolchain absent"); return
    d, p = _fixture()
    a = clang_ast.analyze_c_source(p)
    c = fuzz.identify_candidates(a)[0]
    h = fuzz.generate_harness(c).replace(
        "/* declare or #include the real prototype of parse_frame */",
        'extern "C" int parse_frame(const char*, unsigned);')
    binp = os.path.join(d, "fz")
    b = fuzz.build_harness(h, [p], binp)
    assert b["status"] == "built", b.get("stderr", "")
    r = fuzz.run_fuzzer(binp, d, max_total_time=25)
    assert r["crashed"], r.get("raw_tail", "")
    assert "overflow" in r["summary"].lower() or "AddressSanitizer" in r["summary"]
    mn = fuzz.minimize(binp, r["crash"], d)
    assert mn and os.path.exists(mn)


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_"):
            fn(); print("PASS", name)
    print("OK")
