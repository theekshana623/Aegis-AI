"""Embedded C static-analysis + ELF tests."""
import os, sys, tempfile, struct
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from aegis.embedded import cparse, elf

_SAMPLE_C = r'''
#include <string.h>
int helper(int a) { return a + 1; }

void parse_frame(char *in, unsigned int len) {
    char buf[64];
    strcpy(buf, in);                 /* CWE-120 */
    memcpy(buf, in, len);            /* CWE-120 length check needed */
    int n = helper(len);
    int r = 100 / n;                 /* CWE-369 division by variable */
    (void)r;
}
'''


def test_c_functions_and_callgraph():
    p = tempfile.mktemp(suffix=".c"); open(p, "w").write(_SAMPLE_C)
    a = cparse.analyze_c_source(p)
    names = {f.name for f in a.functions}
    assert "helper" in names and "parse_frame" in names
    # parse_frame calls helper
    assert "helper" in a.callgraph.get("parse_frame", [])


def test_c_memory_safety_signals():
    p = tempfile.mktemp(suffix=".c"); open(p, "w").write(_SAMPLE_C)
    a = cparse.analyze_c_source(p)
    cwes = {f.cwe for f in a.findings}
    assert "CWE-120" in cwes       # strcpy/memcpy sinks (regex engine)
    # division-by-zero is AST-only (regex engine is intentionally quiet to avoid FP flood)


def test_regex_ignores_comments_and_strings():
    # sinks inside comments/strings must NOT be flagged (false-positive guard)
    p = tempfile.mktemp(suffix=".c")
    open(p, "w").write('void f(){ // strcpy(a,b) in a comment\n const char*s="strcpy(x,y)"; (void)s; }\n')
    a = cparse.analyze_c_source(p)
    assert not any(f.cwe == "CWE-120" for f in a.findings)


def test_elf_header_parse():
    # Build a minimal 64-bit LE ARM ELF header
    hdr = bytearray(64)
    hdr[0:4] = b"\x7fELF"; hdr[4] = 2; hdr[5] = 1
    struct.pack_into("<H", hdr, 16, 2)     # e_type EXEC
    struct.pack_into("<H", hdr, 18, 0x28)  # e_machine ARM
    p = tempfile.mktemp(suffix=".elf"); open(p, "wb").write(bytes(hdr))
    info = elf.parse_elf_header(p)
    assert info["elf"] and info["class"] == "ELF64" and info["machine"] == "ARM"


def test_elf_rejects_nonelf():
    p = tempfile.mktemp(suffix=".bin"); open(p, "wb").write(b"\x00\x01rawfirmware")
    info = elf.analyze_binary(p)
    assert "raw" in info["format"]


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_"):
            fn(); print("PASS", name)
    print("OK")
