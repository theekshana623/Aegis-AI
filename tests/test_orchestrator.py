"""Analysis orchestration: firmware identify/ELF/dangerous imports, source Clang-AST,
web passive — all producing real findings written through the engine."""
import os, shutil, subprocess, sys, tempfile, zipfile
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
pytest.importorskip("flask")

from aegis.core.engine import Engine
from aegis.core.db import Store
from aegis.core.models import Target, Domain
from aegis.core.scope import Authorizer
from aegis.server.db import PlatformStore
from aegis.server.orchestrator import JobCtx, run_firmware_job, run_source_job, run_web_job


def _ctx(db):
    store = PlatformStore(db)
    jid = store.create_job("u1", "test", "t")
    eng = Engine("t", store=Store(db), authorizer=Authorizer())
    store.update_job(jid, session_id=eng.sid)
    return JobCtx(store=store, job_id=jid, engine=eng, cancelled=lambda: False), eng


def _compile_elf(dst):
    src = tempfile.mktemp(suffix=".c")
    open(src, "w").write('#include <string.h>\n#include <stdlib.h>\n'
                         'static const char*K="api_key=\\"AKIAIOSFODNN7EXAMPLE\\"";\n'
                         'void h(char*i){char b[16];strcpy(b,i);system(b);}\n'
                         'int main(int c,char**v){if(c>1)h(v[1]);return (int)(size_t)K;}\n')
    subprocess.run(["clang", "-O0", "-o", dst, src], check=True)


@pytest.mark.skipif(not shutil.which("clang"), reason="clang required")
def test_firmware_job_finds_secret_and_dangerous_imports():
    db = tempfile.mktemp(suffix=".db"); ctx, eng = _ctx(db)
    elf = tempfile.mktemp(suffix=".elf"); _compile_elf(elf)
    tid = eng.add_target(Target("fw", Domain.EMBEDDED, authorized=True, notes="upload"))
    run_firmware_job(ctx, tid, elf, "firmware.elf")
    titles = [f["title"] for f in eng.summary()["findings"]]
    assert any("secret" in t.lower() for t in titles)          # hardcoded AWS key string
    assert any("strcpy" in t or "system" in t for t in titles)  # dangerous imports
    assert ctx.store.job(ctx.job_id) is not None


def test_source_job_clang_ast_findings():
    db = tempfile.mktemp(suffix=".db"); ctx, eng = _ctx(db)
    root = tempfile.mkdtemp()
    open(os.path.join(root, "proto.c"), "w").write(
        "#include <string.h>\nint helper(int a){return a+1;}\n"
        "void parse(char*in,unsigned len){char b[8];memcpy(b,in,len);int n=helper(len);int r=100/n;(void)r;}\n")
    tid = eng.add_target(Target("src", Domain.EMBEDDED, authorized=True))
    run_source_job(ctx, tid, root)
    cwes = {f["cwe"] for f in eng.summary()["findings"]}
    assert "CWE-120" in cwes  # memcpy sink via clang-ast


def test_source_job_no_c_files_is_honest():
    db = tempfile.mktemp(suffix=".db"); ctx, eng = _ctx(db)
    root = tempfile.mkdtemp()
    open(os.path.join(root, "readme.txt"), "w").write("not source")
    tid = eng.add_target(Target("src", Domain.EMBEDDED, authorized=True))
    res = run_source_job(ctx, tid, root)
    assert res["findings"] == 0  # nothing fabricated


def test_web_job_passive_findings():
    db = tempfile.mktemp(suffix=".db"); ctx, eng = _ctx(db)
    target = Target("https://app.authorized-lab.test", Domain.WEB,
                    scope=["*.authorized-lab.test"], authorized=False,
                    notes="https://app.authorized-lab.test")
    run_web_job(ctx, target, {
        "js": 'fetch("/api/v1/admin/users");',
        "jwt": "eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.",
        "headers": {"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Credentials": "true"}})
    titles = [f["title"] for f in eng.summary()["findings"]]
    assert any("CORS" in t for t in titles)
    assert any("JWT" in t for t in titles)
    assert any("security header" in t for t in titles)


def test_web_job_respects_scope_gate_for_metadata():
    # authorized False -> the metadata GET must be skipped (no network, no crash)
    db = tempfile.mktemp(suffix=".db"); ctx, eng = _ctx(db)
    target = Target("https://evil.example.com", Domain.WEB, scope=["*.authorized-lab.test"],
                    authorized=True, notes="https://evil.example.com")
    # out of scope -> allows_active False -> skipped
    run_web_job(ctx, target, {})
    logs = " ".join(l["msg"] for l in ctx.store.logs_for(ctx.job_id))
    assert "skipped" in logs


if __name__ == "__main__":
    for n, fn in sorted(globals().items()):
        if n.startswith("test_"):
            try:
                fn(); print("PASS", n)
            except Exception as e:
                print("FAIL", n, e)
    print("OK")
