"""Seed the platform DB with a demo user and REAL completed jobs for screenshots/demo.

Runs the actual orchestrator synchronously (no fabricated rows): a firmware ELF job, a
source-archive job, and a web passive job. Credentials are printed so you can log in.

Usage: python3 scripts/seed_platform_db.py [db_path]
Login:  researcher / aegis-demo-pass
"""
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from werkzeug.security import generate_password_hash

from aegis.core.engine import Engine
from aegis.core.db import Store
from aegis.core.models import Target, Domain
from aegis.core.scope import Authorizer
from aegis.server.db import PlatformStore
from aegis.server.orchestrator import (JobCtx, run_firmware_job, run_source_job, run_web_job)

USER, PASSWORD = "researcher", "aegis-demo-pass"


def _run_job(store, db, uid, kind, target, runner, *, filename="", sha256=""):
    jid = store.create_job(uid, kind, target, filename=filename, sha256=sha256)
    eng = Engine(f"{kind}:{target}", store=Store(db), authorizer=Authorizer(approve=lambda *_: True))
    store.update_job(jid, session_id=eng.sid, status="running")
    ctx = JobCtx(store=store, job_id=jid, engine=eng, cancelled=lambda: False)
    import time
    runner(ctx, eng)
    eng.store.close()
    store.update_job(jid, status="done", progress=100, stage="done", finished=time.time())
    return jid


def _compile_elf(dst):
    src = tempfile.mktemp(suffix=".c")
    open(src, "w").write(
        '#include <string.h>\n#include <stdlib.h>\n#include <stdio.h>\n'
        'static const char*K="api_key=\\"AKIAIOSFODNN7EXAMPLE\\"";\n'
        'void handle(char*i){char b[16];strcpy(b,i);system(b);}\n'
        'int main(int c,char**v){if(c>1)handle(v[1]);printf("%s",K);return 0;}\n')
    subprocess.run(["clang", "-O0", "-o", dst, src], check=True)


def seed(db_path: str) -> str:
    os.makedirs(os.path.dirname(db_path) or ".", exist_ok=True)
    for ext in ("", "-wal", "-shm"):
        try:
            os.remove(db_path + ext)
        except FileNotFoundError:
            pass
    Store(db_path).close()                 # engine tables
    store = PlatformStore(db_path)          # platform tables
    uid = store.create_user(USER, "researcher@aegis.local",
                            generate_password_hash(PASSWORD), role="admin")

    # firmware (real ELF)
    from aegis.server import uploads
    elf = tempfile.mktemp(suffix=".elf")
    _compile_elf(elf)
    sha = uploads.sha256_file(elf)

    def fw_runner(ctx, eng):
        tid = eng.add_target(Target("firmware.elf", Domain.EMBEDDED, authorized=True, notes="upload"))
        run_firmware_job(ctx, tid, elf, "firmware.elf")
    _run_job(store, db_path, uid, "firmware", "firmware.elf", fw_runner,
             filename="firmware.elf", sha256=sha)

    # source archive (real C -> clang AST)
    root = tempfile.mkdtemp()
    os.makedirs(os.path.join(root, "drv"), exist_ok=True)
    open(os.path.join(root, "drv", "proto.c"), "w").write(
        "#include <string.h>\nint helper(int a){return a+1;}\n"
        "void parse_frame(char*in,unsigned len){char b[8];memcpy(b,in,len);"
        "int n=helper(len);int r=100/n;(void)r;}\n")

    def src_runner(ctx, eng):
        tid = eng.add_target(Target("driver-src.zip", Domain.EMBEDDED, authorized=True, notes="source"))
        run_source_job(ctx, tid, root)
    _run_job(store, db_path, uid, "source", "driver-src.zip", src_runner, filename="driver-src.zip")

    # web (passive artifacts)
    def web_runner(ctx, eng):
        target = Target("https://app.authorized-lab.test", Domain.WEB,
                        scope=["*.authorized-lab.test"], authorized=True,
                        notes="https://app.authorized-lab.test")
        run_web_job(ctx, target, {
            "js": 'fetch("/api/v1/admin/users"); axios.get("/api/v1/orders/1");',
            "jwt": "eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.",
            "headers": {"Access-Control-Allow-Origin": "*",
                        "Access-Control-Allow-Credentials": "true", "server": "nginx"}})
    _run_job(store, db_path, uid, "web", "https://app.authorized-lab.test", web_runner)

    # dependency CVE scan (real OSV + CISA KEV — needs internet; skips gracefully offline)
    reqs = "urllib3==1.26.4\nrequests==2.19.1\nflask==2.0.0\n"
    # a Maven pom pinning log4j-core 2.14.1 -> OSV returns CVE-2021-44228 (Log4Shell, in CISA KEV)
    pom = ("<project><dependencies><dependency>"
           "<groupId>org.apache.logging.log4j</groupId>"
           "<artifactId>log4j-core</artifactId><version>2.14.1</version>"
           "</dependency></dependencies></project>")

    def sca_runner(ctx, eng):
        from aegis.server.orchestrator import run_sca_job
        tid = eng.add_target(Target("requirements.txt +pom.xml", Domain.EMBEDDED, authorized=True,
                                    notes="dependencies"))
        run_sca_job(ctx, tid, [("requirements.txt", reqs), ("pom.xml", pom)])
    try:
        _run_job(store, db_path, uid, "sca", "requirements.txt +pom.xml", sca_runner,
                 filename="requirements.txt")
    except Exception as e:  # noqa: BLE001
        print(f"(sca seed skipped: {e})")

    # firmware container (gzip tar with an ELF + manifest + version string) -> binwalk extraction
    try:
        import tarfile
        payload = tempfile.mkdtemp()
        open(os.path.join(payload, "version.txt"), "w").write("OpenSSL 1.0.1f 12 Mar 2014\n")
        open(os.path.join(payload, "requirements.txt"), "w").write("urllib3==1.26.4\n")
        if os.path.exists(elf):
            import shutil as _sh
            _sh.copy(elf, os.path.join(payload, "app.elf"))
        blob = tempfile.mktemp(suffix=".bin")
        with tarfile.open(blob, "w:gz") as t:
            t.add(payload, arcname=".")
        sha2 = uploads.sha256_file(blob)

        def fw2_runner(ctx, eng):
            tid = eng.add_target(Target("router-firmware.bin", Domain.EMBEDDED, authorized=True,
                                        notes="upload"))
            run_firmware_job(ctx, tid, blob, "router-firmware.bin")
        _run_job(store, db_path, uid, "firmware", "router-firmware.bin", fw2_runner,
                 filename="router-firmware.bin", sha256=sha2)
    except Exception as e:  # noqa: BLE001
        print(f"(firmware-container seed skipped: {e})")

    # seed a chat conversation with a real CVE lookup answer
    try:
        from aegis.ai import chat as chat_mod
        from aegis.webui.data import Repo
        import json as _json
        cid = store.create_conversation(uid, "Scan my dependencies for CVEs")
        sids = [j["session_id"] for j in store.jobs_for(uid) if j["session_id"]]
        ctx = chat_mod.ChatContext(Repo(db_path), store, sids)
        q = "Scan these dependencies:\n" + reqs
        store.add_message(cid, "user", q)
        res = chat_mod.respond(ctx, [{"role": "user", "content": q}])
        store.add_message(cid, "assistant", res.get("text", ""),
                          _json.dumps(res.get("cards", [])))
    except Exception as e:  # noqa: BLE001
        print(f"(chat seed skipped: {e})")
    return db_path


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else os.path.join("instance", "aegis.db")
    path = seed(target)
    print(f"seeded platform demo -> {path}\nlogin: {USER} / {PASSWORD}")
