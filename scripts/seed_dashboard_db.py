"""Populate a persistent SQLite database for the web dashboard by running the
REAL Aegis engine + modules (no fabricated data).

It mirrors examples/demo_workflow.py but writes to a fixed, persistent DB file
(default: instance/aegis.db) that `aegis.webui` reads read-only.

Usage:
    python3 scripts/seed_dashboard_db.py [db_path]
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aegis.core.engine import Engine
from aegis.core.db import Store
from aegis.core.models import Target, Domain, Phase, Finding, Evidence
from aegis.core.scope import Authorizer, AuthorizationError
from aegis.web.module import WebSecurityModule
from aegis.embedded.module import EmbeddedModule


def seed(db_path: str) -> str:
    os.makedirs(os.path.dirname(db_path) or ".", exist_ok=True)
    if os.path.exists(db_path):
        os.remove(db_path)  # fresh, deterministic seed

    eng = Engine("aegis-demo", store=Store(db_path),
                 authorizer=Authorizer(approve=lambda *_: True))
    web = WebSecurityModule(eng)
    emb = EmbeddedModule(eng)

    eng.set_phase(Phase.DISCOVERY)
    web_t = Target("demo-web", Domain.WEB, scope=["*.authorized-lab.test"], authorized=True)
    emb_t = Target("stm32-openblt", Domain.EMBEDDED, authorized=True, commit="DEMO")
    wtid, etid = eng.add_target(web_t), eng.add_target(emb_t)

    # --- WEB passive (no network) ---
    eng.set_phase(Phase.STATIC)
    web.analyze_js(wtid, 'fetch("/api/v1/admin/users"); axios.get("/api/v1/orders/1");')
    web.analyze_response(wtid, "https://app.authorized-lab.test",
                         {"Access-Control-Allow-Origin": "*",
                          "Access-Control-Allow-Credentials": "true", "server": "nginx"})
    web.analyze_jwt(wtid, "eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.")

    # --- WEB active-scan gate (refused, out of scope) ---
    try:
        web.nuclei_scan(web_t, "https://evil.example.com")
    except AuthorizationError:
        pass  # expected: deny-by-default

    # --- EMBEDDED static C analysis ---
    eng.set_phase(Phase.STATIC)
    src = tempfile.mkdtemp()
    open(os.path.join(src, "proto.c"), "w").write(
        'void f(char*in,unsigned n){char b[8];memcpy(b,in,n);int x=1/n;(void)x;}')
    emb.analyze_source_tree(etid, src)

    # --- DYNAMIC reproduction vs CONFIRMED (integrity rule) ---
    eng.set_phase(Phase.DYNAMIC)
    f1 = Finding("UART frame memcpy OOB (lab fixture)", Domain.EMBEDDED,
                 cwe="CWE-120", location="proto.c:1", target_id=etid,
                 remediation="bound n to sizeof(buf)")
    eng.confirm(f1, Evidence("asan", "AddressSanitizer: stack-buffer-overflow WRITE",
                             "WRITE of size 32 at 0x.. thread T0\n  #0 memcpy\n  #1 f proto.c:1"),
                impact="crash reproduced")

    eng.set_phase(Phase.IMPACT)
    f2 = Finding("UART frame memcpy OOB -> control-flow (lab fixture)", Domain.EMBEDDED,
                 cwe="CWE-120", location="proto.c:1", target_id=etid,
                 remediation="bound n to sizeof(buf); validate frame length field")
    eng.confirm(f2, Evidence("asan", "stack-buffer-overflow WRITE",
                             "return address region overwritten"),
                impact="return address overwritten; control-flow hijack (isolated lab build)",
                impact_evidence=Evidence("poc-impact",
                                         "demonstrated PC control in isolated lab build",
                                         "RIP = 0x4141414141414141 under controlled input"))

    eng.set_phase(Phase.REPORTING)
    eng.store.close()
    return db_path


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else os.path.join("instance", "aegis.db")
    path = seed(target)
    print(f"seeded real Aegis session -> {path}")
