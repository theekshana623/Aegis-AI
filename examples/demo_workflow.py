"""End-to-end authorized workflow demo (no network, no real target).

Shows the shared engine driving both domains through the workflow phases, the
scope/authorization gate refusing an out-of-scope active scan, and a CONFIRMED
finding that required reproduction evidence.
"""
import os, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from aegis.core.engine import Engine
from aegis.core.db import Store
from aegis.core.models import Target, Domain, Phase, Finding, Evidence, Classification
from aegis.core.scope import Authorizer, AuthorizationError
from aegis.core import report as report_mod
from aegis.web.module import WebSecurityModule
from aegis.embedded.module import EmbeddedModule


def main():
    # Operator approves active actions interactively in real use; here: auto-approve
    # ONLY for in-scope authorized targets (the Authorizer still enforces scope).
    eng = Engine("demo", store=Store(tempfile.mktemp(suffix=".db")),
                 authorizer=Authorizer(approve=lambda *_: True))
    web = WebSecurityModule(eng)
    emb = EmbeddedModule(eng)

    eng.set_phase(Phase.DISCOVERY)
    web_t = Target("demo-web", Domain.WEB, scope=["*.authorized-lab.test"], authorized=True)
    emb_t = Target("stm32-fw", Domain.EMBEDDED, authorized=True, commit="DEMO")
    wtid, etid = eng.add_target(web_t), eng.add_target(emb_t)

    print("== WEB (passive, no network) ==")
    eng.set_phase(Phase.STATIC)
    eps = web.analyze_js(wtid, 'fetch("/api/v1/admin/users"); axios.get("/api/v1/orders/1");')
    print("  endpoints:", eps)
    web.analyze_response(wtid, "https://app.authorized-lab.test",
                         {"Access-Control-Allow-Origin": "*",
                          "Access-Control-Allow-Credentials": "true", "server": "nginx"})
    web.analyze_jwt(wtid, "eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.")

    print("== WEB active scan gate ==")
    try:
        web.nuclei_scan(web_t, "https://evil.example.com")  # OUT OF SCOPE
    except AuthorizationError as e:
        print("  [gate] refused out-of-scope active scan:", str(e)[:70], "...")

    print("== EMBEDDED (static C analysis) ==")
    eng.set_phase(Phase.STATIC)
    src = tempfile.mkdtemp()
    open(os.path.join(src, "proto.c"), "w").write(
        'void f(char*in,unsigned n){char b[8];memcpy(b,in,n);int x=1/n;(void)x;}')
    print("  c-static:", emb.analyze_source_tree(etid, src))

    print("== DYNAMIC reproduction vs. CONFIRMED (integrity rule) ==")
    eng.set_phase(Phase.DYNAMIC)
    # A reproduced crash => reproduced=True but stays POTENTIAL (exploitability not shown).
    f1 = Finding("UART frame memcpy OOB (lab fixture)", Domain.EMBEDDED,
                 cwe="CWE-120", location="proto.c:1", target_id=etid,
                 remediation="bound n to sizeof(buf)")
    eng.confirm(f1, Evidence("asan", "AddressSanitizer: stack-buffer-overflow WRITE"),
                impact="crash reproduced")
    print(f"  memcpy OOB -> reproduced={f1.reproduced}, class={f1.classification.value} "
          "(crash alone != exploitable)")
    # Only with separate IMPACT evidence does it become CONFIRMED.
    f2 = Finding("UART frame memcpy OOB -> control-flow (lab fixture)", Domain.EMBEDDED,
                 cwe="CWE-120", location="proto.c:1", target_id=etid)
    eng.set_phase(Phase.IMPACT)
    eng.confirm(f2, Evidence("asan", "stack-buffer-overflow WRITE"),
                impact="return address overwritten; control-flow hijack (lab)",
                impact_evidence=Evidence("poc-impact", "demonstrated PC control in isolated lab build"))
    print(f"  with impact evidence -> class={f2.classification.value}")

    eng.set_phase(Phase.REPORTING)
    print("\n" + report_mod.to_markdown(eng))


if __name__ == "__main__":
    main()
