"""Aegis Research AI — command-line interface.

Subcommands:
  web-passive   analyze a captured response (headers json) / JS file — no network
  web-active    run nuclei against an IN-SCOPE, AUTHORIZED url (requires --yes approval)
  embedded      static-analyze a C source tree and/or an ELF firmware image
  report        render the session report (md/json)

Active testing is refused unless the target is authorized, in scope, and --yes is given.
"""
from __future__ import annotations

import argparse
import json
import sys

from .core.engine import Engine
from .core.db import Store
from .core.models import Target, Domain
from .core.scope import Authorizer
from .core import report as report_mod
from .web.module import WebSecurityModule
from .embedded.module import EmbeddedModule


def _engine(db: str, approve: bool) -> Engine:
    authz = Authorizer(approve=(lambda *_: True) if approve else None,
                       require_approval=True)
    return Engine("aegis-cli", store=Store(db), authorizer=authz)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="aegis", description="Aegis Research AI")
    ap.add_argument("--db", default="aegis.db")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("web-passive", help="passive analysis of provided data (no network)")
    p.add_argument("--js", help="path to a JS file to extract endpoints from")
    p.add_argument("--headers", help="path to a JSON file of response headers")
    p.add_argument("--jwt", help="a JWT token string to structurally analyze")
    p.add_argument("--url", default="provided")

    p = sub.add_parser("web-active", help="ACTIVE nuclei scan (authorized+in-scope only)")
    p.add_argument("--url", required=True)
    p.add_argument("--scope", nargs="+", required=True, help="allowlist host globs")
    p.add_argument("--yes", action="store_true", help="operator approval for active testing")

    p = sub.add_parser("embedded", help="static C / ELF firmware analysis")
    p.add_argument("--src", help="C source tree root")
    p.add_argument("--bin", help="ELF firmware image")

    p = sub.add_parser("report", help="render the report")
    p.add_argument("--format", choices=["md", "json"], default="md")

    args = ap.parse_args(argv)

    if args.cmd == "web-passive":
        eng = _engine(args.db, approve=False)
        web = WebSecurityModule(eng)
        tid = eng.add_target(Target("web-passive", Domain.WEB, authorized=False))
        if args.js:
            eps = web.analyze_js(tid, open(args.js, errors="replace").read(), args.js)
            print(f"[+] {len(eps)} endpoints extracted:")
            for e in eps:
                print("   ", e)
        if args.headers:
            hdrs = json.load(open(args.headers))
            n = web.analyze_response(tid, args.url, hdrs)
            print(f"[+] {len(n)} header/CORS signals recorded (POTENTIAL)")
        if args.jwt:
            n = web.analyze_jwt(tid, args.jwt)
            print(f"[+] {len(n)} JWT signals recorded (POTENTIAL)")
        print(report_mod.to_markdown(eng))
        return 0

    if args.cmd == "web-active":
        eng = _engine(args.db, approve=args.yes)
        web = WebSecurityModule(eng)
        t = Target("web-active", Domain.WEB, scope=args.scope, authorized=True)
        eng.add_target(t)
        if not args.yes:
            print("[!] active testing requires --yes (operator approval). Refusing.", file=sys.stderr)
            return 2
        res = web.nuclei_scan(t, args.url)
        print(f"[active] nuclei status: {res['status']}, results: {len(res['results'])}")
        return 0

    if args.cmd == "embedded":
        eng = _engine(args.db, approve=False)
        emb = EmbeddedModule(eng)
        tid = eng.add_target(Target("embedded", Domain.EMBEDDED, authorized=True))
        if args.src:
            stats = emb.analyze_source_tree(tid, args.src)
            print(f"[+] C static: {stats}")
        if args.bin:
            info = emb.analyze_firmware_binary(tid, args.bin)
            print(f"[+] binary: {info}")
        print(report_mod.to_markdown(eng))
        return 0

    if args.cmd == "report":
        eng = _engine(args.db, approve=False)
        print(report_mod.to_json(eng) if args.format == "json" else report_mod.to_markdown(eng))
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
