# Aegis Research AI

![Domains](https://img.shields.io/badge/domains-web%20%7C%20embedded-1f6feb)
![Engine](https://img.shields.io/badge/engine-evidence--driven-8957e5)
![Tests](https://img.shields.io/badge/tests-31%2F31%20passing-2da44e)
![Analysis](https://img.shields.io/badge/embedded-Clang%20AST%20%2B%20libFuzzer-8957e5)
![Dashboard](https://img.shields.io/badge/dashboard-Flask%20(read--only)-1f6feb)
![Safety](https://img.shields.io/badge/active%20testing-authorization%20gated-d1242f)

A modular, **evidence-driven** security-research platform with two domains sharing one
research engine:

1. **Web Application & API Security** — passive analysis + authorization-gated active tooling.
2. **Embedded / Firmware Security** — STM32 / OpenBLT source + ELF static analysis.

> **Safety first.** Active testing (network scans, any write/exploit) is **refused** unless the
> target is (a) marked authorized, (b) inside an explicit scope allowlist, and (c) approved by an
> operator. Passive analysis runs only on data you provide. **No fabricated findings** — a finding
> is `CONFIRMED` only when reproduction evidence is attached.

## The shared research engine
```
DISCOVERY → RECONNAISSANCE → ATTACK_SURFACE → HYPOTHESIS → STATIC
          → DYNAMIC → SAFE_POC → IMPACT → REPORTING
```
Classifications: `CONFIRMED` · `POTENTIAL` · `FALSE_POSITIVE` · `KNOWN` · `NOT_REACHABLE` · `UNRESOLVED`.
The engine enforces: **CONFIRMED requires reproduction-class evidence** (ASan/UBSan/repro-log/poc-run),
severity is never auto-escalated, and active actions pass the `Authorizer`.

## Quickstart
```bash
pip install -r requirements.txt          # stdlib-only core; pyyaml/requests/pytest optional
python3 -m pytest tests/ -q              # 31 passing
python3 examples/demo_workflow.py        # end-to-end authorized demo (no network)

# Web — passive (no network):
python3 -m aegis.cli web-passive --js app.js --headers resp.json --jwt "$TOKEN"
# Web — ACTIVE (authorized + in-scope + approval required):
python3 -m aegis.cli web-active --url https://app.authorized-lab.test --scope '*.authorized-lab.test' --yes
# Embedded — static C + ELF:
python3 -m aegis.cli embedded --src /path/to/openblt --bin firmware.elf
# Report:
python3 -m aegis.cli report --format md
```

## Web dashboard (read-only)
A Flask UI renders the engine's SQLite store — sessions, targets, findings, attached
evidence and the generated report. It is **read-only** (opens the DB with `mode=ro`) and
performs **no** analysis of its own; all research is still done by the CLI/engine.

```bash
pip install -r requirements-web.txt
python3 scripts/seed_dashboard_db.py        # run the REAL engine -> instance/aegis.db
python3 -m aegis.webui                       # http://127.0.0.1:8000  (dev server)
# production server (same entrypoint the deploys use):
gunicorn -b 0.0.0.0:8000 -w 2 "aegis.webui.app:create_app()"
```

### Screenshots
Genuine captures of the running dashboard (Chrome via Playwright, full-page). The data is
produced by the real engine — one CONFIRMED finding (reproduced **and** impact-demonstrated)
and nine POTENTIAL signals.

| Dashboard | Findings |
|---|---|
| [![Dashboard](docs/screenshots/01-dashboard.png)](docs/screenshots/01-dashboard.png) | [![Findings](docs/screenshots/02-findings.png)](docs/screenshots/02-findings.png) |

| Finding detail (evidence) | Generated report |
|---|---|
| [![Finding detail](docs/screenshots/03-finding-detail.png)](docs/screenshots/03-finding-detail.png) | [![Report](docs/screenshots/04-report.png)](docs/screenshots/04-report.png) |

| About / integrity model |
|---|
| [![About](docs/screenshots/05-about.png)](docs/screenshots/05-about.png) |

## Deploying the dashboard
The app serves as a standard WSGI service. Deployment artifacts are included:

- **`Dockerfile`** — builds a self-contained image; its `CMD` seeds a real session then runs
  gunicorn. `docker build -t aegis-research-ai . && docker run -p 8000:8000 aegis-research-ai`
- **`render.yaml`** — Render.com blueprint (free web service, health check at `/healthz`).
- **`Procfile`** — Heroku/Railway-style process declaration.

All three use the same start command: seed `instance/aegis.db`, then
`gunicorn … "aegis.webui.app:create_app()"`. The gunicorn entrypoint is verified locally
(all routes return `200`). A **public** live URL requires a hosting account — push this repo
to GitHub and point Render/Railway/Fly at it (the blueprint does the rest).

## Architecture
```
aegis/
  core/      engine.py (workflow + integrity rules) · models.py · db.py (SQLite)
             scope.py (authorization gate) · report.py (md/json)
  web/       passive.py (JS endpoints, CORS, JWT, headers — no network)
             integrations.py (semgrep passive · nuclei gated-active) · module.py
  embedded/  cparse.py (C functions/call-graph/memory-safety heuristics)
             clang_ast.py (Clang AST) · fuzz.py (libFuzzer) · elf.py · module.py
  webui/     app.py (Flask, read-only) · data.py (SQLite mode=ro) · templates/ · static/
  cli.py
config/example.yaml   scripts/seed_dashboard_db.py   tests/   examples/demo_workflow.py
Dockerfile   Procfile   render.yaml   requirements-web.txt
```

## What runs here (honest tool status)
Detected & usable: **semgrep, nuclei, clang, gdb, ghidra, playwright** (auto-detected; integrations
report availability and never claim a run that didn't happen). Not present: tree-sitter (→ regex/clang
fallback for C), AFL++, valgrind. The core engine is **stdlib-only** (sqlite3/argparse/json/re).

## Phase 2 — deep analysis (new)
- **Clang AST C analysis** (`embedded/clang_ast.py`): precise function/param extraction, call
  graph, line-accurate memory-safety sinks and division detection — with automatic **regex
  fallback** when firmware can't compile standalone. Comments/strings are blanked to avoid the
  false-positive flood (OpenBLT run: 9,492 → 132 signals).
- **libFuzzer harness pipeline** (`embedded/fuzz.py`): candidate (buffer+length) identification,
  **dependency-aware** harness generation (never assumes a function is safe to run in isolation —
  it documents required deps/init), sanitizer build (`clang -fsanitize=fuzzer,address,undefined`),
  run, crash **minimization**, and triage. Verified end-to-end on a vulnerable fixture.
- **Validation integrity**: evidence is categorized (static / dynamic / impact / hardware /
  host-sim). A crash is **DYNAMIC reproduction**, which sets `reproduced=True` but keeps the
  finding **POTENTIAL** — `CONFIRMED` additionally requires separate **impact** evidence.
  *(An ASan crash alone never establishes exploitability.)*
- **Real session:** [`docs/sessions/openblt-session.md`](docs/sessions/openblt-session.md) —
  OpenBLT `64beeee`, honest POTENTIAL signals, no vulnerability claimed.

## Scope & ethics
Operate only on assets you are authorized to test, inside the configured scope. Keep PoCs in
isolated environments. This tool will not attack third-party systems, bypass access controls on
unauthorized targets, or perform destructive actions without explicit operator approval.
