# Aegis Research AI

![Domains](https://img.shields.io/badge/domains-web%20%7C%20embedded-1f6feb)
![Engine](https://img.shields.io/badge/engine-evidence--driven-8957e5)
![Tests](https://img.shields.io/badge/tests-25%2F25%20passing-2da44e)
![Analysis](https://img.shields.io/badge/embedded-Clang%20AST%20%2B%20libFuzzer-8957e5)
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
python3 -m pytest tests/ -q              # 25 passing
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

## Architecture
```
aegis/
  core/      engine.py (workflow + integrity rules) · models.py · db.py (SQLite)
             scope.py (authorization gate) · report.py (md/json)
  web/       passive.py (JS endpoints, CORS, JWT, headers — no network)
             integrations.py (semgrep passive · nuclei gated-active) · module.py
  embedded/  cparse.py (C functions/call-graph/memory-safety heuristics)
             elf.py (ELF header + sections) · module.py
  cli.py
config/example.yaml   tests/   examples/demo_workflow.py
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
