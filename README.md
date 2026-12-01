# Aegis Research AI

![Domains](https://img.shields.io/badge/domains-web%20%7C%20embedded-1f6feb)
![Engine](https://img.shields.io/badge/engine-evidence--driven-8957e5)
![Tests](https://img.shields.io/badge/tests-104%2F104%20passing-2da44e)
![Analysis](https://img.shields.io/badge/embedded-Clang%20AST%20%2B%20binwalk%20%2B%20libFuzzer-8957e5)
![CVE](https://img.shields.io/badge/CVE-OSV%20%2B%20NVD%20%2B%20CISA%20KEV-1f6feb)
![Chat](https://img.shields.io/badge/AI-conversational%20assistant-8957e5)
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
Classifications: `CONFIRMED` · `POTENTIAL` · `KNOWN` · `UNRESOLVED` · `NOT_REPRODUCED` · `NOT_REACHABLE` · `FIXED` · `FALSE_POSITIVE`.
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

## AI cybersecurity assistant + CVE intelligence (new)
Aegis is an **AI-assisted cybersecurity research assistant**, not just a scanner. It detects a
target's **components/versions** and matches them against the authoritative CVE databases —
**OSV.dev** (GHSA/PyPA/RustSec/npm/Go…), **NVD 2.0**, and the **CISA KEV** catalog of
actively-exploited CVEs — and offers a **ChatGPT-style assistant** with streaming, file uploads, and
real tool use.

**Increment 3 additions:**
- **CISA KEV** — any matched CVE in the Known-Exploited catalog is flagged **actively exploited** and
  sorted first (the strongest "patch now" signal). GHSA advisories are labeled explicitly, and each
  scan returns an honest **coverage summary** (components matched / clean / caveats).
- **Conversational depth** — free-form security Q&A (pentest / reversing / exploit-dev / appsec /
  firmware) with **streaming** responses and conversation context. True open-ended chat needs
  `AEGIS_LLM_API_KEY`; **without a key** it runs deterministic tools + a curated security **FAQ** +
  heuristic **code review** (honestly labeled).
- **Chat file uploads** — attach code/logs for inline review, or firmware/source archives to start a
  gated, tracked analysis job from chat (validated, never executed).
- **Deep firmware** — **binwalk** signature inventory + extraction (matryoshka), then the carved
  ELFs/sources/manifests are run through the existing analyzers + CVE matching. Partial/failed
  extraction is reported honestly.
- **Web assessment** — an authorized, gated fetch now adds **technology/version fingerprinting** +
  endpoint/API discovery, cross-matched to OSV/NVD CVEs (+KEV).

> **Honest framing.** "Scan for all known CVEs" means matching detected components against the full
> advisory databases, **not** scanning an arbitrary target against millions of signatures. Firmware
> version-string matches are **candidates to verify** (`POTENTIAL`), not confirmed hits. "Discover new
> bugs" is the research pipeline (Clang-AST / dangerous-sink / fuzzing) **surfacing candidates for human
> validation** — no fabricated 0-days; `CONFIRMED` still needs reproduction + demonstrated impact.

**Known-CVE detection (real OSV/NVD data):**
- **Dependency SCA** — paste or upload a manifest/lockfile/**SBOM**; detected components are matched
  against OSV. Dependency CVEs are recorded as `KNOWN` with CVSS severity and **fix versions**.
  Supported: `requirements.txt`, `package-lock.json`/`package.json`/`yarn.lock`, `Cargo.lock`,
  `go.mod`, `Gemfile.lock`, `composer.lock`, `pom.xml`, and CycloneDX/SPDX SBOM JSON.
- **Firmware version-string CVEs** — components found in firmware strings (OpenSSL, BusyBox, Dropbear,
  …) → NVD candidate CVEs, labeled `POTENTIAL` / "verify".
- **Authorized web CVE scan** — nuclei CVE templates, still gated to authorized + in-scope + approved.

**Conversational assistant (`/` is now chat):** a chat-first interface where you can look up a CVE
(`CVE-2021-44228`), scan pasted dependencies, ask about your findings, and get explanations. It is
**pluggable**: with `AEGIS_LLM_API_KEY` set it uses the Anthropic API with tool-calling; without a key
it runs a deterministic **tool-routing** assistant. Either way its tools return **real OSV/NVD data**,
it never bypasses the upload/authorization gates, and it never marks a finding `CONFIRMED`.

Env vars: `AEGIS_LLM_API_KEY` (+ optional `AEGIS_LLM_BASE_URL`, `AEGIS_LLM_MODEL`) enables open-ended
LLM chat with streaming; `NVD_API_KEY` lifts NVD rate limits. CVE/KEV lookups need internet at scan
time (OSV/NVD queries + a periodic CISA KEV refresh; results cached). **Coverage is not exhaustive:**
matches are component/version-based, firmware version-string matches are **candidates to verify**,
binwalk extraction can be **partial or fail**, web assessment is fingerprint + CVE-match + gated
nuclei (not a full DAST), and **no finding is `CONFIRMED` without reproduction + demonstrated
impact**. Without an LLM key the assistant is deterministic tools + a curated FAQ, not free chat.

### CVE + chat screenshots
Genuine Playwright captures. The chat shows a real NVD lookup (Log4Shell) and real OSV dependency CVEs.

| Conversational assistant (real CVE data) | Known CVEs (OSV) |
|---|---|
| [![Chat](docs/screenshots/platform-16-chat-cve-lookup.png)](docs/screenshots/platform-16-chat-cve-lookup.png) | [![CVE list](docs/screenshots/platform-18-cve-list.png)](docs/screenshots/platform-18-cve-list.png) |

| Dependency CVE scan | CVE finding (evidence) |
|---|---|
| [![Dep scan](docs/screenshots/platform-17-dependency-scan.png)](docs/screenshots/platform-17-dependency-scan.png) | [![CVE finding](docs/screenshots/platform-20-cve-finding.png)](docs/screenshots/platform-20-cve-finding.png) |

Increment 3 — the assistant, KEV prioritization, and binwalk firmware extraction (real data):

| AI assistant (FAQ + KEV lookup) | Known CVEs — KEV first |
|---|---|
| [![Assistant](docs/screenshots/platform-23-chat-assistant.png)](docs/screenshots/platform-23-chat-assistant.png) | [![KEV CVEs](docs/screenshots/platform-21-cves-kev.png)](docs/screenshots/platform-21-cves-kev.png) |

| Firmware deep extraction (binwalk → carved ELF/manifest/version CVEs) |
|---|
| [![Firmware extract](docs/screenshots/platform-22-firmware-extract.png)](docs/screenshots/platform-22-firmware-extract.png) |

## Functional platform (multi-user, job-driven)
Beyond the CLI, Aegis ships a **functional web platform** (`aegis/server`) where authenticated
users submit an authorized URL *or* upload firmware/source, run **real analysis as tracked
background jobs**, investigate + validate findings with an AI assistant, and export reports.
This is **Increment 1** of a larger build — it delivers a genuinely working end-to-end backbone
and is honest about what is deferred to later increments.

```bash
# deps: Flask, gunicorn, weasyprint, defusedxml (werkzeug ships with Flask)
pip install -r requirements-web.txt
#   on an externally-managed distro (e.g. Kali/Debian, PEP 668) use a venv:
#   python3 -m venv .venv && . .venv/bin/activate && pip install -r requirements-web.txt
#   (or, if you accept the risk: pip install --break-system-packages -r requirements-web.txt)

python3 scripts/seed_platform_db.py          # demo user + REAL jobs (login: researcher / aegis-demo-pass)
python3 -m aegis.server                       # http://127.0.0.1:8000
# production:
gunicorn "aegis.server.app:create_app()"
```

**What works now (implemented + tested):**
- **Multi-user accounts** — register/login/logout, hashed passwords, CSRF on forms, per-user
  data isolation (you only see your own jobs/findings).
- **Research jobs** — background workers with stages, progress, per-job tool logs, cancellation,
  concurrency + timeout limits.
- **Safe uploads** — extension allowlist, 100 MB cap, SHA-256, archive extraction guarded against
  **zip bombs** (count/size/ratio) and **path traversal / symlinks**. Uploaded firmware is **never executed**.
- **Firmware analysis** — `file` type/arch ID (ARM/ARM64/MIPS/RISC-V/x86), `strings`,
  hardcoded-secret/credential heuristics, ELF section/symbol analysis, dangerous imported
  functions (`strcpy`/`system`/…).
- **Source (C/C++) analysis** — safe-extract + **Clang-AST** call-graph & memory-safety sinks.
- **Web analysis** — passive JS endpoint extraction, CORS, security headers, JWT, **Burp import**
  (XXE-hardened), plus one **authorized** metadata request gated by the `Authorizer`.
- **Validation engine** — `CONFIRMED` requires reproduction **and** demonstrated impact; classes
  include `NOT_REPRODUCED` and `FIXED`; severity is never auto-escalated.
- **AI research assistant** — pluggable: Anthropic API when `AEGIS_LLM_API_KEY` is set, otherwise
  deterministic rule-based analysis (caller tracing, missing-bounds, crash triage, report draft).
  **It never promotes a finding to CONFIRMED.**
- **Reports** — Markdown, JSON, and **PDF** (WeasyPrint) per job.

**Supported upload formats:** `.bin .hex .elf .fw .img .rom` · archives `.zip .tar .tar.gz .tgz` ·
source archives for C/C++ analysis.

**Deferred to later increments (NOT claimed working yet):** deep firmware extraction (binwalk /
filesystem / radare2 deep call-graph / in-job fuzzing); web DAST, DNS/TLS recon at scale, full
Burp project import, IDOR/BOLA with proven unauthorized access; container-isolated workers for
untrusted firmware (current workers are in-process threads — Docker daemon isn't available in the
build sandbox, so true sandboxing is a deploy-time concern); AFL++ (libFuzzer is used).

### Platform screenshots
Genuine full-page captures (Chrome via Playwright) of the running platform, authenticated as a
seeded demo user with **real** jobs (firmware ELF, C source, web passive) producing 12 findings.

| Dashboard | Firmware analysis (live job) |
|---|---|
| [![Dashboard](docs/screenshots/platform-02-dashboard.png)](docs/screenshots/platform-02-dashboard.png) | [![Firmware results](docs/screenshots/platform-07-firmware-results.png)](docs/screenshots/platform-07-firmware-results.png) |

| Analyze a Website (submission) | Upload Firmware |
|---|---|
| [![Web submit](docs/screenshots/platform-04-web-submit.png)](docs/screenshots/platform-04-web-submit.png) | [![Firmware upload](docs/screenshots/platform-06-firmware-upload.png)](docs/screenshots/platform-06-firmware-upload.png) |

| Finding + AI assistant | Evidence viewer |
|---|---|
| [![AI assist](docs/screenshots/platform-14-ai-assist.png)](docs/screenshots/platform-14-ai-assist.png) | [![Evidence](docs/screenshots/platform-09-evidence.png)](docs/screenshots/platform-09-evidence.png) |

| Research jobs | Reports (MD / JSON / PDF) |
|---|---|
| [![Jobs](docs/screenshots/platform-11-jobs.png)](docs/screenshots/platform-11-jobs.png) | [![Reports](docs/screenshots/platform-10-reports.png)](docs/screenshots/platform-10-reports.png) |

## Web dashboard (read-only)
A separate, preserved Flask UI (`aegis/webui`) renders the engine's SQLite store — sessions,
targets, findings, attached evidence and the generated report. It is **read-only** (opens the DB
with `mode=ro`) and performs **no** analysis of its own; all research is still done by the CLI/engine.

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

## Deploying
Both the platform and the read-only dashboard are standard WSGI services. Deployment artifacts:

- **`Dockerfile`** — builds a self-contained image (adds clang + WeasyPrint system libs); its
  `CMD` seeds a demo session then runs gunicorn for the **platform**.
  `docker build -t aegis-research-ai . && docker run -p 8000:8000 aegis-research-ai`
- **`render.yaml`** — Render.com blueprint (free web service, health check at `/healthz`).
- **`Procfile`** — Heroku/Railway-style process declaration.

All use `gunicorn "aegis.server.app:create_app()"`. The gunicorn entrypoint is verified locally
(all routes return `200`). The read-only dashboard still runs standalone via
`gunicorn "aegis.webui.app:create_app()"`. A **public** live URL requires a hosting account —
push to GitHub and point Render/Railway/Fly at it.

## Architecture
```
aegis/
  core/      engine.py (workflow + integrity rules) · models.py · db.py (SQLite)
             scope.py (authorization gate) · report.py (md/json)
  web/       passive.py (JS endpoints, CORS, JWT, headers) · burp.py (XXE-hardened import)
             integrations.py (semgrep passive · nuclei gated-active) · module.py
  embedded/  cparse.py · clang_ast.py (Clang AST) · fuzz.py (libFuzzer)
             fw.py (file/strings/secrets/ELF symbols) · elf.py · module.py
  ai/        assistant.py (pluggable LLM + fallback) · chat.py (agentic chat + tools)
  cve/       manifests.py (SBOM/lockfiles) · osv.py · nvd.py · firmware_cve.py · scanner.py · cache.py
  server/    app.py (Flask factory) · auth.py · security.py (login/CSRF) · db.py (users/jobs/chat)
             uploads.py · jobs.py (workers) · orchestrator.py (+sca/CVE stages) · reports.py (md/json/pdf)
             views.py · views_chat.py · views_cve.py · templates/ (chat-first) · static/
  webui/     app.py (Flask, read-only) · data.py (SQLite mode=ro) · templates/ · static/
  cli.py
scripts/  seed_platform_db.py · seed_dashboard_db.py      tests/ (60 passing)   examples/
Dockerfile   Procfile   render.yaml   requirements-web.txt
```

## What runs here (honest tool status)
Detected & usable: **clang, binwalk, radare2, objdump/readelf/nm/strings/file, weasyprint,
playwright (via system Chrome), semgrep, nuclei**, and the **OSV.dev + NVD** CVE APIs (reachable;
results cached). Not present: **AFL++** (libFuzzer used), dedicated SCA binaries like osv-scanner/
grype/trivy (CVE matching is done directly via the OSV/NVD APIs), tree-sitter (→ clang/regex),
lief/pyelftools (→ readelf/objdump/capstone), and the **Docker daemon** in this build sandbox
(container-isolated workers are a deploy-time concern). The core engine stays **stdlib-only**; the
platform adds Flask + WeasyPrint + defusedxml + requests.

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
