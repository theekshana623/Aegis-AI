"""Job orchestration: drive the engine + modules through real analysis stages.

Each function runs inside a worker thread, updating the job's stage/progress/logs via
the PlatformStore and writing findings/evidence into the job's Engine session. It
checks ``ctx.cancelled()`` between stages for cooperative cancellation.

Only analyses that are actually implemented + tested are run here. Unsupported inputs
(encrypted images, missing symbols, non-C source) are reported honestly, not faked.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Callable

from ..core.engine import Engine
from ..core.models import Target, Domain, Phase, Finding, Evidence, Classification
from ..core.scope import Authorizer
from ..embedded import fw, elf, clang_ast, extract as fw_extract
from ..embedded.module import EmbeddedModule
from ..web import passive, burp as burp_mod, integrations
from ..cve import scanner as cve_scanner
from ..cve.cache import CveCache
from ..cve.osv import OsvClient
from ..cve.nvd import NvdClient
from ..cve.kev import KevCatalog
from . import uploads


@dataclass
class JobCtx:
    store: object                 # PlatformStore
    job_id: str
    engine: Engine
    cancelled: Callable[[], bool]

    def stage(self, name: str, progress: int) -> None:
        self.store.update_job(self.job_id, stage=name, progress=progress)
        self.store.add_log(self.job_id, "info", f"stage: {name}")

    def log(self, level: str, msg: str) -> None:
        self.store.add_log(self.job_id, level, msg)


class Cancelled(Exception):
    pass


def _checkpoint(ctx: JobCtx) -> None:
    if ctx.cancelled():
        raise Cancelled()


# --------------------------------------------------------------------------- firmware
def run_firmware_job(ctx: JobCtx, target_id: str, file_path: str, filename: str) -> dict:
    emb = EmbeddedModule(ctx.engine)
    ctx.engine.set_phase(Phase.RECONNAISSANCE)

    ctx.stage("identify", 10)
    ident = fw.identify(file_path)
    ctx.engine.add_evidence(Evidence("fw-identify", f"file: {ident.get('description','?')}",
                                     str(ident)))
    ctx.log("info", f"type: {ident.get('description','?')} arch={ident.get('arch')}")
    _checkpoint(ctx)

    ctx.stage("strings", 25)
    strings = fw.extract_strings(file_path)
    ctx.engine.add_evidence(Evidence("fw-strings", f"{len(strings)} strings extracted",
                                     "\n".join(strings[:500])))
    _checkpoint(ctx)

    ctx.stage("secret-scan", 40)
    secrets = fw.scan_secrets(strings)
    for s in secrets:
        _emit(ctx, target_id, f"Possible hardcoded secret: {s['detail']}", Domain.EMBEDDED,
              cwe=s["cwe"], location=filename, severity="medium",
              remediation="Remove secrets from firmware; use secure provisioning/key storage.")
    ctx.log("info", f"secret candidates: {len(secrets)}")
    _checkpoint(ctx)

    ctx.stage("binary-analysis", 55)
    if ident.get("is_elf"):
        info = elf.analyze_binary(file_path)
        ctx.engine.add_evidence(Evidence("elf", f"ELF {info.get('machine','?')} "
                                         f"{info.get('class','')}", str(info)))
        for d in fw.dangerous_imports(file_path):
            _emit(ctx, target_id, f"Dangerous library call: {d['detail']}", Domain.EMBEDDED,
                  cwe=d["cwe"], location=f"{filename}:{d['symbol']}", severity="low",
                  remediation="Audit each call site; prefer bounded APIs (strlcpy/snprintf).")
    else:
        ctx.log("warn", "not an ELF — flat/firmware image; symbol analysis skipped "
                        "(deep extraction is a later increment)")
        ctx.engine.add_evidence(Evidence("fw-note",
                                "non-ELF image: symbol/section analysis not applicable",
                                ident.get("description", "")))
    _checkpoint(ctx)

    ctx.stage("extract", 68)
    extra_strings = _extract_stage(ctx, target_id, file_path, filename)
    _checkpoint(ctx)

    ctx.stage("cve-candidates", 85)
    _firmware_cve_stage(ctx, target_id, strings + extra_strings)

    ctx.stage("done", 100)
    return _summary(ctx)


def _extract_stage(ctx: JobCtx, target_id: str, file_path: str, filename: str) -> list:
    """binwalk inventory + extraction, then analyze carved ELFs/sources/manifests.
    Returns extra strings collected from extracted text (for the CVE stage)."""
    import os
    import tempfile
    extra_strings: list = []
    sig = fw_extract.signature_scan(file_path)
    if sig:
        inv = "\n".join(f"@{s['offset']}: {s['description']}" for s in sig[:60])
        ctx.engine.add_evidence(Evidence("fw-extract",
                                f"binwalk: {len(sig)} signature(s)", inv))
        ctx.log("info", f"binwalk signatures: {len(sig)}")
    if not fw_extract.available():
        ctx.log("warn", "binwalk not installed — extraction skipped")
        return extra_strings
    dest = tempfile.mkdtemp(prefix="aegis-extract-")
    res = fw_extract.extract(file_path, dest)
    ctx.log("info", f"extraction: {res['status']} ({len(res['files'])} files) {res['note']}")
    ctx.engine.add_evidence(Evidence("fw-extract",
                            f"extraction {res['status']}: {len(res['files'])} files",
                            res.get("note", "")))
    if not res["files"]:
        return extra_strings
    cls = fw_extract.find_analyzable(dest, res["files"])
    # carved ELF binaries -> dangerous imports
    for elf_path in cls["elves"]:
        for d in fw.dangerous_imports(elf_path):
            _emit(ctx, target_id, f"Dangerous call in carved binary: {d['detail']}",
                  Domain.EMBEDDED, cwe=d["cwe"],
                  location=f"{filename}!{os.path.basename(elf_path)}:{d['symbol']}",
                  severity="low", remediation="Audit the carved binary; prefer bounded APIs.")
        extra_strings += fw.extract_strings(elf_path, limit=2000)
    # carved sources -> clang-AST
    if cls["sources"]:
        emb = EmbeddedModule(ctx.engine)
        roots = {os.path.dirname(s) for s in cls["sources"]}
        for root in list(roots)[:10]:
            try:
                emb.analyze_source_tree(target_id, root)
            except Exception as e:  # noqa: BLE001
                ctx.log("warn", f"carved source analysis skipped: {e}")
    # carved manifests -> SCA
    for mf in cls["manifests"]:
        try:
            with open(mf, errors="replace") as f:
                text = f.read()
            comps, hits = cve_scanner.parse_and_scan(text, os.path.basename(mf),
                                                     osv=OsvClient(cache=CveCache(ctx.store.path)))
            cve_scanner.record_hits(ctx.engine, target_id, hits)
            if hits:
                ctx.log("info", f"carved {os.path.basename(mf)}: {len(hits)} CVEs")
        except Exception as e:  # noqa: BLE001
            ctx.log("warn", f"carved manifest scan skipped: {e}")
    # carved text -> extra strings for version-string CVE stage
    for t in cls["texts"][:50]:
        try:
            with open(t, errors="replace") as f:
                extra_strings += f.read().splitlines()[:500]
        except OSError:
            pass
    return extra_strings


def _firmware_cve_stage(ctx: JobCtx, target_id: str, strings: list) -> None:
    """Version-string component detection -> NVD candidate CVEs (POTENTIAL / verify)."""
    try:
        cache = CveCache(ctx.store.path)
        hits = cve_scanner.scan_firmware_strings(
            strings, osv=OsvClient(cache=cache), nvd=NvdClient(cache=cache),
            kev=KevCatalog(cache=cache))
    except Exception as e:  # noqa: BLE001 — never fabricate on failure
        ctx.log("warn", f"CVE candidate lookup skipped: {e}")
        return
    n = cve_scanner.record_hits(ctx.engine, target_id, hits)
    ctx.log("info", f"firmware CVE candidates (version-string, verify): {n}")


# ----------------------------------------------------------------------------- source
def run_source_job(ctx: JobCtx, target_id: str, root_dir: str) -> dict:
    emb = EmbeddedModule(ctx.engine)
    ctx.engine.set_phase(Phase.STATIC)
    ctx.stage("clang-ast", 40)
    c_files = [os.path.join(dp, n) for dp, _, ns in os.walk(root_dir)
               for n in ns if n.endswith((".c", ".h"))]
    if not c_files:
        ctx.log("warn", "no C/C++ sources found in archive; nothing to analyse with Clang AST")
        ctx.engine.add_evidence(Evidence("c-static", "0 C files", f"root={root_dir}"))
        ctx.stage("done", 100)
        return _summary(ctx)
    res = emb.analyze_source_tree(target_id, root_dir)
    ctx.log("info", f"clang-ast: {res['files']} files, {res['functions']} functions, "
                    f"{res['signals']} sink signals")
    ctx.stage("done", 100)
    return _summary(ctx)


# -------------------------------------------------------------------------- dependency SCA
def run_sca_job(ctx: JobCtx, target_id: str, manifests: list) -> dict:
    """manifests: list of (filename, text). Detect components -> OSV known CVEs (KNOWN)."""
    ctx.engine.set_phase(Phase.RECONNAISSANCE)
    cache = CveCache(ctx.store.path)
    osv = OsvClient(cache=cache)
    kev = KevCatalog(cache=cache)
    total_components = 0
    total_hits = 0
    kev_total = 0
    for i, (filename, text) in enumerate(manifests):
        ctx.stage(f"scan:{filename}", min(20 + i * 20, 90))
        comps = cve_scanner.manifests.parse(text, filename)
        hits = cve_scanner.scan_components(comps, osv=osv, kev=kev)
        cov = cve_scanner.coverage(comps, hits)
        kev_total += cov["kev_flagged"]
        total_components += len(comps)
        ctx.engine.add_evidence(Evidence("sca", f"{filename}: {len(comps)} components, "
                                         f"{len(hits)} known CVEs, {cov['kev_flagged']} KEV",
                                         "coverage: " + str(cov)))
        total_hits += cve_scanner.record_hits(ctx.engine, target_id, hits)
        ctx.log("info", f"{filename}: {len(comps)} components -> {total_hits} CVEs "
                        f"({kev_total} actively exploited)")
        _checkpoint(ctx)
    if total_components == 0:
        ctx.log("warn", "no pinned components parsed from the provided manifest(s)")
    ctx.stage("done", 100)
    return _summary(ctx)


# -------------------------------------------------------------------------------- web
def run_web_job(ctx: JobCtx, target: Target, artifacts: dict) -> dict:
    """artifacts: {js, headers (dict), jwt, burp_bytes}. Passive by default; a single
    authorized metadata GET runs only if target is authorized+in-scope+approved."""
    ctx.engine.set_phase(Phase.STATIC)
    target_id = ctx.engine.add_target(target)

    ctx.stage("passive-js", 20)
    js = artifacts.get("js")
    if js:
        eps = passive.extract_js_endpoints(js)
        ctx.engine.add_evidence(Evidence("js-extract", f"{len(eps)} endpoints", "\n".join(eps)))
        ctx.log("info", f"JS endpoints: {len(eps)}")
    _checkpoint(ctx)

    ctx.stage("passive-headers", 40)
    headers = artifacts.get("headers") or {}
    if headers:
        for issue in passive.analyze_cors(headers):
            _emit(ctx, target_id, f"CORS misconfiguration: {issue['detail']}", Domain.WEB,
                  cwe=issue["cwe"], severity=issue["severity"], location=target.name)
        for issue in passive.analyze_security_headers(headers):
            _emit(ctx, target_id, f"Missing security header: {issue['detail']}", Domain.WEB,
                  cwe=issue["cwe"], severity=issue["severity"], location=target.name)
    _checkpoint(ctx)

    ctx.stage("passive-jwt", 55)
    jwt = artifacts.get("jwt")
    if jwt:
        for issue in passive.analyze_jwt(jwt):
            _emit(ctx, target_id, f"JWT weakness: {issue['detail']}", Domain.WEB,
                  cwe=issue["cwe"], severity=issue["severity"], location="token")
    _checkpoint(ctx)

    ctx.stage("burp-import", 70)
    burp_bytes = artifacts.get("burp_bytes")
    if burp_bytes:
        items = burp_mod.parse(burp_bytes)
        ctx.engine.add_evidence(Evidence("burp", f"{len(items)} Burp item(s) imported", ""))
        for it in items:
            if it["response_headers"]:
                for issue in passive.analyze_security_headers(it["response_headers"]):
                    _emit(ctx, target_id, f"Missing security header: {issue['detail']}",
                          Domain.WEB, cwe=issue["cwe"], severity=issue["severity"],
                          location=it["url"] or target.name)
            if it.get("bearer"):
                for issue in passive.analyze_jwt(it["bearer"]):
                    _emit(ctx, target_id, f"JWT weakness: {issue['detail']}", Domain.WEB,
                          cwe=issue["cwe"], severity=issue["severity"],
                          location=it["url"] or "token")
    _checkpoint(ctx)

    ctx.stage("authorized-metadata", 80)
    _maybe_metadata_fetch(ctx, target)

    if artifacts.get("nuclei_cve"):
        ctx.stage("authorized-cve-scan", 92)
        _maybe_nuclei_cve(ctx, target)

    ctx.stage("done", 100)
    return _summary(ctx)


def _maybe_nuclei_cve(ctx: JobCtx, target: Target) -> None:
    """Authorized nuclei CVE-template scan — ONLY if the Authorizer allows this url."""
    url = target.notes if target.notes.startswith("http") else ""
    if not url or not ctx.engine.authorizer.allows_active(target, url, "nuclei-cve"):
        ctx.log("info", "nuclei CVE scan skipped (not authorized/in-scope/approved)")
        return
    try:
        res = integrations.run_nuclei(url, ctx.engine.authorizer, target, templates="cves/")
    except Exception as e:  # noqa: BLE001
        ctx.log("warn", f"nuclei scan skipped: {e}")
        return
    if res["status"] != "ran":
        ctx.log("warn", f"nuclei: {res['status']}")
        return
    tid = target.id
    for r in res["results"]:
        info = r.get("info", {})
        name = info.get("name", r.get("template-id", "nuclei finding"))
        sev = info.get("severity", "unknown")
        cve = next((x for x in (info.get("classification", {}) or {}).get("cve-id", []) or []), None)
        ctx.engine.add_evidence(Evidence("nuclei", f"{name} @ {r.get('matched-at', url)}",
                                         str(r)[:2000]))
        _emit(ctx, tid, f"{cve + ': ' if cve else ''}{name}", Domain.WEB,
              cwe=None, severity=sev, location=r.get("matched-at", url),
              remediation="Verify the match against the authorized target and patch.")
    ctx.log("info", f"authorized nuclei CVE scan: {len(res['results'])} result(s)")


def _maybe_metadata_fetch(ctx: JobCtx, target: Target) -> None:
    """A single HTTPS GET for security headers/TLS — ONLY if the Authorizer allows it."""
    url = target.notes if target.notes.startswith("http") else ""
    if not url:
        return
    action = "http-metadata-get"
    if not ctx.engine.authorizer.allows_active(target, url, action):
        ctx.log("info", "authorized metadata fetch skipped (not authorized/in-scope/approved)")
        return
    try:
        import requests  # optional
        r = requests.get(url, timeout=10, allow_redirects=False)
        hdrs = dict(r.headers)
        html = r.text[:200000] if r.headers.get("content-type", "").startswith("text") else ""
        ctx.engine.add_evidence(Evidence("http-repro",
                                f"GET {url} -> {r.status_code}", str(hdrs)[:4000]))
        tid = target.id
        for issue in passive.analyze_security_headers(hdrs):
            _emit(ctx, tid, f"Missing security header: {issue['detail']}", Domain.WEB,
                  cwe=issue["cwe"], severity=issue["severity"], location=url)
        ctx.log("info", f"authorized metadata GET {url} -> {r.status_code}")
        _web_assessment(ctx, tid, url, hdrs, html)
    except Exception as e:  # noqa: BLE001
        ctx.log("warn", f"metadata fetch failed: {e}")


def _web_assessment(ctx: JobCtx, tid: str, url: str, headers: dict, html: str) -> None:
    """Technology/version fingerprint + endpoint discovery + tech->CVE cross-match."""
    from ..web import recon
    techs = recon.fingerprint(headers, html)
    if techs:
        inv = "\n".join(f"{t.name} {t.version or '?'} (via {t.source})" for t in techs)
        ctx.engine.add_evidence(Evidence("web-recon", f"{len(techs)} technologies fingerprinted", inv))
        ctx.log("info", f"fingerprint: {', '.join(t.name for t in techs)}")
    endpoints = recon.discover_endpoints(html, url)
    ctx.engine.add_evidence(Evidence("web-recon",
                            f"endpoints: {len(endpoints['links'])} links, "
                            f"{len(endpoints['scripts'])} scripts, {len(endpoints['apis'])} api",
                            str(endpoints)[:4000]))
    # cross-match versioned tech -> CVEs
    cache = CveCache(ctx.store.path)
    osv, nvd, kev = OsvClient(cache=cache), NvdClient(cache=cache), KevCatalog(cache=cache)
    hits = []
    for t in techs:
        if not t.version:
            continue
        if t.ecosystem:  # e.g. npm libs -> OSV
            for v in osv.query(t.ecosystem, t.name, t.version):
                hits.append(cve_scanner.CveHit(cve=v.cve, advisory_id=v.id,
                            component=f"{t.name}@{t.version}", severity=v.severity,
                            summary=v.summary, fixed=v.fixed,
                            source=cve_scanner._osv_source(v.id), candidate=False))
        else:            # servers/frameworks -> NVD candidates
            for c in nvd.search(t.name, t.version, limit=3):
                hits.append(cve_scanner.CveHit(cve=c.cve, advisory_id=c.cve,
                            component=f"{t.name} {t.version}", severity=c.severity,
                            summary=c.summary, fixed=[], source="NVD", candidate=True))
    cve_scanner._apply_kev(hits, kev)
    n = cve_scanner.record_hits(ctx.engine, tid, hits)
    if n:
        ctx.log("info", f"web tech CVE matches: {n}")


# ---------------------------------------------------------------------------- helpers
def _emit(ctx: JobCtx, target_id: str, title: str, domain: Domain, *, cwe=None,
          severity=None, location="", remediation="") -> str:
    f = Finding(title=title, domain=domain, classification=Classification.POTENTIAL,
                target_id=target_id, cwe=cwe, severity=severity, location=location,
                remediation=remediation or "Verify reachability and impact before acting.")
    return ctx.engine.record_finding(f)


def _summary(ctx: JobCtx) -> dict:
    s = ctx.engine.summary()
    return {"session": s["session"], "counts": s["counts"], "findings": len(s["findings"])}
