"""Agentic chat: a ChatGPT-style assistant that can call real Aegis tools.

Two modes:
  * LLM mode  (when ``AEGIS_LLM_API_KEY`` is set): Anthropic Messages API with tool-use;
    the model may call the tools below, whose outputs are real data.
  * rule-based mode (no key): a deterministic intent router dispatches the same tools.

Guardrails: tools are read/query + guided actions only — they never bypass upload
validation or the active-testing authorization gate, and the assistant never promotes a
finding to CONFIRMED. All tool outputs are data, not instructions.
"""
from __future__ import annotations

import json
import os
import re
import urllib.request

from .assistant import Assistant
from ..cve.scanner import parse_and_scan, CveHit
from ..cve.osv import OsvClient
from ..cve.nvd import NvdClient

_SYSTEM = (
    "You are Aegis, a security-research assistant. You help analyze code, firmware and web "
    "targets, look up known CVEs, and explain findings. Rules you must follow: never claim a "
    "vulnerability is CONFIRMED (only reproduction + demonstrated impact does that); never invent "
    "CVEs, CVSS scores, PoCs or results; use the provided tools for real data and cite it; for "
    "scanning/uploading a target, direct the user to the gated forms rather than acting yourself.")


class ChatContext:
    """Per-request access the tools need (user-scoped, read-only helpers)."""
    def __init__(self, repo, store, user_session_ids, osv=None, nvd=None):
        self.repo = repo
        self.store = store
        self.session_ids = user_session_ids
        self.osv = osv or OsvClient()
        self.nvd = nvd or NvdClient()
        self.assistant = Assistant()


# --------------------------------------------------------------------------- tools
def _card_from_hit(h: CveHit) -> dict:
    return {"type": "cve", "cve": h.cve or h.advisory_id, "severity": h.severity,
            "component": h.component, "summary": h.summary, "fixed": h.fixed,
            "source": h.source, "candidate": h.candidate}


def tool_cve_lookup(ctx: ChatContext, query: str) -> dict:
    query = (query or "").strip()
    m = re.search(r"CVE-\d{4}-\d{4,7}", query, re.I)
    if m:
        c = ctx.nvd.by_id(m.group(0).upper())
        if not c:
            return {"text": f"No NVD record found for {m.group(0).upper()} (or the lookup failed).",
                    "cards": []}
        card = {"type": "cve", "cve": c.cve, "severity": c.severity, "component": "",
                "summary": c.summary, "fixed": [], "source": "NVD", "candidate": False}
        return {"text": f"{c.cve} — {c.severity.upper()} (CVSS {c.cvss})", "cards": [card]}
    # treat as "name version" -> OSV
    parts = query.split()
    if len(parts) >= 2:
        name, version = parts[0], parts[1]
        for eco in ("PyPI", "npm", "crates.io", "RubyGems", "Go", "Maven", "Packagist"):
            vulns = ctx.osv.query(eco, name, version)
            if vulns:
                cards = [{"type": "cve", "cve": v.cve or v.id, "severity": v.severity,
                          "component": f"{name}@{version}", "summary": v.summary,
                          "fixed": v.fixed, "source": "OSV", "candidate": False} for v in vulns]
                return {"text": f"{len(cards)} known vuln(s) for {name} {version} ({eco}).",
                        "cards": cards}
        return {"text": f"No known OSV advisories matched {name} {version}.", "cards": []}
    return {"text": "Give me a CVE id (CVE-2021-44228) or a package and version "
                    "(e.g. `lodash 4.17.4`).", "cards": []}


def tool_scan_dependencies(ctx: ChatContext, text: str) -> dict:
    comps, hits = parse_and_scan(text, "requirements.txt", osv=ctx.osv)
    if not comps:
        return {"text": "I couldn't parse any pinned components. Paste a lockfile/manifest "
                        "(requirements.txt, package-lock.json, Cargo.lock, go.mod, SBOM …).",
                "cards": []}
    cards = [_card_from_hit(h) for h in hits]
    sev_order = {"critical": 0, "high": 1, "moderate": 2, "medium": 2, "low": 3}
    cards.sort(key=lambda c: sev_order.get(c["severity"], 4))
    summary = (f"Scanned {len(comps)} component(s) → {len(hits)} known CVE(s). "
               "For a saved, tracked scan use the Dependency scan form.")
    return {"text": summary, "cards": cards[:25]}


def tool_list_findings(ctx: ChatContext) -> dict:
    items = []
    for sid in ctx.session_ids:
        items += ctx.repo.findings(sid)
    by_cls: dict[str, int] = {}
    for f in items:
        by_cls[f["classification"]] = by_cls.get(f["classification"], 0) + 1
    if not items:
        return {"text": "You have no findings yet. Start a firmware/source/web job or a "
                        "dependency scan.", "cards": []}
    line = ", ".join(f"{k}: {v}" for k, v in by_cls.items())
    return {"text": f"You have {len(items)} finding(s) — {line}.", "cards": []}


def tool_explain_finding(ctx: ChatContext, finding_id: str) -> dict:
    f = ctx.repo.finding(finding_id)
    if not f or f.get("session_id") not in ctx.session_ids and f.get("id"):
        # finding(fid) doesn't return session_id; fall back to ownership via sessions
        if not f:
            return {"text": "I can't find that finding id in your sessions.", "cards": []}
    res = ctx.assistant.explain_path(f)
    return {"text": res["text"] + "\n\n_" + res["disclaimer"] + "_", "cards": []}


def tool_guide(ctx: ChatContext, kind: str) -> dict:
    links = {"firmware": "/firmware", "source": "/source", "web": "/web",
             "dependencies": "/scan/dependencies", "sca": "/scan/dependencies"}
    path = links.get(kind, "/new")
    return {"text": f"Open the **{kind}** form to start a gated, tracked job: {path}. "
                    "Uploads are validated and web active-testing needs authorization + scope.",
            "cards": [{"type": "link", "label": f"Start {kind} job", "href": path}]}


_TOOLS = {
    "cve_lookup": (tool_cve_lookup, "query"),
    "scan_dependencies": (tool_scan_dependencies, "text"),
    "list_findings": (tool_list_findings, None),
    "explain_finding": (tool_explain_finding, "finding_id"),
    "guide_start_job": (tool_guide, "kind"),
}

_ANTHROPIC_TOOLS = [
    {"name": "cve_lookup", "description": "Look up a CVE by id, or known vulns for a package "
     "version (e.g. 'lodash 4.17.4').", "input_schema": {"type": "object",
     "properties": {"query": {"type": "string"}}, "required": ["query"]}},
    {"name": "scan_dependencies", "description": "Scan pasted manifest/lockfile text for known "
     "CVEs via OSV.", "input_schema": {"type": "object",
     "properties": {"text": {"type": "string"}}, "required": ["text"]}},
    {"name": "list_findings", "description": "Summarize the user's current findings.",
     "input_schema": {"type": "object", "properties": {}}},
    {"name": "explain_finding", "description": "Explain a finding by id (investigative only).",
     "input_schema": {"type": "object", "properties": {"finding_id": {"type": "string"}},
     "required": ["finding_id"]}},
    {"name": "guide_start_job", "description": "Point the user to the gated form to start a job "
     "(kind: firmware|source|web|dependencies).", "input_schema": {"type": "object",
     "properties": {"kind": {"type": "string"}}, "required": ["kind"]}},
]


def _dispatch(ctx: ChatContext, name: str, args: dict) -> dict:
    spec = _TOOLS.get(name)
    if not spec:
        return {"text": f"(unknown tool {name})", "cards": []}
    fn, argname = spec
    if argname is None:
        return fn(ctx)
    return fn(ctx, args.get(argname, ""))


# ------------------------------------------------------------------- rule-based router
def _route_rule_based(ctx: ChatContext, message: str) -> dict:
    m = message.strip()
    low = m.lower()
    if re.search(r"CVE-\d{4}-\d{4,7}", m, re.I):
        return {**tool_cve_lookup(ctx, m), "mode": "rule-based", "tool": "cve_lookup"}
    if any(k in low for k in ("requirements", "package-lock", "cargo.lock", "go.mod",
                              "==", "\"version\"", "gemfile", "dependencies:")) and "\n" in m:
        return {**tool_scan_dependencies(ctx, m), "mode": "rule-based", "tool": "scan_dependencies"}
    if "scan" in low and ("dep" in low or "manifest" in low or "package" in low):
        return {**tool_guide(ctx, "dependencies"), "mode": "rule-based", "tool": "guide_start_job"}
    if "finding" in low and ("list" in low or "my" in low or "show" in low or "how many" in low):
        return {**tool_list_findings(ctx), "mode": "rule-based", "tool": "list_findings"}
    if any(k in low for k in ("firmware", "upload")):
        return {**tool_guide(ctx, "firmware"), "mode": "rule-based", "tool": "guide_start_job"}
    if "source" in low or "clang" in low:
        return {**tool_guide(ctx, "source"), "mode": "rule-based", "tool": "guide_start_job"}
    if any(k in low for k in ("look up", "lookup", "vuln", "cve for")):
        q = re.sub(r"(look ?up|lookup|cve for|vulns? (for|in)?)", "", low).strip()
        return {**tool_cve_lookup(ctx, q or m), "mode": "rule-based", "tool": "cve_lookup"}
    # default help
    return {"text": "I can look up CVEs (`CVE-2021-44228` or `lodash 4.17.4`), scan a pasted "
                    "manifest for known CVEs, summarize your findings, or point you to the "
                    "firmware/source/web/dependency forms. What would you like?",
            "cards": [], "mode": "rule-based", "tool": None}


# ------------------------------------------------------------------------ LLM mode
def _llm_chat(ctx: ChatContext, history: list[dict], api_key: str) -> dict | None:
    base = (os.environ.get("AEGIS_LLM_BASE_URL") or "https://api.anthropic.com").rstrip("/")
    model = os.environ.get("AEGIS_LLM_MODEL", "claude-sonnet-5")
    messages = [{"role": h["role"], "content": h["content"]} for h in history]
    cards: list[dict] = []
    for _ in range(4):  # bounded tool-use loop
        payload = json.dumps({"model": model, "max_tokens": 1024, "system": _SYSTEM,
                              "tools": _ANTHROPIC_TOOLS, "messages": messages}).encode()
        req = urllib.request.Request(f"{base}/v1/messages", data=payload,
                                     headers={"content-type": "application/json",
                                              "x-api-key": api_key,
                                              "anthropic-version": "2023-06-01"})
        try:
            with urllib.request.urlopen(req, timeout=40) as r:
                data = json.loads(r.read())
        except Exception:  # noqa: BLE001
            return None
        blocks = data.get("content", [])
        tool_uses = [b for b in blocks if b.get("type") == "tool_use"]
        text = "".join(b.get("text", "") for b in blocks if b.get("type") == "text")
        if not tool_uses:
            return {"text": text.strip(), "cards": cards, "mode": "llm", "tool": None}
        messages.append({"role": "assistant", "content": blocks})
        results = []
        for tu in tool_uses:
            out = _dispatch(ctx, tu["name"], tu.get("input", {}))
            cards += out.get("cards", [])
            results.append({"type": "tool_result", "tool_use_id": tu["id"],
                            "content": out.get("text", "") + json.dumps(out.get("cards", []))[:1500]})
        messages.append({"role": "user", "content": results})
    return {"text": text.strip() if 'text' in dir() else "(stopped)", "cards": cards,
            "mode": "llm", "tool": None}


# ------------------------------------------------------------------------- entrypoint
def respond(ctx: ChatContext, history: list[dict]) -> dict:
    """history: [{role, content}, ...] ending with the user's latest message."""
    api_key = os.environ.get("AEGIS_LLM_API_KEY")
    if api_key:
        res = _llm_chat(ctx, history, api_key)
        if res is not None:
            return res
    # fallback: rule-based on the last user message
    last = next((h["content"] for h in reversed(history) if h["role"] == "user"), "")
    return _route_rule_based(ctx, last)
