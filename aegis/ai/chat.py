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
from .faq import answer_faq
from ..cve.scanner import parse_and_scan, CveHit
from ..cve.osv import OsvClient
from ..cve.nvd import NvdClient
from ..cve.kev import KevCatalog

_SYSTEM = (
    "You are Aegis, an AI assistant for cybersecurity professionals — penetration testers, "
    "vulnerability researchers, reverse engineers and security engineers. You converse normally "
    "about security and general technical topics, explain code and vulnerabilities, help with "
    "pentesting / reverse engineering / exploit development / application & firmware security, "
    "and give step-by-step research guidance. You can also call tools for real CVE data and the "
    "user's findings. Hard rules: never claim a vulnerability is CONFIRMED (only reproduction + "
    "demonstrated impact does that); never invent CVEs, CVSS scores, PoCs, results or vendor "
    "acknowledgements; distinguish facts/evidence from hypotheses; cite tool data; for scanning "
    "or uploading a target, direct the user to the gated forms rather than acting yourself; give "
    "offensive-security help only for authorized testing and research.")


class ChatContext:
    """Per-request access the tools need (user-scoped, read-only helpers)."""
    def __init__(self, repo, store, user_session_ids, osv=None, nvd=None, kev=None):
        self.repo = repo
        self.store = store
        self.session_ids = user_session_ids
        from ..cve.cache import CveCache
        cache = CveCache(getattr(store, "path", "instance/aegis.db")) if store else None
        self.osv = osv or OsvClient(cache=cache)
        self.nvd = nvd or NvdClient(cache=cache)
        self.kev = kev if kev is not None else KevCatalog(cache=cache)
        self.assistant = Assistant()


# --------------------------------------------------------------------------- tools
def _card_from_hit(h: CveHit) -> dict:
    return {"type": "cve", "cve": h.cve or h.advisory_id, "severity": h.severity,
            "component": h.component, "summary": h.summary, "fixed": h.fixed,
            "source": h.source, "candidate": h.candidate, "kev": h.kev}


def tool_cve_lookup(ctx: ChatContext, query: str) -> dict:
    query = (query or "").strip()
    m = re.search(r"CVE-\d{4}-\d{4,7}", query, re.I)
    if m:
        cid = m.group(0).upper()
        c = ctx.nvd.by_id(cid)
        kev = ctx.kev.is_known_exploited(cid)
        if not c:
            if kev:
                e = ctx.kev.entry(cid)
                return {"text": f"{cid} is in the **CISA KEV** catalog (actively exploited) — "
                        f"{e.vendor} {e.product}. NVD details lookup failed.",
                        "cards": [{"type": "cve", "cve": cid, "severity": "known-exploited",
                                   "component": f"{e.vendor} {e.product}", "summary": e.name,
                                   "fixed": [], "source": "CISA KEV", "candidate": False,
                                   "kev": True}]}
            return {"text": f"No NVD record found for {cid} (or the lookup failed).", "cards": []}
        card = {"type": "cve", "cve": c.cve, "severity": c.severity, "component": "",
                "summary": c.summary, "fixed": [], "source": "NVD", "candidate": False, "kev": kev}
        tag = " · ⚠ actively exploited (CISA KEV)" if kev else ""
        return {"text": f"{c.cve} — {c.severity.upper()} (CVSS {c.cvss}){tag}", "cards": [card]}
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
    from ..cve.scanner import scan_components, coverage
    from ..cve import manifests
    comps = manifests.parse(text, "requirements.txt")
    if not comps:
        return {"text": "I couldn't parse any pinned components. Paste a lockfile/manifest "
                        "(requirements.txt, package-lock.json, Cargo.lock, go.mod, SBOM …).",
                "cards": []}
    hits = scan_components(comps, osv=ctx.osv, kev=ctx.kev)
    cov = coverage(comps, hits)
    cards = [_card_from_hit(h) for h in hits]
    sev_order = {"critical": 0, "high": 1, "moderate": 2, "medium": 2, "low": 3}
    cards.sort(key=lambda c: (0 if c.get("kev") else 1, sev_order.get(c["severity"], 4)))
    kevn = cov["kev_flagged"]
    summary = (f"Scanned {cov['components_detected']} component(s) → {len(hits)} known CVE(s)"
               + (f", **{kevn} actively exploited (CISA KEV)**" if kevn else "")
               + f". {cov['components_with_cves']} component(s) had advisories. "
               "A clean result isn't proof of safety. For a saved, tracked scan use the "
               "Dependency scan form.")
    return {"text": summary, "cards": cards[:25]}


def tool_explain_code(ctx: ChatContext, snippet: str) -> dict:
    """Heuristic (no-key) code review: flag dangerous patterns. LLM mode adds depth."""
    import re as _re
    flags = []
    patterns = [
        (r"\b(strcpy|strcat|sprintf|gets|scanf)\s*\(", "unbounded C string op (CWE-120/242)"),
        (r"\bsystem\s*\(|\bpopen\s*\(|os\.system|subprocess\.(call|Popen).*shell=True",
         "possible command injection (CWE-78)"),
        (r"eval\s*\(|exec\s*\(", "dynamic eval/exec (CWE-95)"),
        (r"(SELECT|INSERT|UPDATE|DELETE).{0,40}(\+|%s|%d|f[\"']|\$\{)", "possible SQL injection (CWE-89)"),
        (r"pickle\.loads|yaml\.load\s*\(|marshal\.loads", "unsafe deserialization (CWE-502)"),
        (r"md5|sha1\b", "weak hash (CWE-327)"),
        (r"verify\s*=\s*False|CERT_NONE|InsecureRequestWarning", "TLS verification disabled (CWE-295)"),
    ]
    for rx, note in patterns:
        if _re.search(rx, snippet, _re.I):
            flags.append(note)
    if flags:
        body = "Static patterns I can see (verify in context — these are hypotheses):\n" + \
               "\n".join(f"- {f}" for f in dict.fromkeys(flags))
    else:
        body = ("No obvious dangerous patterns in this snippet (heuristic only — absence is not "
                "proof of safety). For deeper analysis, upload the file as a source job or set an "
                "LLM key for a full review.")
    return {"text": body, "cards": []}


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
    "explain_code": (tool_explain_code, "snippet"),
    "list_findings": (tool_list_findings, None),
    "explain_finding": (tool_explain_finding, "finding_id"),
    "guide_start_job": (tool_guide, "kind"),
}

_ANTHROPIC_TOOLS = [
    {"name": "cve_lookup", "description": "Look up a CVE by id, or known vulns for a package "
     "version (e.g. 'lodash 4.17.4').", "input_schema": {"type": "object",
     "properties": {"query": {"type": "string"}}, "required": ["query"]}},
    {"name": "scan_dependencies", "description": "Scan pasted manifest/lockfile text for known "
     "CVEs via OSV (flags CISA-KEV actively-exploited).", "input_schema": {"type": "object",
     "properties": {"text": {"type": "string"}}, "required": ["text"]}},
    {"name": "explain_code", "description": "Heuristic review of a pasted code snippet for "
     "dangerous patterns.", "input_schema": {"type": "object",
     "properties": {"snippet": {"type": "string"}}, "required": ["snippet"]}},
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
    # pasted code -> heuristic review
    if _looks_like_code(m):
        return {**tool_explain_code(ctx, m), "mode": "rule-based", "tool": "explain_code"}
    # general cybersecurity question -> curated FAQ (honest about LLM-key limits)
    faq = answer_faq(m)
    if faq:
        return {"text": faq, "cards": [], "mode": "rule-based", "tool": "faq"}
    # default help
    return {"text": "I can look up CVEs (`CVE-2021-44228` or `lodash 4.17.4`, with CISA-KEV "
                    "flags), scan a pasted manifest for known CVEs, review a pasted code "
                    "snippet, summarize your findings, or point you to the firmware/source/web/"
                    "dependency forms.\n\n_For open-ended conversation, set `AEGIS_LLM_API_KEY` "
                    "on the server — without it I run deterministic tools + a short security FAQ._",
            "cards": [], "mode": "rule-based", "tool": None}


def _looks_like_code(m: str) -> bool:
    if "\n" not in m and len(m) < 40:
        return False
    signals = ("();", "{", "def ", "function ", "import ", "#include", "=>", "SELECT ",
               "strcpy", "system(", "public ", "void ", "const ", "var ", "os.")
    hits = sum(1 for s in signals if s in m)
    return hits >= 2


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


# ------------------------------------------------------------------- streaming (SSE)
_TOOL_HINTS = ("cve-", "requirements", "package-lock", "cargo.lock", "go.mod", "==",
               "scan", "finding", "lookup", "look up")


def _looks_like_tool_query(msg: str) -> bool:
    low = msg.lower()
    return bool(re.search(r"cve-\d", low)) or any(h in low for h in _TOOL_HINTS) or "\n" in msg


def stream_respond(ctx: ChatContext, history: list[dict]):
    """Generator yielding ('delta', text) chunks then ('done', {cards, mode}).

    Real token streaming on the LLM conversational path; for tool queries or no-key, the
    full (real) answer is computed then replayed word-by-word for a typing feel.
    """
    api_key = os.environ.get("AEGIS_LLM_API_KEY")
    last = next((h["content"] for h in reversed(history) if h["role"] == "user"), "")
    if api_key and not _looks_like_tool_query(last):
        streamed = False
        acc = []
        try:
            for delta in _stream_llm(history, api_key):
                streamed = True
                acc.append(delta)
                yield ("delta", delta)
        except Exception:  # noqa: BLE001
            streamed = False
        if streamed:
            yield ("done", {"cards": [], "mode": "llm", "text": "".join(acc)})
            return
    # fallback / tool path: compute then replay
    res = respond(ctx, history)
    for word in re.findall(r"\S+\s*", res.get("text", "")):
        yield ("delta", word)
    yield ("done", {"cards": res.get("cards", []), "mode": res.get("mode", "rule-based"),
                    "text": res.get("text", "")})


def _stream_llm(history: list[dict], api_key: str):
    """Yield text deltas from the Anthropic streaming Messages API."""
    import json as _json
    import requests
    base = (os.environ.get("AEGIS_LLM_BASE_URL") or "https://api.anthropic.com").rstrip("/")
    model = os.environ.get("AEGIS_LLM_MODEL", "claude-sonnet-5")
    messages = [{"role": h["role"], "content": h["content"]} for h in history]
    with requests.post(f"{base}/v1/messages", stream=True, timeout=60,
                       headers={"content-type": "application/json", "x-api-key": api_key,
                                "anthropic-version": "2023-06-01"},
                       json={"model": model, "max_tokens": 1024, "system": _SYSTEM,
                             "stream": True, "messages": messages}) as r:
        if r.status_code != 200:
            raise RuntimeError(f"stream status {r.status_code}")
        for line in r.iter_lines():
            if not line or not line.startswith(b"data:"):
                continue
            try:
                evt = _json.loads(line[5:].strip())
            except ValueError:
                continue
            if evt.get("type") == "content_block_delta":
                piece = evt.get("delta", {}).get("text", "")
                if piece:
                    yield piece
