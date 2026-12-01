"""AI research assistant — pluggable LLM with a deterministic fallback.

Design rules (enforced):
  * The assistant INVESTIGATES and EXPLAINS. It never changes a finding's
    classification and never asserts a vulnerability is confirmed.
  * LLM mode is used only when ``AEGIS_LLM_API_KEY`` is set; otherwise every method
    returns a deterministic, rule-based analysis derived from the AST / evidence.
  * Every answer is labelled with its source ("llm" or "rule-based") and carries the
    reminder that conclusions are hypotheses until validated with reproduction + impact.
"""
from __future__ import annotations

import json
import os
import urllib.request

_DISCLAIMER = ("This is an investigative aid, not a verdict. A hypothesis becomes a "
               "CONFIRMED finding only with a reachable path, reproduction, and demonstrated "
               "security impact — never from reasoning alone.")


class Assistant:
    def __init__(self, api_key: str | None = None, model: str = "claude-sonnet-5",
                 base_url: str | None = None):
        self.api_key = api_key or os.environ.get("AEGIS_LLM_API_KEY")
        self.model = os.environ.get("AEGIS_LLM_MODEL", model)
        self.base_url = (base_url or os.environ.get("AEGIS_LLM_BASE_URL")
                         or "https://api.anthropic.com").rstrip("/")

    @property
    def mode(self) -> str:
        return "llm" if self.api_key else "rule-based"

    # --- public capabilities ---
    def trace_callers(self, analysis, func: str) -> dict:
        callers = [caller for caller, callees in analysis.callgraph.items() if func in callees]
        callees = analysis.callgraph.get(func, [])
        body = (f"`{func}` is called by: {', '.join(callers) or '(no in-file callers found)'}.\n"
                f"`{func}` itself calls: {', '.join(callees) or '(none tracked)'}.\n"
                "Follow attacker-reachable callers to decide whether input reaches the sink.")
        return self._wrap("trace_callers", body,
                          {"func": func, "callers": callers, "callees": callees})

    def suggest_missing_checks(self, analysis) -> dict:
        sinks = [f for f in analysis.findings]
        lines = [f"- {f.cwe} at line {f.line}: {f.note} — confirm the length/index/divisor is "
                 f"bounded and attacker-independent before the call." for f in sinks]
        body = ("No memory-safety sinks detected by static analysis." if not lines
                else "Validation to add / verify:\n" + "\n".join(lines))
        return self._wrap("suggest_missing_checks", body,
                          {"sink_count": len(sinks)})

    def triage_crash(self, evidence_text: str) -> dict:
        t = (evidence_text or "").lower()
        if "stack-buffer-overflow" in t:
            kind, note = "stack buffer overflow", "may corrupt a return address/locals"
        elif "heap-buffer-overflow" in t:
            kind, note = "heap buffer overflow", "may corrupt heap metadata/adjacent objects"
        elif "use-after-free" in t:
            kind, note = "use-after-free", "dangling pointer reuse"
        elif "global-buffer-overflow" in t:
            kind, note = "global buffer overflow", "out-of-bounds on a global"
        elif "division by zero" in t or "divide by zero" in t:
            kind, note = "division by zero", "denial-of-service class, not memory corruption"
        else:
            kind, note = "unclassified sanitizer report", "inspect the stack trace"
        body = (f"Crash class: **{kind}** — {note}.\n"
                "A sanitizer crash is a DYNAMIC reproduction. It does NOT by itself establish "
                "exploitability: to reach CONFIRMED you must demonstrate security impact "
                "(e.g. controlled PC, info leak, privilege change) with separate evidence.")
        return self._wrap("triage_crash", body, {"crash_class": kind})

    def explain_path(self, finding: dict, analysis=None) -> dict:
        loc = finding.get("location") or "?"
        cwe = finding.get("cwe") or "?"
        body = (f"Finding '{finding.get('title')}' ({cwe}) at `{loc}`.\n"
                f"Current classification: {finding.get('classification')} "
                f"(reproduced={bool(finding.get('reproduced'))}).\n"
                "Investigate: (1) what attacker-controlled input reaches this location, "
                "(2) the exact source→sink path, (3) which bound/validation is missing, "
                "(4) how to reproduce, (5) the concrete security impact if any.")
        return self._wrap("explain_path", body, {"location": loc})

    def draft_report(self, finding: dict, evidence: list[dict] | None = None) -> dict:
        evidence = evidence or []
        ev_lines = "\n".join(f"- `{e.get('kind')}`: {e.get('summary')}" for e in evidence) or "- (none attached)"
        body = (f"# DRAFT — {finding.get('title')}\n\n"
                f"**Classification (unchanged):** {finding.get('classification')}  \n"
                f"**CWE:** {finding.get('cwe') or '-'}  \n"
                f"**Location:** `{finding.get('location') or '-'}`  \n"
                f"**Reproduced:** {'yes' if finding.get('reproduced') else 'no'}\n\n"
                f"## Impact\n{finding.get('impact') or '_not demonstrated_'}\n\n"
                f"## Evidence\n{ev_lines}\n\n"
                f"## Remediation\n{finding.get('remediation') or '-'}\n\n"
                "> Draft for a human analyst to verify and complete. Do not publish as confirmed "
                "without reproduction and demonstrated impact.")
        return self._wrap("draft_report", body, {"finding": finding.get("id")})

    # --- internals ---
    def _wrap(self, capability: str, rule_based_body: str, meta: dict) -> dict:
        text = rule_based_body
        source = "rule-based"
        if self.api_key:
            llm = self._llm(capability, rule_based_body, meta)
            if llm:
                text, source = llm, "llm"
        return {"capability": capability, "source": source, "text": text,
                "disclaimer": _DISCLAIMER, "meta": meta}

    def _llm(self, capability: str, context: str, meta: dict) -> str | None:
        """Call an Anthropic-compatible Messages API. Returns None on any failure."""
        prompt = (
            "You are a security-research assistant. Explain and hypothesise only; never declare "
            "a vulnerability confirmed and never invent CVEs, PoCs or results. Base your answer "
            f"strictly on this context.\n\nCapability: {capability}\nContext:\n{context}\n"
            f"Structured data: {json.dumps(meta)[:2000]}")
        payload = json.dumps({
            "model": self.model, "max_tokens": 700,
            "messages": [{"role": "user", "content": prompt}]}).encode()
        req = urllib.request.Request(
            f"{self.base_url}/v1/messages", data=payload,
            headers={"content-type": "application/json", "x-api-key": self.api_key,
                     "anthropic-version": "2023-06-01"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                data = json.loads(r.read())
            parts = data.get("content") or []
            text = "".join(p.get("text", "") for p in parts if isinstance(p, dict))
            return text.strip() or None
        except Exception:  # noqa: BLE001 — any failure => deterministic fallback
            return None
