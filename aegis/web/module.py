"""Web Security module — orchestrates passive analysis + gated active tools,
emitting POTENTIAL findings into the shared engine.
"""
from __future__ import annotations

from ..core.engine import Engine
from ..core.models import Finding, Hypothesis, Evidence, Classification, Domain
from . import passive, integrations


class WebSecurityModule:
    KEY = "web"

    def __init__(self, engine: Engine):
        self.engine = engine
        engine.register(self.KEY, self)

    # --- passive analyses (no network) ---
    def analyze_js(self, target_id: str, js_text: str, source: str = "provided.js") -> list[str]:
        endpoints = passive.extract_js_endpoints(js_text)
        self.engine.add_evidence(Evidence("js-extract", f"{len(endpoints)} endpoints from {source}",
                                          "\n".join(endpoints)))
        return endpoints

    def analyze_response(self, target_id: str, url: str, headers: dict, *, request_origin=None):
        """Analyze a response the operator already captured. Emits POTENTIAL findings."""
        out = []
        for issue in passive.analyze_cors(headers, request_origin):
            out.append(self._finding("CORS misconfiguration", target_id, url, issue))
        for issue in passive.analyze_security_headers(headers):
            out.append(self._finding("Missing security header", target_id, url, issue))
        return out

    def analyze_jwt(self, target_id: str, token: str):
        out = []
        for issue in passive.analyze_jwt(token):
            out.append(self._finding("JWT weakness", target_id, "token", issue))
        return out

    # --- active (gated) ---
    def nuclei_scan(self, target, url: str, templates=None):
        """Runs ONLY if the engine's authorizer approves (scope + authorization + approval)."""
        res = integrations.run_nuclei(url, self.engine.authorizer, target, templates)
        self.engine.add_evidence(Evidence("nuclei", f"nuclei on {url}: {res['status']}",
                                          str(res["results"])[:5000]))
        return res

    def semgrep_scan(self, target_id: str, path: str):
        res = integrations.run_semgrep(path)
        self.engine.add_evidence(Evidence("semgrep", f"semgrep {res['status']} ({len(res['results'])})",
                                          str(res["results"])[:8000]))
        return res

    # --- helper ---
    def _finding(self, title, target_id, location, issue: dict) -> str:
        f = Finding(title=f"{title}: {issue['detail']}", domain=Domain.WEB,
                    classification=Classification.POTENTIAL, target_id=target_id,
                    cwe=issue.get("cwe"), severity=issue.get("severity"), location=location,
                    remediation="Verify against the authorized target and apply the standard control.")
        return self.engine.record_finding(f)
