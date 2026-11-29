"""Passive web analyzers — operate ONLY on data the operator provides (JS text,
HTTP headers, JWTs). No network I/O. These produce POTENTIAL signals, never
CONFIRMED findings (confirmation needs reproduction against an authorized target).
"""
from __future__ import annotations

import base64
import json
import re

# --- JavaScript endpoint / path extraction ---
_URL_RE = re.compile(r"""['"`](/[A-Za-z0-9_\-./]{1,200}|https?://[^'"`\s]{1,300})['"`]""")
_FETCH_RE = re.compile(r"""(?:fetch|axios\.(?:get|post|put|delete)|\.ajax)\s*\(\s*['"`]([^'"`]+)['"`]""")


def extract_js_endpoints(js_text: str) -> list[str]:
    """Return de-duplicated candidate endpoints/paths referenced in JS source."""
    found: set[str] = set()
    for m in _URL_RE.finditer(js_text):
        found.add(m.group(1))
    for m in _FETCH_RE.finditer(js_text):
        found.add(m.group(1))
    # Keep plausible API-ish paths; drop asset noise.
    out = [u for u in found if not re.search(r"\.(png|jpe?g|gif|svg|css|woff2?|ico)(\?|$)", u)]
    return sorted(out)


# --- CORS analysis (from a response's headers dict) ---
def analyze_cors(headers: dict[str, str], request_origin: str | None = None) -> list[dict]:
    h = {k.lower(): v for k, v in headers.items()}
    acao = h.get("access-control-allow-origin")
    acac = h.get("access-control-allow-credentials", "").lower() == "true"
    issues = []
    if acao == "*" and acac:
        issues.append({"cwe": "CWE-942", "severity": "high",
                       "detail": "ACAO '*' with credentials=true (invalid per spec; permissive)"})
    if request_origin and acao == request_origin and acac:
        issues.append({"cwe": "CWE-942", "severity": "medium",
                       "detail": f"Origin reflected ({acao}) with credentials — verify allowlist"})
    if acao == "null":
        issues.append({"cwe": "CWE-942", "severity": "medium",
                       "detail": "ACAO 'null' accepted — reachable from sandboxed/opaque origins"})
    return issues


# --- JWT analysis (no signature verification; structural only) ---
def _b64url(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def analyze_jwt(token: str) -> list[dict]:
    parts = token.split(".")
    if len(parts) < 2:
        return [{"cwe": "CWE-345", "severity": "info", "detail": "not a JWT (structure)"}]
    issues = []
    try:
        header = json.loads(_b64url(parts[0]))
        payload = json.loads(_b64url(parts[1]))
    except Exception:
        return [{"cwe": "CWE-345", "severity": "info", "detail": "undecodable JWT header/payload"}]
    alg = str(header.get("alg", "")).lower()
    if alg in ("none", ""):
        issues.append({"cwe": "CWE-347", "severity": "high",
                       "detail": "alg=none — signature not enforced if server accepts it"})
    if alg.startswith("hs"):
        issues.append({"cwe": "CWE-347", "severity": "info",
                       "detail": "HMAC alg — check for weak/shared secret & alg-confusion (RS->HS)"})
    if "exp" not in payload:
        issues.append({"cwe": "CWE-613", "severity": "low", "detail": "no 'exp' claim — token may not expire"})
    return issues


# --- Security headers ---
_EXPECTED = {
    "content-security-policy": ("CWE-1021", "low", "missing CSP"),
    "strict-transport-security": ("CWE-319", "low", "missing HSTS"),
    "x-content-type-options": ("CWE-693", "info", "missing X-Content-Type-Options: nosniff"),
}


def analyze_security_headers(headers: dict[str, str]) -> list[dict]:
    h = {k.lower() for k in headers}
    out = []
    for name, (cwe, sev, detail) in _EXPECTED.items():
        if name not in h:
            out.append({"cwe": cwe, "severity": sev, "detail": detail})
    return out
