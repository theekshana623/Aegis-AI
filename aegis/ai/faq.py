"""A small curated cybersecurity FAQ for the no-LLM-key fallback.

This is intentionally limited and factual. It is NOT a substitute for the LLM-backed
conversation (which requires AEGIS_LLM_API_KEY); it answers a handful of common topics
so the rule-based assistant is still useful offline. Every answer stays general and
points to authoritative sources rather than inventing specifics.
"""
from __future__ import annotations

# keyword-set -> short answer
_FAQ: list[tuple[tuple[str, ...], str]] = [
    (("sql injection", "sqli"),
     "**SQL injection** happens when untrusted input is concatenated into a SQL query. Fix it with "
     "**parameterized queries / prepared statements** (never string-build SQL), least-privilege DB "
     "accounts, and input validation. Test with tools like sqlmap only against authorized targets."),
    (("xss", "cross-site scripting"),
     "**XSS** injects attacker-controlled script into a page. Defenses: context-aware output "
     "encoding, a strict **Content-Security-Policy**, `HttpOnly`/`SameSite` cookies, and framework "
     "auto-escaping. Reflected, stored and DOM-based are the three classes."),
    (("idor", "bola", "broken object level"),
     "**IDOR / BOLA** is missing authorization on an object reference (e.g. `/orders/123`). The fix "
     "is a server-side ownership/authorization check on every object access — not obscuring the id. "
     "Proving it requires showing access to another user's object without authorization."),
    (("ssrf",),
     "**SSRF** tricks a server into making requests to attacker-chosen URLs. Mitigate with strict "
     "allowlists, blocking link-local/metadata ranges (169.254.169.254), disabling unused URL "
     "schemes, and not following redirects to internal hosts."),
    (("buffer overflow", "stack overflow", "memory corruption"),
     "**Buffer overflows** write past an allocation, potentially corrupting return addresses or heap "
     "metadata. Mitigations: bounds-checked APIs, ASLR/NX/stack canaries, and sanitizers "
     "(ASan/UBSan) during testing. A crash alone is not proof of exploitability."),
    (("cvss",),
     "**CVSS** scores severity 0–10 from vector metrics (attack vector, complexity, privileges, "
     "user interaction, scope, CIA impact). 9.0–10 critical, 7.0–8.9 high, 4.0–6.9 medium. It rates "
     "severity, not real-world exploitation — cross-check CISA **KEV** for active exploitation."),
    (("kev", "known exploited"),
     "**CISA KEV** is the catalog of CVEs confirmed exploited in the wild — the strongest signal to "
     "patch first. Aegis flags any matched CVE that appears in KEV. Ask me to look up a CVE id."),
    (("reverse engineering", "reverse engineer", "disassemble"),
     "For **reverse engineering** start with `file`/`strings`/`binwalk` for triage, then a "
     "disassembler/decompiler (radare2, Ghidra, objdump). Identify the architecture, map functions "
     "and strings, and trace input to sensitive sinks. Upload firmware/binaries for a static pass."),
    (("exploit development", "exploit dev", "rop", "shellcode"),
     "**Exploit development** (for authorized research/CTF) typically moves from a crash → control of "
     "a value (e.g. saved return address) → a primitive (write/leak) → a chain (ROP) under the "
     "target's mitigations (ASLR/NX/CFI). Always work in an isolated lab with permission."),
    (("owasp",),
     "The **OWASP Top 10** lists the most common web risks (broken access control, crypto failures, "
     "injection, insecure design, misconfig, vulnerable components, auth failures, integrity "
     "failures, logging gaps, SSRF). Use it as a review checklist, not a guarantee of coverage."),
    (("jwt",),
     "**JWT** pitfalls: `alg=none`, algorithm confusion (RS256→HS256), weak HMAC secrets, missing "
     "`exp`, and trusting unverified claims. Always verify the signature server-side with a fixed "
     "algorithm and validate `exp`/`aud`/`iss`."),
]


def answer_faq(message: str) -> str | None:
    low = (message or "").lower()
    for keys, ans in _FAQ:
        if any(k in low for k in keys):
            return ans + "\n\n_(Curated summary. For a full discussion, enable LLM chat with " \
                         "`AEGIS_LLM_API_KEY`.)_"
    return None
