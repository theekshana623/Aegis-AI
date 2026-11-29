"""Lightweight C static analysis for firmware source (STM32 / OpenBLT).

tree-sitter is unavailable in this environment, so this uses a pragmatic regex
engine: function extraction, a coarse call graph, and memory-safety heuristics.
Results are POTENTIAL signals for a human to verify — never CONFIRMED on their own.
clang is available and can be layered in later for precise ASTs.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

# A C function definition: type name(args) {   (not a prototype ending in ;)
_FUNC_RE = re.compile(
    r"^[ \t]*(?:static\s+|inline\s+|const\s+|volatile\s+|unsigned\s+|signed\s+)*"
    r"[A-Za-z_][\w \t\*]*?\b([A-Za-z_]\w*)\s*\([^;{]*\)\s*\{", re.MULTILINE)

# Dangerous sinks → (cwe, note)
_SINKS = {
    r"\bstrcpy\s*\(": ("CWE-120", "strcpy: unbounded copy"),
    r"\bstrcat\s*\(": ("CWE-120", "strcat: unbounded concat"),
    r"\bsprintf\s*\(": ("CWE-134/120", "sprintf: unbounded/format"),
    r"\bgets\s*\(": ("CWE-242", "gets: never safe"),
    r"\bmemcpy\s*\(": ("CWE-120", "memcpy: verify length is bounded & attacker-independent"),
    r"\bmemmove\s*\(": ("CWE-120", "memmove: verify length bound"),
    r"\balloca\s*\(": ("CWE-770", "alloca: stack exhaustion if size attacker-influenced"),
    r"\bscanf\s*\(": ("CWE-120", "scanf %s without width"),
}
_DIVZERO_RE = re.compile(r"[/%]\s*([A-Za-z_]\w*)")   # division by a variable (needs zero-check)


@dataclass
class CFunction:
    name: str
    line: int
    params: list = field(default_factory=list)   # [(type, name), ...] when available (AST)


@dataclass
class CFinding:
    cwe: str
    note: str
    file: str
    line: int
    snippet: str


@dataclass
class CAnalysis:
    file: str
    functions: list[CFunction] = field(default_factory=list)
    callgraph: dict[str, list[str]] = field(default_factory=dict)
    findings: list[CFinding] = field(default_factory=list)


def _line_of(text: str, idx: int) -> int:
    return text.count("\n", 0, idx) + 1


_COMMENT_OR_STRING = re.compile(
    r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', re.DOTALL)


def _blank_comments_strings(text: str) -> str:
    """Replace comments and string/char literals with same-length whitespace so
    heuristics never match inside them, while preserving byte offsets and lines."""
    def repl(m: "re.Match") -> str:
        return "".join("\n" if ch == "\n" else " " for ch in m.group(0))
    return _COMMENT_OR_STRING.sub(repl, text)


def analyze_c_source(path: str) -> CAnalysis:
    raw = open(path, "r", errors="replace").read()
    text = _blank_comments_strings(raw)   # scan code only, not comments/strings
    a = CAnalysis(file=path)

    # Functions + their byte ranges (for call-graph attribution)
    funcs = [(m.group(1), m.start()) for m in _FUNC_RE.finditer(text)]
    a.functions = [CFunction(name=n, line=_line_of(text, s)) for n, s in funcs]
    func_names = {n for n, _ in funcs}
    bounds = [(n, s) for n, s in funcs] + [("", len(text))]

    def enclosing(idx: int) -> str:
        cur = ""
        for n, s in funcs:
            if s <= idx:
                cur = n
            else:
                break
        return cur

    # Call graph: calls to known functions inside each function body
    call_re = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
    for m in call_re.finditer(text):
        callee = m.group(1)
        if callee in func_names:
            caller = enclosing(m.start())
            if caller and callee != caller:
                a.callgraph.setdefault(caller, [])
                if callee not in a.callgraph[caller]:
                    a.callgraph[caller].append(callee)

    # Memory-safety sink heuristics
    for pat, (cwe, note) in _SINKS.items():
        for m in re.finditer(pat, text):
            ln = _line_of(text, m.start())
            snip = text[m.start():m.start() + 80].splitlines()[0]
            a.findings.append(CFinding(cwe, note, path, ln, snip.strip()))

    # NOTE: division-by-zero detection is intentionally NOT done by the regex engine
    # (too noisy — `//`, `/=`, URLs). Precise division detection is AST-only
    # (clang_ast BinaryOperator opcode '/'), avoiding the false-positive flood.
    return a
