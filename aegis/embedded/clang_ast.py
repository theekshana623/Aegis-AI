"""Clang AST-based C analysis (precise), with graceful fallback to the regex
engine (cparse) when clang cannot parse a translation unit.

Uses `clang -Xclang -ast-dump=json` via subprocess (libclang python bindings are
not installed). Real firmware often will not fully compile standalone (missing
HAL headers), so this is best-effort: it tolerates errors (`-ferror-limit=0`) and
analyzes whatever AST clang produces, else the caller falls back to `cparse`.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import dataclass, field

from .cparse import CFunction, CFinding, CAnalysis, analyze_c_source as _regex_analyze

_SINKS = {
    "strcpy": ("CWE-120", "strcpy: unbounded copy"),
    "strcat": ("CWE-120", "strcat: unbounded concat"),
    "sprintf": ("CWE-134/120", "sprintf: unbounded/format"),
    "gets": ("CWE-242", "gets: never safe"),
    "memcpy": ("CWE-120", "memcpy: verify length is bounded & attacker-independent"),
    "memmove": ("CWE-120", "memmove: verify length bound"),
    "__builtin_memcpy": ("CWE-120", "memcpy: verify length bound"),
    "alloca": ("CWE-770", "alloca: stack exhaustion if size attacker-influenced"),
    "strncpy": ("CWE-120", "strncpy: verify size and NUL-termination"),
}


def clang_available() -> bool:
    return shutil.which("clang") is not None


def _dump_ast(path: str, flags: list[str]) -> dict | None:
    cmd = ["clang", "-fsyntax-only", "-ferror-limit=0",
           "-Xclang", "-ast-dump=json", *flags, path]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if not p.stdout.strip():
            return None
        return json.loads(p.stdout)
    except Exception:  # noqa: BLE001
        return None


class _Walker:
    """Walks clang JSON AST, threading current file/line (clang emits them only on change)."""

    def __init__(self, path: str):
        self.path = path
        self.cur_line = 0
        self.functions: list[CFunction] = []
        self.callgraph: dict[str, list[str]] = {}
        self.findings: list[CFinding] = []

    def _loc_line(self, node: dict) -> None:
        for key in ("loc", "range"):
            loc = node.get(key)
            if isinstance(loc, dict):
                for sub in (loc, loc.get("begin", {}), loc.get("expansionLoc", {})):
                    if isinstance(sub, dict) and "line" in sub:
                        self.cur_line = sub["line"]

    @staticmethod
    def _callee_name(call: dict) -> str | None:
        stack = list(call.get("inner", []))
        while stack:
            n = stack.pop(0)
            if n.get("kind") == "DeclRefExpr":
                rd = n.get("referencedDecl", {})
                if rd.get("name"):
                    return rd["name"]
            stack.extend(n.get("inner", []))
        return None

    def walk(self, node: dict, cur_func: str = "") -> None:
        if not isinstance(node, dict):
            return
        self._loc_line(node)
        kind = node.get("kind")

        if kind == "FunctionDecl":
            name = node.get("name", "")
            has_body = any(c.get("kind") == "CompoundStmt" for c in node.get("inner", []))
            if name and has_body:
                params = [(c.get("type", {}).get("qualType", ""), c.get("name", ""))
                          for c in node.get("inner", []) if c.get("kind") == "ParmVarDecl"]
                self.functions.append(CFunction(name=name, line=self.cur_line, params=params))
                cur_func = name

        elif kind == "CallExpr":
            callee = self._callee_name(node)
            if callee:
                if cur_func and callee != cur_func:
                    self.callgraph.setdefault(cur_func, [])
                    if callee not in self.callgraph[cur_func]:
                        self.callgraph[cur_func].append(callee)
                if callee in _SINKS:
                    cwe, note = _SINKS[callee]
                    self.findings.append(CFinding(cwe, f"[AST] {note}", self.path,
                                                  self.cur_line, f"call to {callee}()"))

        elif kind == "BinaryOperator" and node.get("opcode") in ("/", "%"):
            self.findings.append(CFinding("CWE-369", "[AST] division/modulo — ensure divisor non-zero",
                                          self.path, self.cur_line, node.get("opcode")))

        for child in node.get("inner", []):
            self.walk(child, cur_func)


@dataclass
class AstResult(CAnalysis):
    engine: str = "clang-ast"


def analyze_c_source(path: str, flags: list[str] | None = None):
    """Precise AST analysis; falls back to regex if clang can't parse this file."""
    flags = flags or []
    if clang_available():
        ast = _dump_ast(path, flags)
        if ast is not None:
            w = _Walker(path)
            w.walk(ast)
            if w.functions or w.findings:   # got a usable AST
                return AstResult(file=path, functions=w.functions,
                                 callgraph=w.callgraph, findings=w.findings, engine="clang-ast")
    # Fallback: regex engine (annotate the engine used)
    r = _regex_analyze(path)
    return AstResult(file=r.file, functions=r.functions, callgraph=r.callgraph,
                     findings=r.findings, engine="regex-fallback")
