"""Embedded/Firmware Security module — static C analysis + ELF inspection,
emitting POTENTIAL findings into the shared engine. Target: STM32 / OpenBLT source.
"""
from __future__ import annotations

import os

import tempfile

from ..core.engine import Engine
from ..core.models import Finding, Evidence, Classification, Domain
from . import cparse, clang_ast, elf, fuzz


class EmbeddedModule:
    KEY = "embedded"

    def __init__(self, engine: Engine, include_dirs: list[str] | None = None):
        self.engine = engine
        self._inc_flags = [f"-I{d}" for d in (include_dirs or [])]
        engine.register(self.KEY, self)

    # --- fuzzing orchestration ---
    def fuzz_candidates(self, path: str):
        """AST-identify parser-like functions (buffer+length) in one C file."""
        a = clang_ast.analyze_c_source(path, flags=self._inc_flags)
        return fuzz.identify_candidates(a), a

    def fuzz_target(self, target_id: str, source: str, func: str,
                    prototype: str, max_time: int = 15) -> dict:
        """Generate a harness for `func`, build with sanitizers, run, and record a
        reproduced-but-POTENTIAL finding on crash (impact must be shown separately).
        `prototype` is the operator-supplied declaration (we never guess ABI)."""
        cands, _ = self.fuzz_candidates(source)
        cand = next((c for c in cands if c.func == func), None)
        if cand is None:
            return {"status": "no-candidate", "func": func}
        work = tempfile.mkdtemp(prefix="aegis-fuzz-")
        harness = fuzz.generate_harness(cand).replace(
            f"/* declare or #include the real prototype of {func} */", prototype)
        binp = os.path.join(work, "fz")
        build = fuzz.build_harness(harness, [source], binp)
        if build["status"] != "built":
            self.engine.add_evidence(Evidence("c-static", f"harness build {build['status']}",
                                              build.get("stderr", "")[:2000]))
            return {"status": "build-" + build["status"], "deps": cand.dependencies}
        run = fuzz.run_fuzzer(binp, work, max_total_time=max_time)
        if run["crashed"]:
            mn = fuzz.minimize(binp, run["crash"], work)
            ev = Evidence("asan", f"fuzz crash in {func}: {run['summary']}",
                          f"minimized={mn} ({os.path.getsize(mn) if mn and os.path.exists(mn) else '?'} bytes)")
            f = Finding(f"Fuzzed crash in {func} ({cand.cwe if hasattr(cand,'cwe') else ''})".strip(),
                        Domain.EMBEDDED, cwe="CWE-787", target_id=target_id,
                        location=f"{source}:{cand.line}",
                        remediation="bound the length against the destination buffer size")
            # Reproduced (crash) but NOT confirmed-exploitable — impact must be shown separately.
            self.engine.confirm(f, ev, impact="crash reproduced via libFuzzer")
            return {"status": "crash", "summary": run["summary"], "minimized": mn,
                    "finding": f.id, "classification": f.classification.value}
        return {"status": "no-crash", "ran_seconds": max_time}

    def analyze_source_tree(self, target_id: str, root: str, max_files: int = 2000) -> dict:
        """Walk a C source tree; record functions, call-graph size, and sink heuristics."""
        total_funcs = 0
        findings_emitted = 0
        files_seen = 0
        seen: set[tuple] = set()
        for dirpath, _, names in os.walk(root):
            for n in names:
                if not n.endswith((".c", ".h")):
                    continue
                if files_seen >= max_files:
                    break
                files_seen += 1
                path = os.path.join(dirpath, n)
                a = clang_ast.analyze_c_source(path, flags=self._inc_flags)  # AST, regex fallback
                total_funcs += len(a.functions)
                for cf in a.findings:
                    key = (cf.file, cf.line, cf.cwe)
                    if key in seen:
                        continue
                    seen.add(key)
                    self._emit(target_id, cf)
                    findings_emitted += 1
        self.engine.add_evidence(Evidence(
            "c-static", f"{files_seen} C files, {total_funcs} functions, {findings_emitted} sink signals",
            f"root={root}"))
        return {"files": files_seen, "functions": total_funcs, "signals": findings_emitted}

    def analyze_firmware_binary(self, target_id: str, path: str) -> dict:
        info = elf.analyze_binary(path)
        self.engine.add_evidence(Evidence("elf", f"binary {path}: {info.get('machine','?')}", str(info)))
        return info

    def _emit(self, target_id, cf: cparse.CFinding) -> str:
        f = Finding(
            title=f"{cf.note}",
            domain=Domain.EMBEDDED, classification=Classification.POTENTIAL,
            target_id=target_id, cwe=cf.cwe, severity=None,
            location=f"{cf.file}:{cf.line}",
            remediation="Trace whether the length/divisor/buffer is attacker-influenced; "
                        "verify bounds; prefer bounded APIs (strlcpy/snprintf).")
        return self.engine.record_finding(f)
