"""Embedded/Firmware Security module — static C analysis + ELF inspection,
emitting POTENTIAL findings into the shared engine. Target: STM32 / OpenBLT source.
"""
from __future__ import annotations

import os

from ..core.engine import Engine
from ..core.models import Finding, Evidence, Classification, Domain
from . import cparse, elf


class EmbeddedModule:
    KEY = "embedded"

    def __init__(self, engine: Engine):
        self.engine = engine
        engine.register(self.KEY, self)

    def analyze_source_tree(self, target_id: str, root: str, max_files: int = 2000) -> dict:
        """Walk a C source tree; record functions, call-graph size, and sink heuristics."""
        total_funcs = 0
        findings_emitted = 0
        files_seen = 0
        for dirpath, _, names in os.walk(root):
            for n in names:
                if not n.endswith((".c", ".h")):
                    continue
                if files_seen >= max_files:
                    break
                files_seen += 1
                path = os.path.join(dirpath, n)
                a = cparse.analyze_c_source(path)
                total_funcs += len(a.functions)
                for cf in a.findings:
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
