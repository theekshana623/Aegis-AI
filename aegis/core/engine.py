"""The shared AI research engine: the iterative workflow + evidence discipline.

DISCOVERY → RECONNAISSANCE → ATTACK_SURFACE → HYPOTHESIS → STATIC → DYNAMIC → POC
→ IMPACT → REPORTING.

The engine owns the integrity rules:
  * a Finding cannot be CONFIRMED without at least one reproduction-class evidence item;
  * severity is never auto-escalated;
  * active actions go through the Authorizer.
"""
from __future__ import annotations

import uuid

from .db import Store
from .models import (Target, Hypothesis, Finding, Evidence, Classification, Phase, Domain)
from .scope import Authorizer

REPRO_EVIDENCE_KINDS = {"repro-log", "asan", "ubsan", "http-repro", "poc-run", "crash"}


class Engine:
    def __init__(self, name: str, store: Store | None = None,
                 authorizer: Authorizer | None = None, config: dict | None = None):
        self.sid = uuid.uuid4().hex[:12]
        self.name = name
        self.store = store or Store()
        self.authorizer = authorizer or Authorizer()  # deny-by-default
        self.config = config or {}
        self.phase = Phase.DISCOVERY
        self.store.create_session(self.sid, name, self.config)
        self._modules: dict[str, object] = {}

    # --- lifecycle ---
    def register(self, key: str, module) -> None:
        self._modules[key] = module

    def set_phase(self, phase: Phase) -> None:
        self.phase = phase
        self.store.log(self.sid, phase.value, "phase entered")

    def log(self, msg: str) -> None:
        self.store.log(self.sid, self.phase.value, msg)

    # --- data helpers ---
    def add_target(self, target: Target) -> str:
        return self.store.add_target(self.sid, target)

    def add_hypothesis(self, h: Hypothesis) -> str:
        return self.store.add_hypothesis(self.sid, h)

    def add_evidence(self, e: Evidence) -> str:
        return self.store.add_evidence(self.sid, e)

    def record_finding(self, f: Finding, evidence: list[Evidence] | None = None) -> str:
        """Persist a finding, enforcing the CONFIRMED-needs-reproduction rule."""
        evidence = evidence or []
        for e in evidence:
            f.evidence_ids.append(self.store.add_evidence(self.sid, e))
        has_repro = any(e.kind in REPRO_EVIDENCE_KINDS for e in evidence)
        if f.classification == Classification.CONFIRMED and not (has_repro and f.reproduced):
            # Integrity guard: downgrade unproven "confirmed" claims.
            self.log(f"downgrading '{f.title}' CONFIRMED->POTENTIAL (no reproduction evidence)")
            f.classification = Classification.POTENTIAL
        return self.store.add_finding(self.sid, f)

    def confirm(self, finding: Finding, repro: Evidence, impact: str) -> str:
        """Promote a finding to CONFIRMED with a reproduction-class evidence item."""
        if repro.kind not in REPRO_EVIDENCE_KINDS:
            raise ValueError(f"confirm() requires reproduction evidence, got kind={repro.kind!r}")
        finding.reproduced = True
        finding.impact = impact
        finding.classification = Classification.CONFIRMED
        return self.record_finding(finding, [repro])

    # --- reporting ---
    def summary(self) -> dict:
        return {"session": self.sid, "name": self.name,
                "counts": self.store.counts(self.sid),
                "findings": self.store.findings(self.sid)}
