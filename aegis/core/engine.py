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

# Evidence is separated by category (the brief's validation-integrity requirement).
STATIC_KINDS = {"semgrep", "c-static", "js-extract", "ast", "source"}
DYNAMIC_KINDS = {"repro-log", "asan", "ubsan", "crash", "poc-run", "http-repro"}
IMPACT_KINDS = {"impact", "unauthorized-access", "data-exposure", "privilege-gain", "poc-impact"}
HARDWARE_KINDS = {"hil", "hardware"}
HOSTSIM_KINDS = {"host-sim", "simulation"}
REPRO_EVIDENCE_KINDS = DYNAMIC_KINDS  # backward-compatible alias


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
        # Integrity guard: CONFIRMED requires BOTH dynamic reproduction AND demonstrated impact.
        if f.classification == Classification.CONFIRMED and not (f.reproduced and f.impact_demonstrated):
            self.log(f"downgrading '{f.title}' CONFIRMED->POTENTIAL "
                     f"(reproduced={f.reproduced}, impact_demonstrated={f.impact_demonstrated})")
            f.classification = Classification.POTENTIAL
        return self.store.add_finding(self.sid, f)

    def confirm(self, finding: Finding, dynamic: Evidence, impact: str,
                impact_evidence: Evidence | None = None) -> str:
        """Record a dynamically-reproduced finding.

        A dynamic reproduction (e.g. an ASan crash) sets `reproduced=True` but does NOT by
        itself make the finding CONFIRMED — exploitability/impact must be shown separately.
        CONFIRMED requires `impact_evidence` of an IMPACT_KIND.
        """
        if dynamic.kind not in DYNAMIC_KINDS:
            raise ValueError(f"confirm() requires DYNAMIC reproduction evidence, got {dynamic.kind!r}")
        finding.reproduced = True
        finding.impact = impact
        attach = [dynamic]
        if impact_evidence is not None:
            if impact_evidence.kind not in IMPACT_KINDS:
                raise ValueError(f"impact_evidence must be an IMPACT kind, got {impact_evidence.kind!r}")
            finding.impact_demonstrated = True
            finding.classification = Classification.CONFIRMED
            attach.append(impact_evidence)
        else:
            # Reproduced memory-safety bug, exploitability NOT established.
            finding.classification = Classification.POTENTIAL
            if not finding.impact:
                finding.impact = "reproduced (crash); exploitability/security impact not demonstrated"
        return self.record_finding(finding, attach)

    # --- reporting ---
    def summary(self) -> dict:
        return {"session": self.sid, "name": self.name,
                "counts": self.store.counts(self.sid),
                "findings": self.store.findings(self.sid)}
