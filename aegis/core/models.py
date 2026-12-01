"""Core data model for Aegis Research AI.

Evidence-driven: a Finding never starts CONFIRMED. Classification is raised to
CONFIRMED only when reproduction evidence is attached (enforced by Engine).
"""
from __future__ import annotations

import enum
import time
import uuid
from dataclasses import dataclass, field, asdict
from typing import Any


class Classification(str, enum.Enum):
    CONFIRMED = "CONFIRMED"          # reproduced + demonstrated impact
    POTENTIAL = "POTENTIAL"          # credible source/scanner signal, not reproduced
    FALSE_POSITIVE = "FALSE_POSITIVE"
    KNOWN = "KNOWN"                  # already disclosed / previously reported
    NOT_REACHABLE = "NOT_REACHABLE"
    NOT_REPRODUCED = "NOT_REPRODUCED"  # tested but could not be reproduced
    FIXED = "FIXED"                  # previously present, verified remediated
    UNRESOLVED = "UNRESOLVED"


class Phase(str, enum.Enum):
    DISCOVERY = "DISCOVERY"
    RECONNAISSANCE = "RECONNAISSANCE"
    ATTACK_SURFACE = "ATTACK_SURFACE_MAPPING"
    HYPOTHESIS = "HYPOTHESIS_GENERATION"
    STATIC = "STATIC_ANALYSIS"
    DYNAMIC = "DYNAMIC_VALIDATION"
    POC = "SAFE_POC"
    IMPACT = "IMPACT_ASSESSMENT"
    REPORTING = "REPORTING"


class Domain(str, enum.Enum):
    WEB = "web"
    EMBEDDED = "embedded"


def _id() -> str:
    return uuid.uuid4().hex[:12]


@dataclass
class Target:
    """An authorized research target (web asset or source repo)."""
    name: str
    domain: Domain
    scope: list[str] = field(default_factory=list)   # allowlist (hosts or paths)
    authorized: bool = False                         # operator asserted authorization
    commit: str | None = None                        # pinned commit for repos
    notes: str = ""
    id: str = field(default_factory=_id)
    created: float = field(default_factory=time.time)


@dataclass
class Hypothesis:
    """A testable security hypothesis — every field is evidence-oriented."""
    title: str
    domain: Domain
    location: str                  # source file:line OR endpoint/param
    attacker_input: str            # what the tester/attacker controls
    execution_path: str = ""       # input -> sink trace
    preconditions: str = ""
    cwe: str | None = None
    target_id: str | None = None
    id: str = field(default_factory=_id)
    created: float = field(default_factory=time.time)


@dataclass
class Evidence:
    """A single piece of reproducible evidence (log, trace, request/response)."""
    kind: str                      # e.g. "semgrep", "http", "asan", "repro-log"
    summary: str
    data: str = ""                 # raw evidence (truncated as needed by store)
    id: str = field(default_factory=_id)
    created: float = field(default_factory=time.time)


@dataclass
class Finding:
    """A finding. `classification` is POTENTIAL until reproduction evidence exists."""
    title: str
    domain: Domain
    classification: Classification = Classification.POTENTIAL
    hypothesis_id: str | None = None
    target_id: str | None = None
    cwe: str | None = None
    severity: str | None = None          # evidence-based; never auto-filled High
    location: str = ""
    impact: str = ""                     # demonstrated impact only
    remediation: str = ""
    reproduced: bool = False             # dynamic reproduction (e.g. a crash) exists
    impact_demonstrated: bool = False    # SEPARATE: real security impact shown (not just a crash)
    evidence_ids: list[str] = field(default_factory=list)
    id: str = field(default_factory=_id)
    created: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["domain"] = self.domain.value
        d["classification"] = self.classification.value
        return d
