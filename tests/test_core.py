"""Core engine integrity + scope-gating tests."""
import os, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from aegis.core.engine import Engine
from aegis.core.db import Store
from aegis.core.models import (Target, Finding, Evidence, Classification, Domain)
from aegis.core.scope import Authorizer, AuthorizationError, in_scope


def _eng():
    return Engine("t", store=Store(tempfile.mktemp(suffix=".db")))


def test_confirmed_requires_reproduction_evidence():
    eng = _eng()
    f = Finding("x", Domain.WEB, classification=Classification.CONFIRMED)
    # Recording a CONFIRMED finding WITHOUT reproduction evidence must be downgraded.
    eng.record_finding(f, evidence=[Evidence("semgrep", "static only")])
    assert f.classification == Classification.POTENTIAL


def test_confirm_promotes_with_repro():
    eng = _eng()
    f = Finding("y", Domain.EMBEDDED, classification=Classification.POTENTIAL)
    eng.confirm(f, Evidence("asan", "heap-buffer-overflow trace"), impact="OOB write demonstrated")
    assert f.classification == Classification.CONFIRMED and f.reproduced


def test_confirm_rejects_nonrepro_evidence():
    eng = _eng()
    f = Finding("z", Domain.WEB)
    try:
        eng.confirm(f, Evidence("semgrep", "pattern"), impact="n/a")
        assert False, "should require reproduction-class evidence"
    except ValueError:
        pass


def test_scope_allowlist():
    t = Target("x", Domain.WEB, scope=["*.example.com", "api.test"])
    assert in_scope(t, "https://api.example.com/x")
    assert in_scope(t, "api.test")
    assert not in_scope(t, "https://evil.com/")


def test_authorizer_denies_by_default():
    t = Target("x", Domain.WEB, scope=["*.example.com"], authorized=True)
    az = Authorizer(approve=None)  # no approver -> deny
    try:
        az.check_active(t, "https://api.example.com/", "nuclei")
        assert False
    except AuthorizationError:
        pass


def test_authorizer_denies_out_of_scope_even_if_approved():
    t = Target("x", Domain.WEB, scope=["*.example.com"], authorized=True)
    az = Authorizer(approve=lambda *_: True)
    try:
        az.check_active(t, "https://evil.com/", "nuclei")
        assert False
    except AuthorizationError:
        pass


def test_authorizer_denies_unauthorized_target():
    t = Target("x", Domain.WEB, scope=["*.example.com"], authorized=False)
    az = Authorizer(approve=lambda *_: True)
    try:
        az.check_active(t, "https://api.example.com/", "nuclei")
        assert False
    except AuthorizationError:
        pass


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_"):
            fn(); print("PASS", name)
    print("OK")
