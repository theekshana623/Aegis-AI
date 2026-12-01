"""New classifications are available and the CONFIRMED integrity rule still holds."""
import os, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from aegis.core.models import Classification, Finding, Domain, Evidence
from aegis.core.engine import Engine
from aegis.core.db import Store
from aegis.core.scope import Authorizer


def test_new_classifications_exist():
    assert Classification.NOT_REPRODUCED.value == "NOT_REPRODUCED"
    assert Classification.FIXED.value == "FIXED"


def test_confirmed_still_requires_reproduction_and_impact():
    eng = Engine("c", store=Store(tempfile.mktemp(suffix=".db")), authorizer=Authorizer())
    f = Finding("x", Domain.EMBEDDED, cwe="CWE-120")
    # crash only -> stays POTENTIAL
    eng.confirm(f, Evidence("asan", "overflow"), impact="crash")
    assert f.classification == Classification.POTENTIAL
    # with impact evidence -> CONFIRMED
    f2 = Finding("y", Domain.EMBEDDED, cwe="CWE-120")
    eng.confirm(f2, Evidence("asan", "overflow"), impact="pc",
                impact_evidence=Evidence("poc-impact", "pc control"))
    assert f2.classification == Classification.CONFIRMED


if __name__ == "__main__":
    for n, fn in sorted(globals().items()):
        if n.startswith("test_"):
            fn(); print("PASS", n)
    print("OK")
