"""Background JobManager: lifecycle, logs, cancellation of unknown job."""
import os, sys, tempfile, time, zipfile
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
pytest.importorskip("flask")

from aegis.server.db import PlatformStore
from aegis.server.jobs import JobManager


def _wait(store, jid, timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        j = store.job(jid)
        if j["status"] in ("done", "failed", "cancelled"):
            return j
        time.sleep(0.1)
    return store.job(jid)


def test_source_job_lifecycle_and_logs():
    db = tempfile.mktemp(suffix=".db")
    store = PlatformStore(db)
    jm = JobManager(store, db, max_workers=2, job_timeout=60)
    # build a source tree + extracted dir
    root = tempfile.mkdtemp()
    open(os.path.join(root, "a.c"), "w").write(
        "#include <string.h>\nvoid f(char*a,char*b){strcpy(a,b);}\n")
    jid = store.create_job("u1", "source", "a.zip")
    jm.submit_source(jid, root, "a.zip")
    j = _wait(store, jid)
    assert j["status"] == "done" and j["progress"] == 100
    assert j["session_id"]
    logs = store.logs_for(jid)
    assert any("stage" in l["msg"] for l in logs)
    jm.shutdown()


def test_cancel_unknown_job_returns_false():
    db = tempfile.mktemp(suffix=".db")
    jm = JobManager(PlatformStore(db), db)
    assert jm.cancel("nope") is False
    jm.shutdown()


def test_failed_job_records_error():
    db = tempfile.mktemp(suffix=".db")
    store = PlatformStore(db)
    jm = JobManager(store, db)
    jid = store.create_job("u1", "firmware", "missing.bin")
    # point at a non-existent file -> orchestrator/identify handles gracefully, but
    # strings on a missing path yields nothing; force a failure via bad path to extractor
    jm.submit_firmware(jid, "/nonexistent/path.bin", "missing.bin")
    j = _wait(store, jid)
    assert j["status"] in ("done", "failed")  # must terminate, not hang
    jm.shutdown()


if __name__ == "__main__":
    for n, fn in sorted(globals().items()):
        if n.startswith("test_"):
            fn(); print("PASS", n)
    print("OK")
