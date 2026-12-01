"""Background research-job manager.

In-process worker pool (ThreadPoolExecutor). Each job runs one Engine session and
drives the orchestrator. Supports cooperative cancellation, a concurrency limit and a
per-job wall-clock timeout. NOTE: this is in-process isolation (threads), not container
isolation — true sandboxing of untrusted firmware is a later increment / deploy concern.
"""
from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor

from ..core.engine import Engine
from ..core.db import Store
from ..core.models import Target, Domain
from ..core.scope import Authorizer
from . import orchestrator
from .orchestrator import JobCtx, Cancelled


class JobManager:
    def __init__(self, store, db_path: str, max_workers: int = 2, job_timeout: int = 300):
        self.store = store                 # PlatformStore
        self.db_path = db_path
        self.job_timeout = job_timeout
        self._pool = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="aegis-job")
        self._cancel: dict[str, threading.Event] = {}
        self._lock = threading.Lock()

    # --- submission ---
    def submit_firmware(self, job_id: str, file_path: str, filename: str) -> None:
        self._start(job_id, self._run_firmware, file_path, filename)

    def submit_source(self, job_id: str, root_dir: str, label: str) -> None:
        self._start(job_id, self._run_source, root_dir, label)

    def submit_sca(self, job_id: str, manifests: list, label: str) -> None:
        self._start(job_id, self._run_sca, manifests, label)

    def submit_web(self, job_id: str, url: str, authorized: bool, scope: list[str],
                   artifacts: dict, approve: bool) -> None:
        self._start(job_id, self._run_web, url, authorized, scope, artifacts, approve)

    def cancel(self, job_id: str) -> bool:
        with self._lock:
            ev = self._cancel.get(job_id)
        if ev:
            ev.set()
            return True
        return False

    def shutdown(self) -> None:
        self._pool.shutdown(wait=False, cancel_futures=True)

    # --- internals ---
    def _start(self, job_id: str, fn, *args) -> None:
        ev = threading.Event()
        with self._lock:
            self._cancel[job_id] = ev
        self._pool.submit(self._guard, job_id, ev, fn, *args)

    def _guard(self, job_id, ev, fn, *args) -> None:
        deadline = time.time() + self.job_timeout
        self.store.update_job(job_id, status="running", started=time.time())

        def cancelled() -> bool:
            return ev.is_set() or time.time() > deadline

        try:
            fn(job_id, cancelled, *args)
            if ev.is_set():
                self.store.update_job(job_id, status="cancelled", stage="cancelled",
                                      finished=time.time())
            else:
                self.store.update_job(job_id, status="done", finished=time.time())
        except Cancelled:
            self.store.update_job(job_id, status="cancelled", stage="cancelled",
                                  finished=time.time())
            self.store.add_log(job_id, "warn", "job cancelled")
        except Exception as e:  # noqa: BLE001
            self.store.update_job(job_id, status="failed", error=str(e)[:500],
                                  finished=time.time())
            self.store.add_log(job_id, "error", f"job failed: {e}")
        finally:
            with self._lock:
                self._cancel.pop(job_id, None)

    def _engine_for(self, job_id: str, name: str, approve: bool = False) -> Engine:
        authz = Authorizer(approve=(lambda *_: True) if approve else None)
        eng = Engine(name, store=Store(self.db_path), authorizer=authz)
        self.store.update_job(job_id, session_id=eng.sid)
        return eng

    def _ctx(self, job_id, cancelled, eng) -> JobCtx:
        return JobCtx(store=self.store, job_id=job_id, engine=eng, cancelled=cancelled)

    def _run_firmware(self, job_id, cancelled, file_path, filename) -> None:
        eng = self._engine_for(job_id, f"fw:{filename}")
        tid = eng.add_target(Target(filename, Domain.EMBEDDED, authorized=True, notes="upload"))
        ctx = self._ctx(job_id, cancelled, eng)
        orchestrator.run_firmware_job(ctx, tid, file_path, filename)
        eng.store.close()

    def _run_source(self, job_id, cancelled, root_dir, label) -> None:
        eng = self._engine_for(job_id, f"src:{label}")
        tid = eng.add_target(Target(label, Domain.EMBEDDED, authorized=True, notes="source"))
        ctx = self._ctx(job_id, cancelled, eng)
        orchestrator.run_source_job(ctx, tid, root_dir)
        eng.store.close()

    def _run_sca(self, job_id, cancelled, manifests, label) -> None:
        eng = self._engine_for(job_id, f"sca:{label}")
        tid = eng.add_target(Target(label, Domain.EMBEDDED, authorized=True, notes="dependencies"))
        ctx = self._ctx(job_id, cancelled, eng)
        orchestrator.run_sca_job(ctx, tid, manifests)
        eng.store.close()

    def _run_web(self, job_id, cancelled, url, authorized, scope, artifacts, approve) -> None:
        eng = self._engine_for(job_id, f"web:{url}", approve=approve)
        ctx = self._ctx(job_id, cancelled, eng)
        target = Target(url, Domain.WEB, scope=scope, authorized=authorized, notes=url)
        orchestrator.run_web_job(ctx, target, artifacts)
        eng.store.close()
