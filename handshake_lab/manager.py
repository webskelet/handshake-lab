"""Tek işçili FIFO iş kuyruğu, iptal ve günlük yönetimi."""

from __future__ import annotations

import collections
import threading
from typing import Callable

from .catalog import SystemCatalog
from .engine import execute_job
from .runner import ProcessRunner
from .storage import DataStore
from .tools import Toolchain
from .utils import truncate_text, utc_now

MAX_LOG_BYTES = 1024 * 1024


class JobManager:
    def __init__(
        self,
        store: DataStore,
        catalog: SystemCatalog,
        tools: Toolchain,
        *,
        runner: ProcessRunner | None = None,
        executor: Callable | None = None,
    ) -> None:
        self.store = store
        self.catalog = catalog
        self.tools = tools
        self.runner = runner or ProcessRunner()
        self._executor = executor
        self._cv = threading.Condition(threading.RLock())
        self._queue: collections.deque[str] = collections.deque()
        self._active_job: str | None = None
        self._active_cancel: threading.Event | None = None
        self._stop = False
        self._worker: threading.Thread | None = None
        self._log_lock = threading.Lock()

    def start(self) -> None:
        with self._cv:
            if self._worker is not None and self._worker.is_alive():
                return
            self._stop = False
            self._worker = threading.Thread(
                target=self._worker_loop, name="handshake-lab-worker", daemon=True
            )
            self._worker.start()

    def enqueue(self, job_id: str) -> None:
        self.start()
        with self._cv:
            self._queue.append(job_id)
            self._cv.notify_all()

    @property
    def active_job_id(self) -> str | None:
        with self._cv:
            return self._active_job

    def append_log(self, job_id: str, line: str) -> None:
        path = self.store.job_log_path(job_id)
        with self._log_lock:
            try:
                if path.exists() and path.stat().st_size >= MAX_LOG_BYTES:
                    return
                with open(path, "a", encoding="utf-8", newline="\n") as handle:
                    handle.write(truncate_text(str(line), 1999) + "\n")
            except OSError:
                pass

    def cancel(self, job_id: str) -> dict:
        job = self.store.get_job(job_id)
        status = job.get("status")
        if status == "queued":
            updated = self.store.update_job_if_status(
                job_id,
                ("queued",),
                status="cancelled",
                finished_at=utc_now(),
                message="İş iptal edildi.",
                error=None,
            )
            if updated.get("status") == "cancelled":
                return updated
            job = updated
            status = job.get("status")
        if status == "running":
            with self._cv:
                event = self._active_cancel if self._active_job == job_id else None
            if event is not None:
                event.set()
            return self.store.update_job_if_status(job_id, ("running",), message="İptal isteniyor…")
        return job

    def shutdown(self, timeout: float = 8.0) -> None:
        with self._cv:
            self._stop = True
            event = self._active_cancel
            self._cv.notify_all()
        if event is not None:
            event.set()
        worker = self._worker
        if worker is not None:
            worker.join(timeout=timeout)

    def _worker_loop(self) -> None:
        while True:
            with self._cv:
                while not self._queue and not self._stop:
                    self._cv.wait()
                if self._stop and not self._queue:
                    return
                job_id = self._queue.popleft()
            if self._stop:
                # Kapanış sırasında sıradaki işleri başlatma; durum dosyası interrupted olarak kalır.
                continue
            try:
                job = self.store.get_job(job_id)
            except Exception:
                continue
            if job.get("status") != "queued":
                continue
            event = threading.Event()
            with self._cv:
                self._active_job = job_id
                self._active_cancel = event
            try:
                if self._executor is not None:
                    self._executor(
                        self.store,
                        self.catalog,
                        self.tools,
                        job_id,
                        self.runner,
                        event,
                        lambda line, jid=job_id: self.append_log(jid, line),
                    )
                else:
                    execute_job(
                        self.store,
                        self.catalog,
                        self.tools,
                        job_id,
                        runner=self.runner,
                        cancel_event=event,
                        log_cb=lambda line, jid=job_id: self.append_log(jid, line),
                    )
            except Exception as exc:
                # Executor beklenmedik biçimde çökmüş olsa bile iş terminal duruma getirilir.
                self.append_log(job_id, f"İş yürütücüsü beklenmeyen hata verdi: {type(exc).__name__}: {exc}")
                try:
                    current = self.store.get_job(job_id)
                    if current.get("status") in ("queued", "running"):
                        self.store.update_job(
                            job_id,
                            status="failed",
                            finished_at=utc_now(),
                            message="İş başarısız oldu.",
                            error="İş yürütücüsü beklenmeyen bir hata verdi; günlüğü incele.",
                        )
                except Exception:
                    pass
            finally:
                with self._cv:
                    if self._active_job == job_id:
                        self._active_job = None
                        self._active_cancel = None
                    self._cv.notify_all()
