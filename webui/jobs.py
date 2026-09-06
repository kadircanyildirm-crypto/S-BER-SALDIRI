"""
webui/jobs.py - Arka-plan is (job) yoneticisi.

Taramalar dakikalarca surebildiginden bloklamayan bir modelde calisir: her is
bir arka-plan thread'inde kosar, ilerleme mesajlarini biriktirir; arayuz bunlari
SSE ile canli okur. Bellek-ici; tek-kullanicili self-hosted panel icindir.
"""
from __future__ import annotations

import threading
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

ProgressFn = Callable[[str], None]


@dataclass
class Job:
    id: str
    kind: str                                   # "dast" | "sast" | "poligon"
    status: str = "running"                     # running | done | error
    progress: List[str] = field(default_factory=list)
    result: Any = None
    error: str = ""
    meta: Dict[str, Any] = field(default_factory=dict)


class JobManager:
    def __init__(self) -> None:
        self._jobs: Dict[str, Job] = {}
        self._lock = threading.Lock()

    def create(self, kind: str, meta: Optional[Dict[str, Any]] = None) -> Job:
        jid = uuid.uuid4().hex[:12]
        job = Job(id=jid, kind=kind, meta=meta or {})
        with self._lock:
            self._jobs[jid] = job
        return job

    def get(self, jid: str) -> Optional[Job]:
        with self._lock:
            return self._jobs.get(jid)

    def run_async(self, job: Job, fn: Callable[[ProgressFn], Any]) -> None:
        """fn(progress) bir arka-plan thread'inde kosar; sonuc job'a yazilir."""
        def _progress(msg: str) -> None:
            job.progress.append(str(msg))

        def _target() -> None:
            try:
                job.result = fn(_progress)
                job.status = "done"
            except Exception as exc:  # noqa: BLE001
                job.error = repr(exc)
                job.status = "error"
                job.progress.append("HATA: " + repr(exc))

        threading.Thread(target=_target, daemon=True).start()
