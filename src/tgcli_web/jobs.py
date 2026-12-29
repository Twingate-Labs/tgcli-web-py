"""Run slow work in a thread and let the browser poll it (reading a tenant, or waiting out a rate limit, takes a while)."""

from __future__ import annotations

import logging
import secrets
import threading
from dataclasses import dataclass, field
from typing import Callable

from tgcli.backup import BackupError
from tgcli.backup_diff import DiffError
from tgcli.client.exceptions import TwingateError
from tgcli.importer.load import LoadError

from tgcli_web.engine import Refused

MAX_JOBS = 100
logger = logging.getLogger(__name__)


@dataclass
class Job:
    id: str
    status: str = "running"  # "running" | "done" | "error"
    message: str = ""
    result: dict = field(default_factory=dict)
    error: str = ""

    def public(self) -> dict:
        return {"id": self.id, "status": self.status, "message": self.message, "result": self.result, "error": self.error}


class Jobs:
    def __init__(self) -> None:
        self._items: dict[str, Job] = {}
        self._lock = threading.Lock()

    def start(self, work: Callable[[Callable[[str], None]], dict], finally_: Callable[[], None] = lambda: None) -> Job:
        job = Job(secrets.token_hex(12))
        with self._lock:
            for old in [k for k, v in self._items.items() if v.status != "running"][: max(0, len(self._items) - MAX_JOBS)]:
                del self._items[old]
            self._items[job.id] = job

        def progress(message: str) -> None:
            job.message = message

        def run() -> None:
            try:
                job.result = work(progress)
                job.status = "done"
            except (Refused, TwingateError, BackupError, DiffError, LoadError) as exc:
                job.error, job.status = str(exc), "error"
            except Exception as exc:  # the browser must always get an answer
                logger.exception("Job failed")
                job.error, job.status = f"Unexpected {type(exc).__name__}. See the console's log.", "error"
            finally:
                finally_()

        threading.Thread(target=run, daemon=True).start()
        return job

    def get(self, job_id: str) -> Job | None:
        with self._lock:
            return self._items.get(job_id)
