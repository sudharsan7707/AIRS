"""Single in-process background worker (`docs/18` ADR-003/ADR-004).

The worker is a daemon thread started by the application factory when
``AIRS_BACKGROUND_WORKER=true`` and not in tests. It performs two jobs:

* drain ``response_actions`` rows in ``queued`` status (the durable queue);
* run the daily retention sweep.

There is no broker and no second process: the documented deployment is one
process (`docs/12` §1). A disabled worker is reported honestly by
``/api/v1/health`` and queued jobs stay queued until the app runs with the
worker enabled.
"""

from __future__ import annotations

import threading
from datetime import UTC, datetime, timedelta
from typing import Any

from flask import Flask

from app.extensions import db
from app.services import responses as responses_service
from app.services import retention as retention_service

POLL_SECONDS = 15
WORKER_NAME = "airs-worker"


class Worker:
    """A stoppable background thread bound to one application instance."""

    def __init__(self, app: Flask, *, poll_seconds: float = POLL_SECONDS) -> None:
        self.app = app
        self.poll_seconds = poll_seconds
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._next_sweep = datetime.now(UTC) + timedelta(days=1)

    def start(self) -> None:
        """Start the daemon thread."""
        self._thread = threading.Thread(target=self._run, name=WORKER_NAME, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        """Ask the thread to stop and wait briefly for it."""
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2)

    def _run(self) -> None:
        while not self._stop.wait(self.poll_seconds):
            try:
                self.tick()
            except Exception:
                self.app.logger.warning("background worker tick failed", exc_info=True)

    def tick(self) -> None:
        """Run one cycle: execute queued actions and maybe sweep retention."""
        with self.app.app_context():
            try:
                responses_service.execute_queued(limit=5)
            finally:
                db.session.remove()
            if datetime.now(UTC) >= self._next_sweep:
                try:
                    retention_service.sweep()
                    self._next_sweep = datetime.now(UTC) + timedelta(days=1)
                finally:
                    db.session.remove()


def start_worker(app: Flask) -> Worker | None:
    """Start the worker when configured; return it (or ``None``)."""
    if not bool(app.config.get("BACKGROUND_WORKER", False)):
        return None
    if bool(app.config.get("TESTING", False)):
        return None
    worker = Worker(app)
    worker.start()
    app.extensions["airs_worker"] = worker
    app.logger.info("background worker started", extra={"action": "worker.started"})
    return worker


def worker_status(app: Flask) -> dict[str, Any]:
    """Return the worker state for health reporting."""
    worker = app.extensions.get("airs_worker")
    running = bool(worker is not None and getattr(worker, "_thread", None) is not None)
    return {
        "status": "ok" if running else "disabled",
        "running": running,
        "poll_seconds": POLL_SECONDS,
    }


__all__ = ["POLL_SECONDS", "Worker", "start_worker", "worker_status"]
