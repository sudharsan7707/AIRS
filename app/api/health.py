"""Health endpoints (`docs/06` §3, `docs/18` ADR-009).

``GET /health`` is a liveness probe with no dependency checks.
``GET /api/v1/health`` is the diagnostic report: it probes the database for
real and reports every component honestly — a component that has not passed
its check is never reported as ``ok`` (`docs/12` §3).

Neither endpoint exposes configuration values, file paths, hostnames, or
secrets (`docs/09` §4.1).
"""

from __future__ import annotations

import time
from typing import Any

from flask import Blueprint, current_app, jsonify
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from app.extensions import db

liveness_bp = Blueprint("liveness", __name__)
diagnostics_bp = Blueprint("diagnostics", __name__)

DEFAULT_VERSION = "0.1.0"


def _uptime_seconds() -> int:
    started = current_app.extensions.get("airs_started_at")
    if not isinstance(started, (int, float)):
        return 0
    return max(0, int(time.monotonic() - started))


def _database_component() -> tuple[dict[str, Any], bool]:
    """Probe the database and return its component report plus a success flag."""
    try:
        db.session.execute(text("SELECT 1"))
        revision = db.session.execute(
            text("SELECT version_num FROM alembic_version")
        ).scalar_one_or_none()
    except SQLAlchemyError:
        db.session.rollback()
        current_app.logger.error("health check: database probe failed", exc_info=True)
        return {"status": "error", "detail": "database check failed"}, False
    return {"status": "ok", "migration_revision": revision}, True


def _simulator_component() -> dict[str, Any]:
    enabled = current_app.config.get("MODE", "demo") == "demo"
    return {
        "status": "ok" if enabled else "disabled",
        "enabled": enabled,
        "detail": (
            "synthetic scenarios available in demo mode"
            if enabled
            else "live mode: the simulator is blocked"
        ),
    }


def _last_ingestion() -> str | None:
    """Return the most recent accepted event time, or ``None``."""
    from app.domain.schemas import iso_utc
    from app.repositories import events as events_repository

    try:
        latest = events_repository.latest_received_at()
    except SQLAlchemyError:
        db.session.rollback()
        current_app.logger.error("health check: ingestion probe failed", exc_info=True)
        return None
    return iso_utc(latest)


def _collectors_component() -> dict[str, Any]:
    return {"status": "unavailable", "detail": "no live collectors configured"}


def _response_adapter_component() -> dict[str, Any]:
    dry_run = bool(current_app.config.get("DRY_RUN", True))
    return {
        "status": "ok",
        "mode": "dry_run" if dry_run else "real",
        "adapter": "dry_run",
        "real_actions_enabled": bool(current_app.config.get("REAL_RESPONSE_ENABLED", False)),
        "detail": "dry-run adapter active; no system change is possible",
    }


def _worker_component() -> dict[str, Any]:
    enabled = bool(current_app.config.get("BACKGROUND_WORKER", False)) and not bool(
        current_app.config.get("TESTING", False)
    )
    return {
        "status": "ok" if enabled else "disabled",
        "enabled": enabled,
        "detail": (
            "queued response jobs and the retention sweep run in-process"
            if enabled
            else "AIRS_BACKGROUND_WORKER is off; queued jobs wait for a manual run"
        ),
    }


def _realtime_component() -> dict[str, Any]:
    """Report the transport actually attached (`docs/18` ADR-044)."""
    from app.realtime.socket import realtime_status

    return realtime_status(current_app._get_current_object())


@liveness_bp.get("/health")
def health_liveness():
    """Liveness only: no database, no configuration, no dependency probing."""
    return jsonify(
        {"status": "ok", "version": current_app.config.get("APP_VERSION", DEFAULT_VERSION)}
    )


@diagnostics_bp.get("/health")
def health_diagnostics():
    """Component and database health, reported as actually checked."""
    database, database_ok = _database_component()
    components: dict[str, Any] = {
        "database": database,
        "simulator": _simulator_component(),
        "collectors": _collectors_component(),
        "response_adapter": _response_adapter_component(),
        "background_worker": _worker_component(),
        "realtime": _realtime_component(),
        "last_successful_ingestion_at": _last_ingestion() if database_ok else None,
    }

    if database_ok:
        healthy = all(
            component.get("status") == "ok"
            for name, component in components.items()
            if name != "last_successful_ingestion_at"
        )
        status = "ok" if healthy else "degraded"
        status_code = 200
    else:
        status = "error"
        status_code = 503

    body = {
        "status": status,
        "version": current_app.config.get("APP_VERSION", DEFAULT_VERSION),
        "mode": current_app.config.get("MODE", "demo"),
        "uptime_seconds": _uptime_seconds(),
        "components": components,
    }
    return jsonify(body), status_code
