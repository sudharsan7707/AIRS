"""Simulator endpoints (`docs/06` §5.4-§5.6).

Admin only and demo mode only. A run creates real persisted events through the
same ingestion path a collector uses, marked ``is_synthetic``; nothing is
injected into the database behind the service's back. Detection counts and
incident ids come from the Milestone 4 engine and are reported exactly as
observed, including zeros when a scenario triggers no rule.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from flask import Blueprint, current_app, jsonify, request

from app.adapters.sources.simulator import (
    MAX_EVENTS_PER_RUN,
    MIN_EVENTS_PER_RUN,
    SCENARIOS,
    build_scenario_events,
    scenario_catalog,
)
from app.core.errors import Conflict, ModeNotAllowed, ValidationError
from app.core.security import get_current_user, role_required
from app.domain.enums import DataMode, DataSourceStatus, DataSourceType, UserRole
from app.extensions import db, limiter
from app.repositories import sources as sources_repository
from app.services import audit as audit_service
from app.services.demo_reset import reset_synthetic_data
from app.services.ingestion import ingest_events

api_bp = Blueprint("simulator_api", __name__)

DEFAULT_SEED = 42
RESET_CONFIRMATION = "RESET_DEMO_DATA"


def _require_demo_mode() -> None:
    if current_app.config.get("MODE") != DataMode.DEMO.value:
        raise ModeNotAllowed("The simulator is only available in demo mode.")


def _simulator_source():
    """Return the simulator's own source row, creating it on first use."""
    name = current_app.config.get("SIMULATOR_SOURCE_NAME", "airs-simulator")
    source = sources_repository.get_source_by_name(name)
    if source is not None:
        return source
    user = get_current_user()
    source = sources_repository.create_source(
        name=name,
        source_type=DataSourceType.SIMULATOR,
        mode=DataMode.DEMO,
        status=DataSourceStatus.ACTIVE,
        created_by=user.id if user is not None else None,
    )
    db.session.flush()
    audit_service.record(
        "source.created",
        entity_type="data_source",
        entity_id=source.id,
        details={
            "name": source.name,
            "source_type": source.source_type.value,
            "mode": source.mode.value,
            "status": source.status.value,
            "auto_created": True,
        },
        actor_user_id=user.id if user is not None else None,
    )
    return source


def _body() -> dict[str, Any]:
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        raise ValidationError(details=[{"field": "body", "reason": "must be a JSON object"}])
    return body


def _simulator_limit() -> str:
    return current_app.config.get("SIMULATOR_RATE_LIMIT", "10 per minute")


@api_bp.get("/simulator/scenarios")
@role_required(UserRole.ADMIN)
def list_scenarios():
    """Stable scenario identifiers with their expected event counts."""
    _require_demo_mode()
    return jsonify({"data": scenario_catalog()})


@api_bp.post("/simulator/run")
@role_required(UserRole.ADMIN)
@limiter.limit(_simulator_limit)
def run_simulation():
    """Generate and ingest one scenario (`docs/06` §5.5)."""
    _require_demo_mode()
    body = _body()

    scenario = body.get("scenario")
    if not isinstance(scenario, str) or scenario not in SCENARIOS:
        allowed = ", ".join(SCENARIOS)
        raise ValidationError(
            details=[{"field": "scenario", "reason": f"must be one of: {allowed}"}]
        )

    count = body.get("count", SCENARIOS[scenario]["event_count"])
    if not isinstance(count, int) or isinstance(count, bool):
        raise ValidationError(details=[{"field": "count", "reason": "must be an integer"}])
    if not MIN_EVENTS_PER_RUN <= count <= MAX_EVENTS_PER_RUN:
        raise ValidationError(
            details=[
                {
                    "field": "count",
                    "reason": f"must be between {MIN_EVENTS_PER_RUN} and {MAX_EVENTS_PER_RUN}",
                }
            ]
        )

    seed = body.get("seed", DEFAULT_SEED)
    if not isinstance(seed, int) or isinstance(seed, bool):
        raise ValidationError(details=[{"field": "seed", "reason": "must be an integer"}])

    source = _simulator_source()
    payloads = build_scenario_events(
        scenario,
        count=count,
        seed=seed,
        source_name=source.name,
        base_time=datetime.now(UTC),
    )
    batch = ingest_events(source, payloads)
    created = batch.created
    run_id = uuid.uuid4().hex
    audit_service.record(
        "simulator.run",
        entity_type="simulator",
        details={
            "run_id": run_id,
            "scenario": scenario,
            "seed": seed,
            "events_requested": count,
            "events_created": created,
            "duplicates": batch.duplicates,
            "detections_created": batch.detections_created,
            "incidents_touched": list(batch.incidents_touched),
            "synthetic": True,
        },
        actor_user_id=(get_current_user().id if get_current_user() else None),
    )
    db.session.commit()

    current_app.logger.info(
        "simulator run",
        extra={
            "action": "simulator.run",
            "outcome": "success",
            "scenario": scenario,
            "events_created": created,
        },
    )
    return (
        jsonify(
            {
                "run_id": run_id,
                "events_created": created,
                "duplicates": batch.duplicates,
                "detections_created": batch.detections_created,
                "incidents_touched": len(batch.incidents_touched),
            }
        ),
        202,
    )


@api_bp.post("/simulator/reset")
@role_required(UserRole.ADMIN)
def reset_demo_data():
    """Delete synthetic demo data only (`docs/18` ADR-020)."""
    _require_demo_mode()
    body = _body()
    if body.get("confirm") != RESET_CONFIRMATION:
        raise Conflict(f"Type {RESET_CONFIRMATION} in the confirm field to reset demo data.")

    result = reset_synthetic_data()
    audit_service.record(
        "demo.reset",
        entity_type="system",
        details=result.as_dict(),
        actor_user_id=(get_current_user().id if get_current_user() else None),
    )
    db.session.commit()

    current_app.logger.info(
        "demo data reset",
        extra={
            "action": "demo.reset",
            "outcome": "success",
            "deleted_events": result.security_events,
            "deleted_detections": result.detections,
            "deleted_incidents": result.incidents,
        },
    )
    return jsonify(result.as_dict())
