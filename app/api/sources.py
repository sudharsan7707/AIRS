"""Data source administration (`docs/06` §6) and the Data Sources page (`docs/13` §7).

A collector token is returned exactly once, at creation or rotation, and only
its HMAC-SHA256 hash is stored (`docs/18` ADR-016, `docs/09` §3). Nothing in
this module ever returns a token that already exists, and no response contains
``token_hash``.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from flask import Blueprint, current_app, jsonify, render_template, request
from sqlalchemy.exc import IntegrityError

from app.core.errors import Conflict, NotFound, ValidationError
from app.core.limits import MAX_SOURCE_NAME_LENGTH
from app.core.security import (
    generate_source_token,
    get_current_user,
    hash_source_token,
    login_required,
    role_required,
    source_token_prefix,
)
from app.domain.enums import DataMode, DataSourceStatus, DataSourceType, UserRole
from app.domain.schemas import serialize_source
from app.extensions import db
from app.models.source import DataSource
from app.realtime import events as realtime_events
from app.realtime.publisher import publish
from app.repositories import sources as sources_repository
from app.services import audit as audit_service
from app.services import source_health as source_health_service

api_bp = Blueprint("sources_api", __name__)
pages_bp = Blueprint("pages_sources", __name__)

MAX_CONFIGURATION_BYTES = 8192


def _now() -> datetime:
    return datetime.now(UTC)


def _log(action: str, *, entity_id: int | None, outcome: str = "success") -> None:
    """Record the action in the process log after its transaction commits."""
    user = get_current_user()
    current_app.logger.info(
        "source %s",
        action,
        extra={
            "action": action,
            "outcome": outcome,
            "entity_id": entity_id,
            "actor_user_id": user.id if user is not None else None,
        },
    )


def _audit(action: str, source: DataSource, *, details: dict[str, Any]) -> None:
    """Stage the durable audit row in the same transaction as the change.

    Only non-secret metadata is accepted here. The plaintext collector token
    and its hash never appear in ``details``.
    """
    user = get_current_user()
    audit_service.record(
        action,
        entity_type="data_source",
        entity_id=source.id,
        details=details,
        actor_user_id=user.id if user is not None else None,
    )


def _payload() -> dict[str, Any]:
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        raise ValidationError(details=[{"field": "body", "reason": "must be a JSON object"}])
    return body


def _clean_name(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(details=[{"field": "name", "reason": "is required"}])
    name = value.strip()
    if len(name) > MAX_SOURCE_NAME_LENGTH:
        raise ValidationError(
            details=[
                {"field": "name", "reason": f"must be at most {MAX_SOURCE_NAME_LENGTH} characters"}
            ]
        )
    return name


def _enum_value(value: Any, enum_class: type[Any], field: str) -> Any:
    if not isinstance(value, str):
        raise ValidationError(details=[{"field": field, "reason": "must be a string"}])
    try:
        return enum_class(value)
    except ValueError as exc:
        allowed = ", ".join(member.value for member in enum_class)
        raise ValidationError(
            details=[{"field": field, "reason": f"must be one of: {allowed}"}]
        ) from exc


def _serialize(source: DataSource, event_count: int = 0) -> dict[str, Any]:
    """Serialize a source with its health derived now (`docs/06` §4.3).

    Health is computed per response and never written back, so listing,
    creating or rotating a source cannot change its stored status or
    ``last_seen_at``.
    """
    derived = source_health_service.describe(source)
    return serialize_source(
        source,
        event_count,
        health=derived.health,
        health_reason=derived.health_reason,
    )


def _persisted_timestamp(source: DataSource) -> datetime:
    """Return ``updated_at`` as the row stores it, aware UTC.

    SQLite round-trips a naive UTC value, so a timestamp read back from the
    database and the one held in memory must be normalised the same way before
    either becomes a frame payload (`app/services/change_feed.py::_aware`).
    """
    updated_at = source.updated_at
    if updated_at.tzinfo is None:
        return updated_at.replace(tzinfo=UTC)
    return updated_at.astimezone(UTC)


def _publish_status(source: DataSource) -> None:
    """Queue the minimal `source.status` frame for a committed change.

    The frame carries the row's persisted ``updated_at`` — not a separately
    generated clock reading — so the Socket.IO frame and the polling change
    feed share one timestamp and therefore one deduplication key. The flush
    makes the ``onupdate`` timestamp visible before the frame is queued; the
    transaction still commits (or rolls back) as a whole.
    """
    db.session.flush()
    publish(
        realtime_events.SOURCE_STATUS,
        entity_type="data_source",
        entity_id=source.id,
        occurred_at=_persisted_timestamp(source),
        status=source.status.value,
    )


def _issue_token(source: DataSource) -> str:
    """Attach a new credential and return the plaintext exactly once."""
    token = generate_source_token()
    secret = current_app.config["SECRET_KEY"]
    sources_repository.apply_token(
        source,
        token_hash=hash_source_token(token, secret),
        token_prefix=source_token_prefix(token),
        issued_at=_now(),
    )
    return token


@api_bp.get("/sources")
@login_required
def list_sources():
    """Every registered source with its event count and token prefix."""
    counts = sources_repository.event_counts_by_source()
    items = [
        _serialize(source, counts.get(source.id, 0)) for source in sources_repository.list_sources()
    ]
    return jsonify({"data": items})


@api_bp.post("/sources")
@role_required(UserRole.ADMIN)
def create_source():
    """Register a source and return its token once (`docs/06` §6)."""
    body = _payload()
    name = _clean_name(body.get("name"))
    source_type = _enum_value(body.get("source_type"), DataSourceType, "source_type")
    mode = _enum_value(body.get("mode"), DataMode, "mode")

    if sources_repository.get_source_by_name(name) is not None:
        raise Conflict("A source with that name already exists.")

    user = get_current_user()
    source = sources_repository.create_source(
        name=name,
        source_type=source_type,
        mode=mode,
        status=DataSourceStatus.ACTIVE,
        created_by=user.id if user is not None else None,
    )
    token = _issue_token(source)
    _audit(
        "source.created",
        source,
        details={
            "name": source.name,
            "source_type": source.source_type.value,
            "mode": source.mode.value,
            "status": source.status.value,
            "token_prefix": source.token_prefix,
        },
    )
    _publish_status(source)
    try:
        db.session.commit()
    except IntegrityError as exc:
        db.session.rollback()
        raise Conflict("A source with that name already exists.") from exc

    _log("source.created", entity_id=source.id)
    return jsonify({"source": _serialize(source), "token": token}), 201


@api_bp.patch("/sources/<int:source_id>")
@role_required(UserRole.ADMIN)
def update_source(source_id: int):
    """Edit a source; disabling it blocks ingestion immediately (`docs/06` §6)."""
    source = sources_repository.get_source(source_id)
    if source is None:
        raise NotFound("No source with that id exists.")

    body = _payload()
    allowed = {"name", "mode", "status", "configuration_json"}
    unknown = [key for key in body if key not in allowed]
    if unknown:
        raise ValidationError(
            details=[{"field": key, "reason": "is not an editable field"} for key in unknown]
        )

    changes: dict[str, Any] = {}
    if "name" in body:
        name = _clean_name(body["name"])
        if name != source.name and sources_repository.get_source_by_name(name) is not None:
            raise Conflict("A source with that name already exists.")
        if name != source.name:
            changes["name"] = {"previous": source.name, "current": name}
        source.name = name
    if "mode" in body:
        mode = _enum_value(body["mode"], DataMode, "mode")
        if mode is not source.mode:
            changes["mode"] = {"previous": source.mode.value, "current": mode.value}
        source.mode = mode
    if "status" in body:
        status = _enum_value(body["status"], DataSourceStatus, "status")
        if status is not source.status:
            changes["status"] = {"previous": source.status.value, "current": status.value}
        source.status = status
    if "configuration_json" in body:
        configuration = body["configuration_json"]
        if not isinstance(configuration, dict):
            raise ValidationError(
                details=[{"field": "configuration_json", "reason": "must be a JSON object"}]
            )
        if len(str(configuration).encode("utf-8")) > MAX_CONFIGURATION_BYTES:
            raise ValidationError(
                details=[
                    {
                        "field": "configuration_json",
                        "reason": f"must be at most {MAX_CONFIGURATION_BYTES} bytes",
                    }
                ]
            )
        if configuration != (source.configuration_json or {}):
            # Configuration can hold collector settings, so only the fact that
            # it changed is recorded — never its contents.
            changes["configuration_json"] = "replaced"
        source.configuration_json = configuration

    if changes:
        _audit("source.updated", source, details={"changed": changes})
        _publish_status(source)
    db.session.commit()
    counts = sources_repository.event_counts_by_source()
    _log("source.updated", entity_id=source.id)
    return jsonify({"source": _serialize(source, counts.get(source.id, 0))})


@api_bp.post("/sources/<int:source_id>/token/rotate")
@role_required(UserRole.ADMIN)
def rotate_token(source_id: int):
    """Issue a new token; the previous one stops working immediately."""
    source = sources_repository.get_source(source_id)
    if source is None:
        raise NotFound("No source with that id exists.")

    token = _issue_token(source)
    _audit(
        "source.token_rotated",
        source,
        details={"token_prefix": source.token_prefix},
    )
    db.session.commit()
    counts = sources_repository.event_counts_by_source()
    _log("source.token_rotated", entity_id=source.id)
    return jsonify({"source": _serialize(source, counts.get(source.id, 0)), "token": token})


@api_bp.delete("/sources/<int:source_id>/token")
@role_required(UserRole.ADMIN)
def revoke_token(source_id: int):
    """Revoke a source token; the source row and its history are retained."""
    source = sources_repository.get_source(source_id)
    if source is None:
        raise NotFound("No source with that id exists.")

    token_prefix = source.token_prefix
    sources_repository.revoke_token(source, revoked_at=_now())
    _audit("source.token_revoked", source, details={"token_prefix": token_prefix})
    db.session.commit()
    _log("source.token_revoked", entity_id=source.id)
    return "", 204


@pages_bp.get("/sources")
@login_required
def sources():
    return render_template("sources.html")
