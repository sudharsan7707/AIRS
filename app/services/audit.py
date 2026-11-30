"""Audit service (`docs/09` §6, `docs/18` ADR-025).

Every sensitive operation calls :func:`record` inside its own transaction, so
the audit row commits with the change it describes. Rows are append-only: the
model rejects mutation, and this module exposes no update or delete function.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from datetime import datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError

from app.core.logging import get_request_id
from app.domain.enums import AuditOutcome
from app.extensions import db
from app.models.audit import AuditLog
from app.models.user import User


class AuditRecordingError(RuntimeError):
    """The durable audit row could not be written.

    Callers must not swallow this: an operation whose audit entry cannot be
    persisted fails rather than completing unrecorded.
    """


def record(
    action: str,
    *,
    entity_type: str = "system",
    entity_id: int | None = None,
    outcome: AuditOutcome | str = AuditOutcome.SUCCESS,
    details: Mapping[str, Any] | None = None,
    actor_user_id: int | None = None,
) -> AuditLog:
    """Append one audit row to the current session (caller commits)."""
    entry = AuditLog(
        actor_user_id=actor_user_id,
        action=action[:64],
        entity_type=(entity_type or "system")[:64],
        entity_id=entity_id,
        outcome=AuditOutcome(outcome) if isinstance(outcome, str) else outcome,
        details_json=dict(details or {}),
        request_id=get_request_id() or None,
    )
    try:
        db.session.add(entry)
        db.session.flush()
    except SQLAlchemyError as exc:
        raise AuditRecordingError("The audit entry could not be recorded.") from exc
    return entry


def _filter_conditions(
    *,
    actor_user_id: int | None = None,
    action: str | None = None,
    entity_type: str | None = None,
    entity_id: int | None = None,
    outcome: AuditOutcome | None = None,
    created_from: datetime | None = None,
    created_to: datetime | None = None,
) -> list[Any]:
    """Return the SQL conditions shared by listing and export (`docs/06` §11)."""
    conditions: list[Any] = []
    if actor_user_id is not None:
        conditions.append(AuditLog.actor_user_id == actor_user_id)
    if action:
        conditions.append(AuditLog.action == action)
    if entity_type:
        conditions.append(AuditLog.entity_type == entity_type)
    if entity_id is not None:
        conditions.append(AuditLog.entity_id == entity_id)
    if outcome is not None:
        conditions.append(AuditLog.outcome == outcome)
    if created_from is not None:
        conditions.append(AuditLog.created_at >= created_from)
    if created_to is not None:
        conditions.append(AuditLog.created_at <= created_to)
    return conditions


def list_audit_logs(
    *,
    page: int,
    per_page: int,
    actor_user_id: int | None = None,
    action: str | None = None,
    entity_type: str | None = None,
    entity_id: int | None = None,
    outcome: AuditOutcome | None = None,
    created_from: datetime | None = None,
    created_to: datetime | None = None,
) -> tuple[list[AuditLog], int]:
    """Return one filtered page of audit rows, newest first."""
    statement = select(AuditLog)
    conditions = _filter_conditions(
        actor_user_id=actor_user_id,
        action=action,
        entity_type=entity_type,
        entity_id=entity_id,
        outcome=outcome,
        created_from=created_from,
        created_to=created_to,
    )
    if conditions:
        statement = statement.where(*conditions)

    total = db.session.execute(select(func.count()).select_from(statement.subquery())).scalar_one()
    rows = db.session.execute(
        statement.order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        .offset((page - 1) * per_page)
        .limit(per_page)
    ).scalars()
    return list(rows), int(total)


def count_audit_logs(**filters: Any) -> int:
    """Return how many audit rows match the export filters."""
    statement = select(func.count(AuditLog.id))
    conditions = _filter_conditions(**filters)
    if conditions:
        statement = statement.where(*conditions)
    return int(db.session.execute(statement).scalar_one())


def iter_audit_logs(**filters: Any) -> Iterator[AuditLog]:
    """Stream matching audit rows newest first, in batches."""
    statement = select(AuditLog)
    conditions = _filter_conditions(**filters)
    if conditions:
        statement = statement.where(*conditions)
    statement = statement.order_by(
        AuditLog.created_at.desc(), AuditLog.id.desc()
    ).execution_options(yield_per=1000)
    yield from db.session.execute(statement).scalars()


def export_rows(entries: list[AuditLog]) -> list[dict[str, Any]]:
    """Return audit rows flattened for export.

    Reuses :func:`serialise`, so an export can never show more than the audit
    page does, and resolves every actor with one query rather than one per row.
    """
    actor_ids = {entry.actor_user_id for entry in entries if entry.actor_user_id is not None}
    actors: dict[int, User] = {}
    if actor_ids:
        actors = {
            user.id: user
            for user in db.session.execute(select(User).where(User.id.in_(actor_ids))).scalars()
        }
    rows: list[dict[str, Any]] = []
    for entry in entries:
        item = serialise(entry, actors=actors)
        rows.append(
            {
                "id": item["id"],
                "created_at": item["created_at"],
                "actor_user_id": entry.actor_user_id,
                "actor_username": item["actor"]["username"] if item["actor"] else None,
                "action": item["action"],
                "entity_type": item["entity_type"],
                "entity_id": item["entity_id"],
                "outcome": item["outcome"],
                "request_id": item["request_id"],
                "details": item["details"],
            }
        )
    return rows


def entries_for_entity(entity_type: str, entity_id: int) -> list[AuditLog]:
    """Return the audit trail for one entity, oldest first."""
    statement = (
        select(AuditLog)
        .where(AuditLog.entity_type == entity_type, AuditLog.entity_id == entity_id)
        .order_by(AuditLog.created_at, AuditLog.id)
    )
    return list(db.session.execute(statement).scalars())


def serialise(entry: AuditLog, actors: Mapping[int, User] | None = None) -> dict[str, Any]:
    """Return one audit row without exposing anything non-public."""
    from app.domain.schemas import iso_utc

    actor = (actors or {}).get(entry.actor_user_id) if entry.actor_user_id else None
    return {
        "id": entry.id,
        "actor": (
            {"id": actor.id, "username": actor.username, "role": actor.role.value}
            if actor is not None
            else None
        ),
        "action": entry.action,
        "entity_type": entry.entity_type,
        "entity_id": entry.entity_id,
        "outcome": entry.outcome.value,
        "details": entry.details_json or {},
        "request_id": entry.request_id,
        "created_at": iso_utc(entry.created_at),
    }


__all__ = [
    "AuditRecordingError",
    "count_audit_logs",
    "entries_for_entity",
    "export_rows",
    "iter_audit_logs",
    "list_audit_logs",
    "record",
    "serialise",
]
