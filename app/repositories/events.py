"""Persistence for security events (`docs/05` §2, `docs/06` §5.1)."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime
from typing import Any

from sqlalchemy import func, select

from app.extensions import db
from app.models.event import SecurityEvent

SORTABLE_FIELDS = frozenset({"received_at", "occurred_at", "event_type"})


def get_event(event_id: int) -> SecurityEvent | None:
    """Return the event with ``event_id``, or ``None``."""
    return db.session.get(SecurityEvent, event_id)


def find_by_external_id(source_id: int, external_event_id: str) -> SecurityEvent | None:
    """Return an existing event for an idempotency key (`docs/18` ADR-017)."""
    return db.session.execute(
        select(SecurityEvent).where(
            SecurityEvent.source_id == source_id,
            SecurityEvent.external_event_id == external_event_id,
        )
    ).scalar_one_or_none()


def add_event(event: SecurityEvent) -> None:
    """Stage ``event``; the caller flushes inside its transaction."""
    db.session.add(event)


def _filter_conditions(
    *,
    source_id: int | None = None,
    event_type: Any | None = None,
    is_synthetic: bool | None = None,
    occurred_from: datetime | None = None,
    occurred_to: datetime | None = None,
) -> list[Any]:
    """Return the SQL conditions shared by listing and export (`docs/06` §5.1)."""
    conditions: list[Any] = []
    if source_id is not None:
        conditions.append(SecurityEvent.source_id == source_id)
    if event_type is not None:
        conditions.append(SecurityEvent.event_type == event_type)
    if is_synthetic is not None:
        conditions.append(SecurityEvent.is_synthetic.is_(is_synthetic))
    if occurred_from is not None:
        conditions.append(SecurityEvent.occurred_at >= occurred_from)
    if occurred_to is not None:
        conditions.append(SecurityEvent.occurred_at <= occurred_to)
    return conditions


def _order_for(sort: str) -> tuple[bool, Any]:
    """Return ``(descending, column)`` for an already validated sort value."""
    descending = sort.startswith("-")
    field_name = sort[1:] if descending else sort
    return descending, getattr(SecurityEvent, field_name, SecurityEvent.received_at)


def list_events(
    *,
    page: int,
    per_page: int,
    source_id: int | None = None,
    event_type: Any | None = None,
    is_synthetic: bool | None = None,
    occurred_from: datetime | None = None,
    occurred_to: datetime | None = None,
    sort: str = "-received_at",
) -> tuple[list[SecurityEvent], int]:
    """Return one page of events plus the total row count."""
    statement = select(SecurityEvent)
    conditions = _filter_conditions(
        source_id=source_id,
        event_type=event_type,
        is_synthetic=is_synthetic,
        occurred_from=occurred_from,
        occurred_to=occurred_to,
    )
    if conditions:
        statement = statement.where(*conditions)

    descending, column = _order_for(sort)
    statement = statement.order_by(column.desc() if descending else column.asc())

    total = db.session.execute(select(func.count()).select_from(statement.subquery())).scalar_one()
    rows = db.session.execute(statement.offset((page - 1) * per_page).limit(per_page)).scalars()
    return list(rows), int(total)


def count_filtered(**filters: Any) -> int:
    """Return how many events match the export filters (`docs/06` §11)."""
    statement = select(func.count(SecurityEvent.id))
    conditions = _filter_conditions(**filters)
    if conditions:
        statement = statement.where(*conditions)
    return int(db.session.execute(statement).scalar_one())


def iter_events(*, sort: str = "-received_at", **filters: Any) -> Iterator[SecurityEvent]:
    """Stream matching events for an export, in batches and deterministic order.

    ``id`` breaks ties so two identical exports of an unchanged table are
    byte-identical.
    """
    statement = select(SecurityEvent)
    conditions = _filter_conditions(**filters)
    if conditions:
        statement = statement.where(*conditions)
    descending, column = _order_for(sort)
    statement = statement.order_by(
        column.desc() if descending else column.asc(), SecurityEvent.id.desc()
    ).execution_options(yield_per=1000)
    yield from db.session.execute(statement).scalars()


def occurred_times(start: datetime, end: datetime) -> Iterator[datetime]:
    """Yield event ``occurred_at`` values inside ``[start, end]``.

    Used by the dashboard trend series. Only the indexed timestamp column is
    projected and it is streamed in batches, so the endpoint never loads whole
    event rows (`docs/06` §4.2).
    """
    statement = (
        select(SecurityEvent.occurred_at)
        .where(SecurityEvent.occurred_at >= start, SecurityEvent.occurred_at <= end)
        .execution_options(yield_per=2000)
    )
    return db.session.execute(statement).scalars()


def latest_received_at() -> datetime | None:
    """Return the most recent ingestion time, for the health report."""
    return db.session.execute(select(func.max(SecurityEvent.received_at))).scalar_one_or_none()


def count_events() -> int:
    """Return the total number of stored events."""
    return int(db.session.execute(select(func.count(SecurityEvent.id))).scalar_one())


def delete_synthetic_events() -> tuple[int, int]:
    """Delete synthetic events and return ``(deleted, skipped_live)``.

    Used only by the demo reset (`docs/18` ADR-020); live events are never
    touched.
    """
    synthetic = list(
        db.session.execute(
            select(SecurityEvent).where(SecurityEvent.is_synthetic.is_(True))
        ).scalars()
    )
    for event in synthetic:
        db.session.delete(event)
    db.session.flush()
    return len(synthetic), 0
