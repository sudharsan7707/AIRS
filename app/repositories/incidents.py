"""Persistence for incidents and their event links (`docs/05` §2, `docs/07` §7)."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime
from typing import Any

from sqlalchemy import case, func, or_, select

from app.domain.enums import IncidentCategory, IncidentStatus, Severity
from app.extensions import db
from app.models.detection import Detection
from app.models.event import SecurityEvent
from app.models.incident import Incident, IncidentEvent
from app.models.user import User

SORTABLE_FIELDS = frozenset(
    {"last_seen_at", "first_seen_at", "severity", "status", "confidence", "id", "created_at"}
)
OPEN_STATUSES = (
    IncidentStatus.OPEN,
    IncidentStatus.INVESTIGATING,
    IncidentStatus.CONTAINED,
)

_SEVERITY_RANK = case(
    {severity.value: index for index, severity in enumerate(Severity)},
    value=Incident.severity,
    else_=0,
)


def get_incident(incident_id: int) -> Incident | None:
    """Return the incident with ``incident_id``, or ``None``."""
    return db.session.get(Incident, incident_id)


def add_incident(incident: Incident) -> Incident:
    """Stage an incident and flush so it has an id."""
    db.session.add(incident)
    db.session.flush()
    return incident


def find_open_by_key(incident_key: str, *, cutoff: datetime) -> Incident | None:
    """Return the newest mergeable incident for ``incident_key`.

    Mergeable means status ``open``, ``investigating``, or ``contained`` and
    ``last_seen_at`` inside the correlation window. Closed incidents are
    deliberately excluded: they are never reopened (`docs/07` §7.3).
    """
    statement = (
        select(Incident)
        .where(
            Incident.incident_key == incident_key,
            Incident.status.in_(OPEN_STATUSES),
            Incident.last_seen_at >= cutoff,
        )
        .order_by(Incident.last_seen_at.desc())
        .limit(1)
    )
    return db.session.execute(statement).scalar_one_or_none()


def latest_for_key(incident_key: str) -> Incident | None:
    """Return the most recent incident with ``incident_key``, any status."""
    return db.session.execute(
        select(Incident)
        .where(Incident.incident_key == incident_key)
        .order_by(Incident.id.desc())
        .limit(1)
    ).scalar_one_or_none()


def link_event(incident: Incident, event_id: int, detection_id: int | None) -> IncidentEvent:
    """Link an event to an incident unless the pair already exists."""
    existing = db.session.execute(
        select(IncidentEvent).where(
            IncidentEvent.incident_id == incident.id,
            IncidentEvent.event_id == event_id,
        )
    ).scalar_one_or_none()
    if existing is not None:
        return existing
    link = IncidentEvent(incident_id=incident.id, event_id=event_id, detection_id=detection_id)
    db.session.add(link)
    db.session.flush()
    return link


def events_for_incident(incident_id: int) -> list[tuple[IncidentEvent, SecurityEvent]]:
    """Return linked events with their join rows, oldest occurrence first."""
    statement = (
        select(IncidentEvent, SecurityEvent)
        .join(SecurityEvent, SecurityEvent.id == IncidentEvent.event_id)
        .where(IncidentEvent.incident_id == incident_id)
        .order_by(SecurityEvent.occurred_at, SecurityEvent.id)
    )
    return [(link, event) for link, event in db.session.execute(statement).all()]


def linked_event_ids(incident_id: int) -> set[int]:
    """Return the event ids already linked to an incident."""
    return set(
        db.session.execute(
            select(IncidentEvent.event_id).where(IncidentEvent.incident_id == incident_id)
        ).scalars()
    )


def detections_for_incident(incident_id: int) -> list[Detection]:
    """Return the distinct detections that contributed to an incident."""
    statement = (
        select(Detection)
        .join(IncidentEvent, IncidentEvent.detection_id == Detection.id)
        .where(IncidentEvent.incident_id == incident_id)
        .distinct()
        .order_by(Detection.created_at, Detection.id)
    )
    return list(db.session.execute(statement).scalars())


def count_events(incident_id: int) -> int:
    """Return how many events are linked to an incident."""
    return int(
        db.session.execute(
            select(func.count(IncidentEvent.id)).where(IncidentEvent.incident_id == incident_id)
        ).scalar_one()
    )


def _filter_conditions(
    *,
    severity: Severity | None = None,
    status: IncidentStatus | None = None,
    category: IncidentCategory | None = None,
    assigned_to: int | None = None,
    seen_from: datetime | None = None,
    seen_to: datetime | None = None,
    query: str | None = None,
) -> list[Any]:
    """Return the SQL conditions shared by listing and export (`docs/06` §7.2)."""
    conditions: list[Any] = []
    if severity is not None:
        conditions.append(Incident.severity == severity)
    if status is not None:
        conditions.append(Incident.status == status)
    if category is not None:
        conditions.append(Incident.category == category)
    if assigned_to is not None:
        conditions.append(Incident.assigned_to == assigned_to)
    if seen_from is not None:
        conditions.append(Incident.last_seen_at >= seen_from)
    if seen_to is not None:
        conditions.append(Incident.last_seen_at <= seen_to)
    if query:
        pattern = f"%{query.strip()}%"
        conditions.append(or_(Incident.title.ilike(pattern), Incident.summary.ilike(pattern)))
    return conditions


def _order_for(sort: str) -> tuple[bool, Any]:
    """Return ``(descending, column)`` for an already validated sort value."""
    descending = sort.startswith("-")
    field_name = sort[1:] if descending else sort
    if field_name == "severity":
        return descending, _SEVERITY_RANK
    return descending, getattr(Incident, field_name, Incident.last_seen_at)


def list_incidents(
    *,
    page: int,
    per_page: int,
    severity: Severity | None = None,
    status: IncidentStatus | None = None,
    category: IncidentCategory | None = None,
    assigned_to: int | None = None,
    seen_from: datetime | None = None,
    seen_to: datetime | None = None,
    query: str | None = None,
    sort: str = "-last_seen_at",
) -> tuple[list[Incident], int]:
    """Return one page of incidents plus the total count."""
    statement = select(Incident)
    conditions = _filter_conditions(
        severity=severity,
        status=status,
        category=category,
        assigned_to=assigned_to,
        seen_from=seen_from,
        seen_to=seen_to,
        query=query,
    )
    if conditions:
        statement = statement.where(*conditions)

    descending, order = _order_for(sort)
    statement = statement.order_by(order.desc() if descending else order.asc())

    total = db.session.execute(select(func.count()).select_from(statement.subquery())).scalar_one()
    rows = db.session.execute(statement.offset((page - 1) * per_page).limit(per_page)).scalars()
    return list(rows), int(total)


def count_filtered(**filters: Any) -> int:
    """Return how many incidents match the export filters (`docs/06` §11)."""
    statement = select(func.count(Incident.id))
    conditions = _filter_conditions(**filters)
    if conditions:
        statement = statement.where(*conditions)
    return int(db.session.execute(statement).scalar_one())


def iter_incidents(
    *, sort: str = "-last_seen_at", **filters: Any
) -> Iterator[tuple[Incident, str | None]]:
    """Stream matching incidents with their assignee's username.

    The export path calls this instead of paging through ``list_incidents``:
    rows arrive in batches, the assignee is resolved by a join rather than one
    query per row, and ``id`` breaks ties so repeated exports are identical.
    """
    statement = (
        select(Incident, User.username)
        .outerjoin(User, User.id == Incident.assigned_to)
        .execution_options(yield_per=1000)
    )
    conditions = _filter_conditions(**filters)
    if conditions:
        statement = statement.where(*conditions)
    descending, order = _order_for(sort)
    statement = statement.order_by(order.desc() if descending else order.asc(), Incident.id.desc())
    yield from db.session.execute(statement)


def count_all() -> int:
    """Return the total number of incidents."""
    return int(db.session.execute(select(func.count(Incident.id))).scalar_one())


def count_seen_since(moment: datetime) -> int:
    """Return how many incidents were last seen at or after ``moment``."""
    return int(
        db.session.execute(
            select(func.count(Incident.id)).where(Incident.last_seen_at >= moment)
        ).scalar_one()
    )


def open_counts_by_severity() -> dict[str, int]:
    """Return ``{severity: count}`` for incidents that are not closed."""
    rows = db.session.execute(
        select(Incident.severity, func.count(Incident.id))
        .where(Incident.status.in_(OPEN_STATUSES))
        .group_by(Incident.severity)
    ).all()
    counts = {severity.value: 0 for severity in Severity}
    for severity, count in rows:
        counts[severity.value] = int(count)
    return counts


def false_positive_closures(since: datetime, until: datetime) -> list[tuple[str | None, datetime]]:
    """Return ``(incident_key, closed_at)`` for false positives closed in range.

    The metric is the closure, not a feedback table (`docs/18` ADR-038): only
    ``status = false_positive`` rows with ``closed_at`` inside the window are
    returned, and ``closure_reason`` is never selected. Each incident is one
    row, so it is counted exactly once by construction.
    """
    statement = select(Incident.incident_key, Incident.closed_at).where(
        Incident.status == IncidentStatus.FALSE_POSITIVE,
        Incident.closed_at.is_not(None),
        Incident.closed_at >= since,
        Incident.closed_at <= until,
    )
    return [
        (incident_key, closed_at) for incident_key, closed_at in db.session.execute(statement).all()
    ]


def first_seen_times(start: datetime, end: datetime) -> Iterator[datetime]:
    """Yield incident ``first_seen_at`` values inside ``[start, end]``.

    One column, streamed in batches, so the trend series needs neither a
    dialect-specific date function nor a full table load in memory.
    """
    statement = (
        select(Incident.first_seen_at)
        .where(Incident.first_seen_at >= start, Incident.first_seen_at <= end)
        .execution_options(yield_per=2000)
    )
    return db.session.execute(statement).scalars()


def count_open() -> int:
    """Return how many incidents are not closed."""
    return int(
        db.session.execute(
            select(func.count(Incident.id)).where(Incident.status.in_(OPEN_STATUSES))
        ).scalar_one()
    )


def active_assignee_ids() -> list[int]:
    """Return ids of active users, for assignment validation."""
    return list(db.session.execute(select(User.id).where(User.is_active.is_(True))).scalars())


def link_counts(incident_ids: list[int]) -> tuple[dict[int, int], dict[int, int]]:
    """Return ``(event_counts, detection_counts)`` for the given incidents."""
    if not incident_ids:
        return {}, {}
    event_rows = db.session.execute(
        select(IncidentEvent.incident_id, func.count(IncidentEvent.id))
        .where(IncidentEvent.incident_id.in_(incident_ids))
        .group_by(IncidentEvent.incident_id)
    ).all()
    detection_rows = db.session.execute(
        select(
            IncidentEvent.incident_id,
            func.count(func.distinct(IncidentEvent.detection_id)),
        )
        .where(
            IncidentEvent.incident_id.in_(incident_ids),
            IncidentEvent.detection_id.is_not(None),
        )
        .group_by(IncidentEvent.incident_id)
    ).all()
    return (
        {incident_id: int(count) for incident_id, count in event_rows},
        {incident_id: int(count) for incident_id, count in detection_rows},
    )


def users_by_ids(user_ids: list[int]) -> dict[int, User]:
    """Return the users with the given ids, keyed by id."""
    if not user_ids:
        return {}
    rows = db.session.execute(select(User).where(User.id.in_(user_ids))).scalars()
    return {user.id: user for user in rows}
