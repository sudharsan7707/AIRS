"""Persistence for detections and their event links (`docs/05` §2, `docs/07` §3)."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import case, func, select

from app.domain.enums import DetectionEventRole, Severity
from app.extensions import db
from app.models.detection import Detection, DetectionEvent, DetectionRule
from app.models.event import SecurityEvent

SORTABLE_FIELDS = frozenset({"created_at", "severity", "confidence", "id"})

_SEVERITY_RANK = case(
    {severity.value: index for index, severity in enumerate(Severity)},
    value=Detection.severity,
    else_=0,
)


def get_detection(detection_id: int) -> Detection | None:
    """Return the detection with ``detection_id``, or ``None``."""
    return db.session.get(Detection, detection_id)


def add_detection(detection: Detection) -> Detection:
    """Stage a detection and flush so it has an id."""
    db.session.add(detection)
    db.session.flush()
    return detection


def link_event(detection: Detection, event_id: int, role: DetectionEventRole) -> DetectionEvent:
    """Link ``event_id`` to ``detection`` unless the pair already exists."""
    existing = db.session.execute(
        select(DetectionEvent).where(
            DetectionEvent.detection_id == detection.id,
            DetectionEvent.event_id == event_id,
        )
    ).scalar_one_or_none()
    if existing is not None:
        return existing
    link = DetectionEvent(detection_id=detection.id, event_id=event_id, role=role)
    db.session.add(link)
    db.session.flush()
    return link


def detection_for_event(rule_id: int, event_id: int) -> Detection | None:
    """Return a detection of ``rule_id`` that already links ``event_id``."""
    return db.session.execute(
        select(Detection)
        .join(DetectionEvent, DetectionEvent.detection_id == Detection.id)
        .where(Detection.rule_id == rule_id, DetectionEvent.event_id == event_id)
        .limit(1)
    ).scalar_one_or_none()


def recent_for_rule(rule_id: int, since: datetime, *, limit: int = 20) -> list[Detection]:
    """Return recent detections of one rule, newest first, for deduplication."""
    statement = (
        select(Detection)
        .where(Detection.rule_id == rule_id, Detection.created_at >= since)
        .order_by(Detection.created_at.desc())
        .limit(limit)
    )
    return list(db.session.execute(statement).scalars())


def list_detections(
    *,
    page: int,
    per_page: int,
    rule_id: int | None = None,
    severity: Severity | None = None,
    event_id: int | None = None,
    created_from: datetime | None = None,
    created_to: datetime | None = None,
    sort: str = "-created_at",
) -> tuple[list[Detection], int]:
    """Return one page of detections plus the total count."""
    statement = select(Detection)
    conditions: list[Any] = []
    if rule_id is not None:
        conditions.append(Detection.rule_id == rule_id)
    if severity is not None:
        conditions.append(Detection.severity == severity)
    if event_id is not None:
        conditions.append(
            Detection.id.in_(
                select(DetectionEvent.detection_id).where(DetectionEvent.event_id == event_id)
            )
        )
    if created_from is not None:
        conditions.append(Detection.created_at >= created_from)
    if created_to is not None:
        conditions.append(Detection.created_at <= created_to)
    if conditions:
        statement = statement.where(*conditions)

    descending = sort.startswith("-")
    field_name = sort[1:] if descending else sort
    if field_name == "severity":
        order = _SEVERITY_RANK
    else:
        order = getattr(Detection, field_name, Detection.created_at)
    statement = statement.order_by(order.desc() if descending else order.asc())

    total = db.session.execute(select(func.count()).select_from(statement.subquery())).scalar_one()
    rows = db.session.execute(statement.offset((page - 1) * per_page).limit(per_page)).scalars()
    return list(rows), int(total)


def events_for_detection(detection_id: int) -> list[tuple[DetectionEvent, SecurityEvent]]:
    """Return the detection's events in occurrence order with their link role."""
    statement = (
        select(DetectionEvent, SecurityEvent)
        .join(SecurityEvent, SecurityEvent.id == DetectionEvent.event_id)
        .where(DetectionEvent.detection_id == detection_id)
        .order_by(SecurityEvent.occurred_at, SecurityEvent.id)
    )
    return [(link, event) for link, event in db.session.execute(statement).all()]


def count_detections() -> int:
    """Return the total number of stored detections."""
    return int(db.session.execute(select(func.count(Detection.id))).scalar_one())


def count_since(moment: datetime, *, severity: Severity | None = None) -> int:
    """Return how many detections were created at or after ``moment``."""
    statement = select(func.count(Detection.id)).where(Detection.created_at >= moment)
    if severity is not None:
        statement = statement.where(Detection.severity == severity)
    return int(db.session.execute(statement).scalar_one())


def rule_frequency_rows(
    since: datetime,
    *,
    severity: Severity | None = None,
    limit: int | None = None,
) -> list[tuple[int, str, str, int, int]]:
    """Return ``(rule_id, rule_key, name, rule_version, count)`` per rule.

    Detections are counted, never raw events (`docs/06` §4.4.1). Grouping by
    ``(rule_id, rule_version)`` keeps the recorded version truthful: when a rule
    was edited inside the window the change is visible as a second row instead
    of being collapsed into whichever version happens to sort first.

    Ordering is deterministic — count descending, then ``rule_key``, then the
    newest version — so an identical query always returns the same page.
    """
    count_column = func.count(Detection.id).label("detection_count")
    conditions = [Detection.created_at >= since]
    if severity is not None:
        conditions.append(Detection.severity == severity)
    statement = (
        select(
            Detection.rule_id,
            DetectionRule.rule_key,
            DetectionRule.name,
            Detection.rule_version,
            count_column,
        )
        .join(DetectionRule, DetectionRule.id == Detection.rule_id)
        .where(*conditions)
        .group_by(
            Detection.rule_id,
            DetectionRule.rule_key,
            DetectionRule.name,
            Detection.rule_version,
        )
        .order_by(
            count_column.desc(),
            DetectionRule.rule_key.asc(),
            Detection.rule_version.desc(),
        )
    )
    if limit is not None:
        statement = statement.limit(limit)
    return [
        (int(rule_id), str(rule_key), str(name), int(version), int(total))
        for rule_id, rule_key, name, version, total in db.session.execute(statement).all()
    ]
