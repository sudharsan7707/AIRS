"""Polling change feed derived from existing rows (`docs/06` §13.2).

The feed is a read model over timestamps that already exist — incident
creation/update, response-action update, source update and the caller's own
notifications. No change-feed table is added (`docs/18` ADR-048), so a rolled
back transaction can never appear here: a row that did not commit has no
timestamp to read.

Ordering is deterministic — ``occurred_at``, then a topic rank, then entity type
and id — and the cursor is the *complete* sort key of the last delivered record.
A page may therefore end inside a group of identical timestamps: the next page
resumes strictly after that record, so a keyset walk skips nothing and repeats
nothing. The two-second overlap returned by a page that reached the end of its
candidates intentionally re-delivers recently committed rows; the client
deduplicates on ``(topic, entity_type, entity_id, occurred_at)``
(`docs/18` ADR-041).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import and_, or_, select

from app.core.errors import ValidationError
from app.core.security import permissions_for
from app.domain.schemas import iso_utc
from app.extensions import db
from app.models.incident import Incident
from app.models.notification import Notification
from app.models.response import ResponseAction
from app.models.source import DataSource
from app.realtime import events as realtime_events

DEFAULT_LIMIT = 100
MAX_LIMIT = 200
CURSOR_OVERLAP = timedelta(seconds=2)

#: Separates the cursor's timestamp from its tie-break fields. `~` is neither a
#: legal part of an ISO-8601 timestamp nor escaped by `encodeURIComponent`.
CURSOR_SEPARATOR = "~"
MAX_ENTITY_TYPE_LENGTH = 64
CURSOR_REASON = "must be an ISO-8601 timestamp or a change-feed cursor"

_TOPIC_RANK = {
    realtime_events.INCIDENT_CREATED: 0,
    realtime_events.INCIDENT_UPDATED: 1,
    realtime_events.RESPONSE_UPDATED: 2,
    realtime_events.SOURCE_STATUS: 3,
    realtime_events.NOTIFICATION_CREATED: 4,
}

_ENTITY_TYPE = {
    realtime_events.INCIDENT_CREATED: "incident",
    realtime_events.INCIDENT_UPDATED: "incident",
    realtime_events.RESPONSE_UPDATED: "response_action",
    realtime_events.SOURCE_STATUS: "data_source",
    realtime_events.NOTIFICATION_CREATED: "notification",
}

#: The topic rank a cursor may name maps to exactly one entity type, so a
#: cursor that mixes them cannot address any record this feed produces.
_ENTITY_TYPE_BY_RANK: dict[int, str] = {
    rank: _ENTITY_TYPE[topic] for topic, rank in _TOPIC_RANK.items()
}


def utcnow() -> datetime:
    """Return the current UTC time."""
    return datetime.now(UTC)


@dataclass(frozen=True)
class Cursor:
    """A position in the feed.

    A timestamp alone means "strictly after this instant", which keeps a plain
    ISO-8601 ``since`` (and the overlap cursor) working. When the tie-break
    fields are present the cursor addresses one record exactly, so a page can
    stop in the middle of a group of equal timestamps.
    """

    occurred_at: datetime
    topic_rank: int | None = None
    entity_type: str | None = None
    entity_id: int | None = None

    def token(self) -> str:
        """Return the opaque string the response publishes as ``now``."""
        rendered = iso_utc(self.occurred_at)
        if self.topic_rank is None or self.entity_type is None or self.entity_id is None:
            return rendered
        return CURSOR_SEPARATOR.join(
            [rendered, str(self.topic_rank), self.entity_type, str(self.entity_id)]
        )


@dataclass(frozen=True)
class FeedItem:
    """One permitted change reference."""

    topic: str
    entity_type: str
    entity_id: int
    occurred_at: datetime
    severity: str | None = None
    status: str | None = None

    @property
    def sort_key(self) -> tuple[datetime, int, str, int]:
        return (self.occurred_at, _TOPIC_RANK.get(self.topic, 99), self.entity_type, self.entity_id)

    def position(self) -> Cursor:
        """Return the exact cursor that resumes after this record."""
        return Cursor(
            occurred_at=self.occurred_at,
            topic_rank=_TOPIC_RANK.get(self.topic, 99),
            entity_type=self.entity_type,
            entity_id=self.entity_id,
        )

    def payload(self) -> dict[str, Any]:
        """Return the same allowlisted frame contract as the socket."""
        body: dict[str, Any] = {
            "topic": self.topic,
            "entity_type": self.entity_type,
            "entity_id": self.entity_id,
            "severity": self.severity,
            "status": self.status,
            "occurred_at": iso_utc(self.occurred_at),
        }
        return {
            key: value
            for key, value in body.items()
            if key in realtime_events.ALLOWED_PAYLOAD_FIELDS and value is not None
        }


def _aware(value: datetime | None) -> datetime | None:
    """Return ``value`` as an aware UTC datetime (SQLite stores naive UTC)."""
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _parse_timestamp(text: str) -> datetime:
    """Parse the timestamp half of a cursor, rejecting anything else."""
    normalised = f"{text[:-1]}+00:00" if text.endswith("Z") else text
    try:
        parsed = datetime.fromisoformat(normalised)
    except ValueError as exc:
        raise ValidationError(details=[{"field": "since", "reason": CURSOR_REASON}]) from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def parse_cursor(value: str | None) -> Cursor | None:
    """Validate ``since`` and return the position it addresses.

    ``None`` means "start from now". A bare ISO-8601 timestamp is accepted and
    means "strictly after that instant"; a value published by :meth:`Cursor.token`
    also addresses one record. Anything else is the standard ``422``.
    """
    if value is None:
        return None

    parts = value.strip().split(CURSOR_SEPARATOR)
    if len(parts) == 1:
        return Cursor(occurred_at=_parse_timestamp(parts[0]))
    if len(parts) != 4:
        raise ValidationError(details=[{"field": "since", "reason": CURSOR_REASON}])

    timestamp, rank, entity_type, entity_id = parts
    entity_type = entity_type.strip()
    try:
        topic_rank = int(rank)
        identifier = int(entity_id)
    except (TypeError, ValueError) as exc:
        raise ValidationError(details=[{"field": "since", "reason": CURSOR_REASON}]) from exc
    if topic_rank < 0 or identifier < 1 or not entity_type:
        raise ValidationError(details=[{"field": "since", "reason": CURSOR_REASON}])
    if len(entity_type) > MAX_ENTITY_TYPE_LENGTH:
        raise ValidationError(details=[{"field": "since", "reason": CURSOR_REASON}])
    # Only the documented rank → entity-type pairs can address a record, so an
    # inconsistent cursor is refused instead of being mapped to a predicate
    # that would silently skip or repeat rows (L1 tie-break validation).
    if _ENTITY_TYPE_BY_RANK.get(topic_rank) != entity_type:
        raise ValidationError(details=[{"field": "since", "reason": CURSOR_REASON}])

    return Cursor(
        occurred_at=_parse_timestamp(timestamp),
        topic_rank=topic_rank,
        entity_type=entity_type,
        entity_id=identifier,
    )


def permitted_topics(user: Any) -> set[str]:
    """Return the topics ``user`` may read, using the existing capability matrix."""
    granted = permissions_for(user.role)
    allowed: set[str] = set()
    for topic, capability in realtime_events.TOPIC_PERMISSIONS.items():
        if capability is None or capability in granted:
            allowed.add(topic)
    return allowed


def _after_cursor(column: Any, id_column: Any, topic: str, cursor: Cursor) -> Any:
    """Return the SQL predicate for "this topic's item sorts after ``cursor``".

    All items of one source share the topic's rank and entity type, so the
    comparison reduces to the timestamp and, inside an identical-timestamp
    group, the entity id.
    """
    if cursor.topic_rank is None or cursor.entity_type is None:
        return column > cursor.occurred_at

    rank = _TOPIC_RANK[topic]
    entity_type = _ENTITY_TYPE[topic]
    reference = (cursor.topic_rank, cursor.entity_type)
    if (rank, entity_type) > reference:
        # Every item of this topic outranks the cursor at the same instant.
        return column >= cursor.occurred_at
    if (rank, entity_type) < reference:
        return column > cursor.occurred_at
    return or_(
        column > cursor.occurred_at,
        and_(column == cursor.occurred_at, id_column > cursor.entity_id),
    )


def _incident_created_items(cursor: Cursor, limit: int) -> list[FeedItem]:
    rows = db.session.execute(
        select(
            Incident.id,
            Incident.created_at,
            Incident.severity,
            Incident.status,
        )
        .where(
            _after_cursor(
                Incident.created_at, Incident.id, realtime_events.INCIDENT_CREATED, cursor
            )
        )
        .order_by(Incident.created_at, Incident.id)
        .limit(limit + 1)
    ).all()

    items: list[FeedItem] = []
    for incident_id, created_at, severity, status in rows:
        created = _aware(created_at)
        if created is None:
            continue
        items.append(
            FeedItem(
                topic=realtime_events.INCIDENT_CREATED,
                entity_type="incident",
                entity_id=incident_id,
                occurred_at=created,
                severity=severity.value,
                status=status.value,
            )
        )
    return items


def _incident_updated_items(cursor: Cursor, limit: int) -> list[FeedItem]:
    rows = db.session.execute(
        select(
            Incident.id,
            Incident.updated_at,
            Incident.severity,
            Incident.status,
        )
        .where(
            Incident.updated_at != Incident.created_at,
            _after_cursor(
                Incident.updated_at, Incident.id, realtime_events.INCIDENT_UPDATED, cursor
            ),
        )
        .order_by(Incident.updated_at, Incident.id)
        .limit(limit + 1)
    ).all()

    items: list[FeedItem] = []
    for incident_id, updated_at, severity, status in rows:
        updated = _aware(updated_at)
        if updated is None:
            continue
        items.append(
            FeedItem(
                topic=realtime_events.INCIDENT_UPDATED,
                entity_type="incident",
                entity_id=incident_id,
                occurred_at=updated,
                severity=severity.value,
                status=status.value,
            )
        )
    return items


def _response_items(cursor: Cursor, limit: int) -> list[FeedItem]:
    rows = db.session.execute(
        select(ResponseAction.id, ResponseAction.updated_at, ResponseAction.status)
        .where(
            _after_cursor(
                ResponseAction.updated_at,
                ResponseAction.id,
                realtime_events.RESPONSE_UPDATED,
                cursor,
            )
        )
        .order_by(ResponseAction.updated_at, ResponseAction.id)
        .limit(limit + 1)
    ).all()
    return [
        FeedItem(
            topic=realtime_events.RESPONSE_UPDATED,
            entity_type="response_action",
            entity_id=action_id,
            occurred_at=_aware(updated_at),
            status=status.value,
        )
        for action_id, updated_at, status in rows
        if _aware(updated_at) is not None
    ]


def _source_items(cursor: Cursor, limit: int) -> list[FeedItem]:
    rows = db.session.execute(
        select(DataSource.id, DataSource.updated_at, DataSource.status)
        .where(
            _after_cursor(
                DataSource.updated_at, DataSource.id, realtime_events.SOURCE_STATUS, cursor
            )
        )
        .order_by(DataSource.updated_at, DataSource.id)
        .limit(limit + 1)
    ).all()
    return [
        FeedItem(
            topic=realtime_events.SOURCE_STATUS,
            entity_type="data_source",
            entity_id=source_id,
            occurred_at=_aware(updated_at),
            status=status.value,
        )
        for source_id, updated_at, status in rows
        if _aware(updated_at) is not None
    ]


def _notification_items(cursor: Cursor, limit: int, user_id: int) -> list[FeedItem]:
    rows = db.session.execute(
        select(Notification.id, Notification.created_at)
        .where(
            Notification.user_id == user_id,
            _after_cursor(
                Notification.created_at,
                Notification.id,
                realtime_events.NOTIFICATION_CREATED,
                cursor,
            ),
        )
        .order_by(Notification.created_at, Notification.id)
        .limit(limit + 1)
    ).all()
    return [
        FeedItem(
            topic=realtime_events.NOTIFICATION_CREATED,
            entity_type="notification",
            entity_id=notification_id,
            occurred_at=_aware(created_at),
        )
        for notification_id, created_at in rows
        if _aware(created_at) is not None
    ]


def collect(
    user: Any, *, cursor: Cursor | None, limit: int = DEFAULT_LIMIT
) -> tuple[list[FeedItem], Cursor]:
    """Return one bounded page of permitted changes and the next cursor.

    ``cursor=None`` establishes a cursor without replaying history: a newly
    opened tab starts from now and follows the feed forward.
    """
    started = utcnow()
    if cursor is None:
        return [], Cursor(occurred_at=started)

    allowed = permitted_topics(user)
    items: list[FeedItem] = []
    if realtime_events.INCIDENT_CREATED in allowed:
        items.extend(_incident_created_items(cursor, limit))
    if realtime_events.INCIDENT_UPDATED in allowed:
        items.extend(_incident_updated_items(cursor, limit))
    if realtime_events.RESPONSE_UPDATED in allowed:
        items.extend(_response_items(cursor, limit))
    if realtime_events.SOURCE_STATUS in allowed:
        items.extend(_source_items(cursor, limit))
    if realtime_events.NOTIFICATION_CREATED in allowed:
        items.extend(_notification_items(cursor, limit, user.id))

    items.sort(key=lambda item: item.sort_key)

    if len(items) > limit:
        # A source still had another row, so deliver exactly `limit` records and
        # resume after the last one. The cursor is its full sort key, which makes
        # a timestamp group larger than the page continue on the next request.
        selected = items[:limit]
        return selected, selected[-1].position()

    # Every query exhausted its candidates: the only rows this page can miss are
    # those committed while it was being read, which the overlap re-delivers.
    return items, Cursor(occurred_at=started - CURSOR_OVERLAP)


def serialize(items: list[FeedItem], cursor: Cursor) -> dict[str, Any]:
    """Return the documented response body."""
    return {"data": [item.payload() for item in items], "now": cursor.token()}


__all__ = [
    "CURSOR_OVERLAP",
    "CURSOR_SEPARATOR",
    "DEFAULT_LIMIT",
    "MAX_LIMIT",
    "Cursor",
    "FeedItem",
    "collect",
    "parse_cursor",
    "permitted_topics",
    "serialize",
]
