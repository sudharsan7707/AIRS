"""Ingestion workflow: validate → persist → detect → report (`docs/06` §5.3).

Idempotency is decided by the database's partial unique index, not by a
check-then-insert race (`docs/04` §5, `docs/18` ADR-017). A duplicate reply
returns the existing event id and changes nothing else — in particular it never
creates a detection, because the activity was already evaluated when the event
was first stored (`docs/07` §1.3).

Detection runs after the event is flushed and before the commit, inside a
savepoint: detection, incident creation or merge, and event linking share the
ingestion transaction (`docs/07` §7.2 step 5), while an unexpected engine error
rolls back only the detection work instead of losing the accepted event.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from flask import current_app
from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models.event import SecurityEvent
from app.models.source import DataSource
from app.repositories import events as events_repository
from app.services.audit import AuditRecordingError
from app.services.detection import DetectionResult, evaluate_event
from app.services.normalization import (
    NormalizedEvent,
    build_raw_payload,
    normalize_event,
)


def utcnow() -> datetime:
    """Return the current UTC time."""
    return datetime.now(UTC)


@dataclass(frozen=True)
class IngestionResult:
    """Outcome of one ingestion attempt, including what detection produced."""

    event_id: int
    created: bool
    duplicate: bool
    detections: tuple[DetectionResult, ...] = ()

    @property
    def status(self) -> str:
        return "accepted" if self.created else "duplicate"

    @property
    def detections_created(self) -> int:
        """How many detections this event produced (never on a duplicate)."""
        return len(self.detections)

    @property
    def incident_ids(self) -> tuple[int, ...]:
        """Incident ids this event contributed to, without duplicates."""
        return tuple(dict.fromkeys(item.incident_id for item in self.detections))


@dataclass(frozen=True)
class IngestBatchResult:
    """Aggregate of several ingestions, used by the simulator."""

    created: int = 0
    duplicates: int = 0
    detections_created: int = 0
    incidents_touched: tuple[int, ...] = field(default_factory=tuple)


def _build_event(
    source: DataSource,
    normalized: NormalizedEvent,
    payload: Any,
    received_at: datetime,
) -> SecurityEvent:
    raw_payload, truncated = build_raw_payload(payload)
    return SecurityEvent(
        source_id=source.id,
        external_event_id=normalized.external_event_id,
        event_type=normalized.event_type,
        occurred_at=normalized.occurred_at,
        received_at=received_at,
        source_ip=normalized.source_ip,
        destination_ip=normalized.destination_ip,
        username=normalized.username,
        host_name=normalized.host_name,
        process_name=normalized.process_name,
        severity_hint=normalized.severity_hint,
        raw_payload_json=raw_payload,
        raw_payload_truncated=truncated,
        normalized_payload_json={
            "event_type": normalized.event_type.value,
            "severity_hint": (
                normalized.severity_hint.value if normalized.severity_hint is not None else None
            ),
            "attributes": normalized.attributes,
        },
        is_synthetic=normalized.is_synthetic,
    )


def _detect(event: SecurityEvent) -> tuple[DetectionResult, ...]:
    """Evaluate enabled rules in a savepoint so a rule bug cannot drop the event."""
    try:
        with db.session.begin_nested():
            return tuple(evaluate_event(event))
    except AuditRecordingError:
        # An operation whose audit row cannot be persisted must fail visibly
        # rather than complete unrecorded.
        raise
    except Exception:
        current_app.logger.error(
            "detection engine failed for event %s; the event was stored without detections",
            event.id,
            extra={"action": "detection.failed", "event_id": event.id},
            exc_info=True,
        )
        return ()


def ingest_event(
    source: DataSource,
    payload: Any,
    *,
    clock: Callable[[], datetime] = utcnow,
) -> IngestionResult:
    """Validate and store one event for ``source``, then evaluate detections.

    Raises `ValidationError` for an invalid payload. A repeated
    ``(source_id, external_event_id)`` pair is reported as a duplicate.
    """
    normalized = normalize_event(payload)
    received_at = clock()
    event = _build_event(source, normalized, payload, received_at)

    try:
        with db.session.begin_nested():
            db.session.add(event)
            db.session.flush()
    except IntegrityError:
        existing = events_repository.find_by_external_id(
            source.id, normalized.external_event_id or ""
        )
        if existing is None:
            raise
        source.last_seen_at = received_at
        db.session.commit()
        return IngestionResult(event_id=existing.id, created=False, duplicate=True)

    detections = _detect(event)
    source.last_seen_at = received_at
    db.session.commit()
    return IngestionResult(
        event_id=event.id,
        created=True,
        duplicate=False,
        detections=detections,
    )


def ingest_events(
    source: DataSource,
    payloads: Sequence[Any],
    *,
    clock: Callable[[], datetime] = utcnow,
) -> IngestBatchResult:
    """Ingest several payloads and aggregate their outcomes."""
    created = 0
    duplicates = 0
    detections = 0
    incidents: dict[int, None] = {}

    for payload in payloads:
        result = ingest_event(source, payload, clock=clock)
        if result.created:
            created += 1
        else:
            duplicates += 1
        detections += result.detections_created
        for incident_id in result.incident_ids:
            incidents[incident_id] = None

    return IngestBatchResult(
        created=created,
        duplicates=duplicates,
        detections_created=detections,
        incidents_touched=tuple(incidents),
    )
