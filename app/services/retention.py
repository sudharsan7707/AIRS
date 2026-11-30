"""Retention sweep (`docs/18` ADR-019, `docs/12` §5).

Deletes rows older than each configured window in bounded batches. A value of
``0`` means "never delete". The sweep writes exactly one ``retention.sweep``
audit entry with the per-table counts; that entry is the only sanctioned audit
deletion record and is written after the deletes so it is never itself removed
in the same run.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, exists, select

from app.extensions import db
from app.models.audit import AuditLog
from app.models.detection import Detection, DetectionEvent
from app.models.event import SecurityEvent
from app.models.incident import Incident, IncidentEvent
from app.models.notification import Notification
from app.models.response import TERMINAL_STATUSES, ResponseAction
from app.services import audit as audit_service
from app.services import settings as settings_service

BATCH_LIMIT = 5_000


@dataclass
class SweepResult:
    """Per-table counts actually deleted by one sweep."""

    deleted: dict[str, int] = field(default_factory=dict)
    skipped: dict[str, int] = field(default_factory=dict)

    def as_dict(self) -> dict[str, object]:
        return {"deleted": self.deleted, "skipped": self.skipped}


def _cutoff(days: int, now: datetime) -> datetime | None:
    if days <= 0:
        return None
    return now - timedelta(days=days)


def _delete_batch(model: object, condition: object, now: datetime, cutoff: datetime) -> int:
    ids = list(
        db.session.execute(
            select(model.id).where(condition, model.created_at < cutoff).limit(BATCH_LIMIT)
        ).scalars()
    )
    if not ids:
        return 0
    result = db.session.execute(delete(model).where(model.id.in_(ids)))
    return int(result.rowcount or 0)


def sweep(*, now: datetime | None = None) -> SweepResult:
    """Run one bounded sweep and record it in the audit log."""
    moment = now or datetime.now(UTC)
    result = SweepResult()

    days = settings_service.get_int("retention.notifications_days", 30)
    cutoff = _cutoff(days, moment)
    if cutoff is not None:
        result.deleted["notifications"] = _delete_batch(
            Notification, Notification.id.isnot(None), moment, cutoff
        )

    days = settings_service.get_int("retention.audit_logs_days", 730)
    cutoff = _cutoff(days, moment)
    if cutoff is not None:
        result.deleted["audit_logs"] = _delete_batch(
            AuditLog, AuditLog.id.isnot(None), moment, cutoff
        )

    days = settings_service.get_int("retention.response_actions_days", 730)
    cutoff = _cutoff(days, moment)
    if cutoff is not None:
        terminal = tuple(status.value for status in TERMINAL_STATUSES)
        result.deleted["response_actions"] = _delete_batch(
            ResponseAction,
            ResponseAction.status.in_(terminal),
            moment,
            cutoff,
        )

    days = settings_service.get_int("retention.incidents_days", 730)
    cutoff = _cutoff(days, moment)
    if cutoff is not None:
        closed_ids = list(
            db.session.execute(
                select(Incident.id)
                .where(
                    Incident.closed_at.isnot(None),
                    Incident.closed_at < cutoff,
                )
                .limit(BATCH_LIMIT)
            ).scalars()
        )
        if closed_ids:
            response_count = (
                db.session.execute(
                    delete(ResponseAction).where(ResponseAction.incident_id.in_(closed_ids))
                ).rowcount
                or 0
            )
            link_count = (
                db.session.execute(
                    delete(IncidentEvent).where(IncidentEvent.incident_id.in_(closed_ids))
                ).rowcount
                or 0
            )
            incident_count = (
                db.session.execute(delete(Incident).where(Incident.id.in_(closed_ids))).rowcount
                or 0
            )
            result.deleted["incidents"] = int(incident_count)
            result.deleted["incident_events"] = int(link_count)
            result.deleted["response_actions_incident_cascade"] = int(response_count)

    days = settings_service.get_int("retention.detections_days", 180)
    cutoff = _cutoff(days, moment)
    if cutoff is not None:
        detection_ids = list(
            db.session.execute(
                select(Detection.id).where(Detection.created_at < cutoff).limit(BATCH_LIMIT)
            ).scalars()
        )
        if detection_ids:
            link_count = (
                db.session.execute(
                    delete(DetectionEvent).where(DetectionEvent.detection_id.in_(detection_ids))
                ).rowcount
                or 0
            )
            detection_count = (
                db.session.execute(
                    delete(Detection).where(Detection.id.in_(detection_ids))
                ).rowcount
                or 0
            )
            result.deleted["detections"] = int(detection_count)
            result.deleted["detection_events"] = int(link_count)

    days = settings_service.get_int("retention.events_days", 90)
    cutoff = _cutoff(days, moment)
    if cutoff is not None:
        # Events still referenced by a detection or an incident are kept:
        # deleting them would destroy investigation evidence (FK RESTRICT).
        referenced = exists().where(DetectionEvent.event_id == SecurityEvent.id)
        linked = exists().where(IncidentEvent.event_id == SecurityEvent.id)
        candidate_ids = list(
            db.session.execute(
                select(SecurityEvent.id)
                .where(
                    SecurityEvent.occurred_at < cutoff,
                    ~referenced,
                    ~linked,
                )
                .limit(BATCH_LIMIT)
            ).scalars()
        )
        if candidate_ids:
            deleted = (
                db.session.execute(
                    delete(SecurityEvent).where(SecurityEvent.id.in_(candidate_ids))
                ).rowcount
                or 0
            )
            result.deleted["security_events"] = int(deleted)

    db.session.flush()
    audit_service.record(
        "retention.sweep",
        entity_type="system",
        details={**result.as_dict(), "batch_limit": BATCH_LIMIT},
    )
    db.session.commit()
    return result


def schedule(app: object, *, clock: Callable[[], datetime] | None = None) -> datetime:
    """Return the next daily sweep time (used by the worker loop)."""
    current = (clock or (lambda: datetime.now(UTC)))()
    return current + timedelta(days=1)


__all__ = ["BATCH_LIMIT", "SweepResult", "schedule", "sweep"]
