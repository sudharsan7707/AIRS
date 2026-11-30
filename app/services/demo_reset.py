"""Demo reset for synthetic data only (`docs/18` ADR-020).

Deletes synthetic events together with the detections and incidents built
exclusively from them. Anything touching a live event is preserved, including a
mixed incident whose synthetic members stay linked, so a demo reset can never
erase real telemetry evidence. The returned counts are the rows actually
deleted, and ``skipped_mixed_incidents`` names the incidents that were kept
because they contain live evidence.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from sqlalchemy import delete, select

from app.extensions import db
from app.models.detection import Detection, DetectionEvent
from app.models.event import SecurityEvent
from app.models.incident import Incident, IncidentEvent
from app.models.response import ResponseAction


@dataclass(frozen=True)
class ResetResult:
    """What the reset deleted, per table."""

    security_events: int = 0
    detections: int = 0
    detection_events: int = 0
    incident_events: int = 0
    incidents: int = 0
    response_actions: int = 0
    skipped_mixed_incidents: int = 0
    kept_detections: list[int] = field(default_factory=list)

    def as_dict(self) -> dict[str, object]:
        return {
            "deleted": {
                "security_events": self.security_events,
                "detections": self.detections,
                "detection_events": self.detection_events,
                "incident_events": self.incident_events,
                "incidents": self.incidents,
                "response_actions": self.response_actions,
            },
            "skipped_mixed_incidents": self.skipped_mixed_incidents,
        }


def reset_synthetic_data() -> ResetResult:
    """Delete synthetic events, detections, and incidents; keep live evidence."""
    synthetic_ids = set(
        db.session.execute(
            select(SecurityEvent.id).where(SecurityEvent.is_synthetic.is_(True))
        ).scalars()
    )
    if not synthetic_ids:
        return ResetResult()

    live_incident_ids = set(
        db.session.execute(
            select(IncidentEvent.incident_id)
            .join(SecurityEvent, SecurityEvent.id == IncidentEvent.event_id)
            .where(SecurityEvent.is_synthetic.is_(False))
        ).scalars()
    )
    mixed_incident_ids = set(
        db.session.execute(
            select(IncidentEvent.incident_id)
            .join(SecurityEvent, SecurityEvent.id == IncidentEvent.event_id)
            .where(
                SecurityEvent.is_synthetic.is_(True),
                IncidentEvent.incident_id.in_(live_incident_ids),
            )
        ).scalars()
    )
    # Events inside an incident that also holds live evidence stay linked.
    protected_ids = set(
        db.session.execute(
            select(IncidentEvent.event_id).where(
                IncidentEvent.incident_id.in_(live_incident_ids),
                IncidentEvent.event_id.in_(synthetic_ids),
            )
        ).scalars()
    )
    deletable_events = synthetic_ids - protected_ids

    live_detection_ids = {
        detection_id
        for (detection_id,) in db.session.execute(
            select(DetectionEvent.detection_id)
            .join(SecurityEvent, SecurityEvent.id == DetectionEvent.event_id)
            .where(SecurityEvent.is_synthetic.is_(False))
        ).all()
        if detection_id is not None
    }
    # A detection backed by a protected synthetic event survives with its
    # incident; only detections whose evidence is entirely removable go away.
    kept_detection_ids = set(live_detection_ids)
    if protected_ids:
        kept_detection_ids |= {
            detection_id
            for (detection_id,) in db.session.execute(
                select(DetectionEvent.detection_id).where(
                    DetectionEvent.event_id.in_(protected_ids)
                )
            ).all()
            if detection_id is not None
        }
    all_detection_ids = set(db.session.execute(select(Detection.id)).scalars())
    deletable_detections = all_detection_ids - kept_detection_ids

    incident_ids = set(db.session.execute(select(Incident.id)).scalars())
    deletable_incidents = incident_ids - live_incident_ids

    deleted_response_actions = 0
    deleted_detection_events = 0
    deleted_incident_events = 0
    if deletable_events:
        detection_links = db.session.execute(
            delete(DetectionEvent).where(DetectionEvent.event_id.in_(deletable_events))
        )
        deleted_detection_events += detection_links.rowcount or 0
        incident_links = db.session.execute(
            delete(IncidentEvent).where(IncidentEvent.event_id.in_(deletable_events))
        )
        deleted_incident_events += incident_links.rowcount or 0

    if deletable_incidents:
        actions = db.session.execute(
            delete(ResponseAction).where(ResponseAction.incident_id.in_(deletable_incidents))
        )
        deleted_response_actions += actions.rowcount or 0
        incident_links = db.session.execute(
            delete(IncidentEvent).where(IncidentEvent.incident_id.in_(deletable_incidents))
        )
        deleted_incident_events += incident_links.rowcount or 0
        db.session.execute(delete(Incident).where(Incident.id.in_(deletable_incidents)))

    if deletable_detections:
        # Detections left without any event link are removed with their links.
        db.session.execute(
            delete(DetectionEvent).where(DetectionEvent.detection_id.in_(deletable_detections))
        )
        db.session.execute(delete(Detection).where(Detection.id.in_(deletable_detections)))

    deleted_events = 0
    if deletable_events:
        result = db.session.execute(
            delete(SecurityEvent).where(SecurityEvent.id.in_(deletable_events))
        )
        deleted_events = result.rowcount or 0

    db.session.flush()
    return ResetResult(
        security_events=deleted_events,
        detections=len(deletable_detections),
        detection_events=deleted_detection_events,
        incident_events=deleted_incident_events,
        incidents=len(deletable_incidents),
        response_actions=deleted_response_actions,
        skipped_mixed_incidents=len(mixed_incident_ids),
    )
