"""Retention sweep (`docs/18` ADR-019): boundaries, batching, and audit."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from app.domain.enums import (
    DataMode,
    DataSourceStatus,
    DataSourceType,
    IncidentCategory,
    IncidentStatus,
    PolicyDecision,
    ResponseActionMode,
    ResponseActionType,
    ResponseStatus,
    Severity,
)
from app.extensions import db
from app.models.audit import AuditLog
from app.models.detection import Detection, DetectionEvent
from app.models.event import SecurityEvent
from app.models.incident import Incident, IncidentEvent
from app.models.notification import Notification
from app.models.response import ResponseAction
from app.models.source import DataSource
from app.models.user import User
from app.services import retention as retention_service
from app.services import settings as settings_service
from sqlalchemy import func, select

NOW = datetime(2026, 11, 15, 12, 0, tzinfo=UTC)
OLD = NOW - timedelta(days=30)


def _source() -> DataSource:
    source = DataSource(
        name="retention-source",
        source_type=DataSourceType.SIMULATOR,
        mode=DataMode.DEMO,
        status=DataSourceStatus.ACTIVE,
        configuration_json={},
    )
    db.session.add(source)
    db.session.flush()
    return source


def _event(source_id: int, *, created_at: datetime, external: str) -> SecurityEvent:
    return SecurityEvent(
        source_id=source_id,
        external_event_id=external,
        event_type="authentication.failure",
        occurred_at=created_at,
        received_at=created_at,
        raw_payload_json={},
        normalized_payload_json={"attributes": {}},
        is_synthetic=True,
    )


def test_sweep_deletes_only_rows_older_than_the_window_and_audits_it(app):
    with app.app_context():
        user = User(username="ret", role="admin", is_active=True)
        user.set_password("correct horse battery staple")
        db.session.add(user)
        db.session.commit()

        source = _source()
        old_event = _event(source.id, created_at=OLD, external="old")
        fresh_event = _event(source.id, created_at=NOW, external="fresh")
        db.session.add_all([old_event, fresh_event])
        db.session.flush()

        old_detection = Detection(
            event_id=old_event.id,
            rule_id=1,
            rule_version=1,
            confidence=0.6,
            severity=Severity.HIGH,
            reason="old detection",
            evidence_json={},
            created_at=OLD,
        )
        fresh_detection = Detection(
            event_id=fresh_event.id,
            rule_id=1,
            rule_version=1,
            confidence=0.6,
            severity=Severity.HIGH,
            reason="fresh detection",
            evidence_json={},
            created_at=NOW,
        )
        db.session.add_all([old_detection, fresh_detection])
        db.session.flush()
        db.session.add_all(
            [
                DetectionEvent(
                    detection_id=old_detection.id, event_id=old_event.id, role="primary"
                ),
                DetectionEvent(
                    detection_id=fresh_detection.id, event_id=fresh_event.id, role="primary"
                ),
                # A live detection also cites the old event, which must keep
                # that evidence available even though the event is past its
                # own retention window.
                DetectionEvent(
                    detection_id=fresh_detection.id, event_id=old_event.id, role="correlated"
                ),
            ]
        )

        closed = Incident(
            incident_key="retention:old",
            title="Old closed incident",
            category=IncidentCategory.OTHER,
            severity=Severity.LOW,
            status=IncidentStatus.RESOLVED,
            confidence=0.2,
            summary="old",
            first_seen_at=OLD,
            last_seen_at=OLD,
            closure_reason="resident",
            created_at=OLD,
            updated_at=OLD,
            closed_at=OLD,
        )
        db.session.add(closed)
        db.session.flush()
        db.session.add(IncidentEvent(incident_id=closed.id, event_id=old_event.id))
        db.session.add(
            ResponseAction(
                incident_id=closed.id,
                action_type=ResponseActionType.CONTAINMENT_SIMULATE,
                mode=ResponseActionMode.DRY_RUN,
                policy_decision=PolicyDecision.DRY_RUN,
                status=ResponseStatus.SUCCEEDED,
                parameters_json={},
                created_at=OLD,
                updated_at=OLD,
                completed_at=OLD,
            )
        )

        fresh_notification = Notification(
            user_id=user.id,
            kind="system",
            title="fresh",
            message="fresh",
            created_at=NOW,
        )
        db.session.add_all(
            [
                Notification(
                    user_id=user.id,
                    kind="system",
                    title="old",
                    message="old",
                    created_at=OLD,
                ),
                fresh_notification,
                AuditLog(
                    action="test.old",
                    entity_type="system",
                    outcome="success",
                    details_json={},
                    created_at=OLD,
                ),
                AuditLog(
                    action="test.fresh",
                    entity_type="system",
                    outcome="success",
                    details_json={},
                    created_at=NOW,
                ),
            ]
        )
        db.session.commit()

        for key in (
            "retention.events_days",
            "retention.detections_days",
            "retention.incidents_days",
            "retention.response_actions_days",
            "retention.notifications_days",
            "retention.audit_logs_days",
        ):
            settings_service.update_setting(key, 1)
        db.session.commit()

        ids = {
            "event": old_event.id,
            "detection": old_detection.id,
            "incident": closed.id,
            "notification": fresh_notification.id,
        }
        result = retention_service.sweep(now=NOW)

        assert result.deleted["notifications"] == 1
        assert result.deleted["response_actions"] >= 1
        assert result.deleted["incidents"] == 1
        assert result.deleted["detections"] >= 1

        remaining_audit = {row.action for row in db.session.execute(select(AuditLog)).scalars()}
        assert "test.old" not in remaining_audit
        assert "test.fresh" in remaining_audit
        assert "retention.sweep" in remaining_audit

        # The fresh rows are untouched, and the old event survives because a
        # live detection still references it (evidence is never deleted from
        # under an investigator).
        assert db.session.get(Notification, ids["notification"]) is not None
        assert db.session.get(SecurityEvent, ids["event"]) is not None
        assert db.session.get(Incident, ids["incident"]) is None
        assert db.session.get(Detection, ids["detection"]) is None


def test_zero_means_never_delete(app):
    with app.app_context():
        user = User(username="ret2", role="admin", is_active=True)
        user.set_password("correct horse battery staple")
        db.session.add(user)
        db.session.commit()
        notification = Notification(
            user_id=user.id,
            kind="system",
            title="keep",
            message="keep",
            created_at=OLD,
        )
        db.session.add(notification)
        db.session.commit()

        settings_service.update_setting("retention.notifications_days", 0)
        db.session.commit()

        retention_service.sweep(now=NOW)
        assert db.session.get(Notification, notification.id) is not None
        sweep_entries = db.session.execute(
            select(func.count(AuditLog.id)).where(AuditLog.action == "retention.sweep")
        ).scalar_one()
        assert sweep_entries == 1
