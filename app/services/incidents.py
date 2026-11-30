"""Incident correlation and lifecycle (`docs/07` §7, `docs/18` ADR-012/ADR-026).

Correlation is per (rule, scope): ``incident_key`` is the rule key plus a
SHA-256 slice over the rule's declared scope fields. A detection merges into an
existing incident only when that incident is still open and its ``last_seen_at``
is inside the rule's correlation window. Closed incidents are never reopened;
a recurring pattern creates a new incident whose summary references the earlier
one (`docs/07` §7.3).

The caller owns the transaction: detection, incident creation/merge, event
linking, and the audit append belong to one commit (`docs/07` §7.2 step 5).
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from app.core.errors import Conflict, ValidationError
from app.core.limits import (
    MAX_CLOSURE_REASON_LENGTH,
    MAX_INCIDENT_SUMMARY_LENGTH,
    MAX_INCIDENT_TITLE_LENGTH,
    MIN_CLOSURE_REASON_LENGTH,
)
from app.domain.enums import SEVERITY_ORDER, IncidentStatus, Severity
from app.extensions import db
from app.models.detection import Detection, DetectionRule
from app.models.event import SecurityEvent
from app.models.incident import Incident
from app.models.user import User
from app.realtime import events as realtime_events
from app.realtime.publisher import publish
from app.repositories import incidents as incidents_repository
from app.services import audit as audit_service
from app.services import notifications as notifications_service
from app.services.rules.base import RuleOutcome, describe_scope, naive_utc

#: Allowed lifecycle transitions (`docs/18` ADR-026). Terminal states have none.
ALLOWED_TRANSITIONS: dict[IncidentStatus, frozenset[IncidentStatus]] = {
    IncidentStatus.OPEN: frozenset({IncidentStatus.INVESTIGATING}),
    IncidentStatus.INVESTIGATING: frozenset(
        {IncidentStatus.CONTAINED, IncidentStatus.RESOLVED, IncidentStatus.FALSE_POSITIVE}
    ),
    IncidentStatus.CONTAINED: frozenset(
        {IncidentStatus.INVESTIGATING, IncidentStatus.RESOLVED, IncidentStatus.FALSE_POSITIVE}
    ),
    IncidentStatus.RESOLVED: frozenset(),
    IncidentStatus.FALSE_POSITIVE: frozenset(),
}

CLOSING_STATUSES = frozenset({IncidentStatus.RESOLVED, IncidentStatus.FALSE_POSITIVE})

UNSET: Any = object()


def utcnow() -> datetime:
    """Return the current UTC time."""
    return datetime.now(UTC)


def incident_key_for(rule_key: str, scope: Mapping[str, str]) -> str:
    """Return ``"{rule_key}:{scope}"`` exactly as `docs/07` §7.1 defines it."""
    joined = "|".join(scope.values()).lower()
    digest = hashlib.sha256(joined.encode("utf-8")).hexdigest()[:16]
    return f"{rule_key}:{digest}"


def _title_for(rule: DetectionRule, scope: Mapping[str, str]) -> str:
    """Build a short, factual title from the rule and its scope."""
    source_ip = scope.get("source_ip", "unknown")
    username = scope.get("username", "unknown")
    host = scope.get("host_name", "unknown")
    process = scope.get("process_name", "unknown")

    titles = {
        "repeated_auth_failures": (
            f"Repeated authentication failures for {username} from {source_ip}"
        ),
        "port_scan_pattern": f"Possible port scan from {source_ip}",
        "suspicious_process_metadata": f"Suspicious process {process} on {host}",
        "unusual_outbound_volume": f"Unusual outbound volume from {host}",
    }
    title = titles.get(rule.rule_key, f"{rule.name} ({describe_scope(scope)})")
    return title[:MAX_INCIDENT_TITLE_LENGTH]


def _summary_for(
    rule: DetectionRule,
    outcome: RuleOutcome,
    previous: Incident | None,
) -> str:
    """Explain what was detected, with rule provenance, in plain language."""
    parts = [
        outcome.reason,
        f"Detected by rule {rule.rule_key} v{rule.version} ({rule.name}).",
        f"Scope: {describe_scope(outcome.scope)}.",
    ]
    if previous is not None and previous.is_closed:
        parts.append(
            f"Follows earlier incident #{previous.id}, which was closed as "
            f"{previous.status.value}; closed incidents are never reopened."
        )
    summary = " ".join(parts)
    return summary[:MAX_INCIDENT_SUMMARY_LENGTH]


def _correlation_window(rule: DetectionRule) -> int:
    """Return the rule's correlation window, defaulting to 3600 seconds."""
    configuration = rule.configuration_json or {}
    window_seconds = configuration.get("correlation_window_seconds", 3600)
    if not isinstance(window_seconds, int) or isinstance(window_seconds, bool):
        return 3600
    return window_seconds


def _max_severity(left: Severity, right: Severity) -> Severity:
    """Return the higher severity without ever de-escalating (`docs/07` §7.4)."""
    left_rank = SEVERITY_ORDER.index(left)
    right_rank = SEVERITY_ORDER.index(right)
    return left if left_rank >= right_rank else right


@dataclass(frozen=True)
class CorrelationResult:
    """What correlation did with one detection."""

    incident_id: int
    created: bool
    merged: bool


def correlate(
    rule: DetectionRule,
    outcome: RuleOutcome,
    detection: Detection,
    events: list[SecurityEvent],
) -> CorrelationResult:
    """Create or merge the incident for ``detection` (`docs/07` §7.2)."""
    if not events:
        raise ValueError("correlation needs at least one event")

    window_seconds = _correlation_window(rule)

    incident_key = incident_key_for(rule.rule_key, outcome.scope)
    event_times = [naive_utc(item.occurred_at) for item in events if item.occurred_at is not None]
    if not event_times:
        event_times = [naive_utc(utcnow())]
    first_seen = min(event_times)
    last_seen = max(event_times)
    cutoff = last_seen - timedelta(seconds=window_seconds)

    existing = incidents_repository.find_open_by_key(incident_key, cutoff=cutoff)
    if existing is not None:
        already_linked = incidents_repository.linked_event_ids(existing.id)
        new_events = [event for event in events if event.id not in already_linked]
        existing.last_seen_at = max(naive_utc(existing.last_seen_at), last_seen)
        existing.severity = _max_severity(existing.severity, detection.severity)
        existing.confidence = max(float(existing.confidence), float(detection.confidence))
        existing.updated_at = utcnow()
        for event in events:
            incidents_repository.link_event(existing, event.id, detection.id)
        db.session.flush()
        publish(
            realtime_events.INCIDENT_UPDATED,
            entity_type="incident",
            entity_id=existing.id,
            occurred_at=existing.updated_at,
            severity=existing.severity.value,
            status=existing.status.value,
        )
        if new_events:
            audit_service.record(
                "incident.correlated",
                entity_type="incident",
                entity_id=existing.id,
                details={
                    "incident_key": incident_key,
                    "detection_id": detection.id,
                    "rule_key": rule.rule_key,
                    "rule_version": rule.version,
                    "events_added": len(new_events),
                    "event_ids": [event.id for event in new_events],
                    "severity": detection.severity.value,
                    "synthetic": all(event.is_synthetic for event in new_events),
                },
            )
        return CorrelationResult(incident_id=existing.id, created=False, merged=True)

    previous = incidents_repository.latest_for_key(incident_key)
    incident = Incident(
        incident_key=incident_key,
        title=_title_for(rule, outcome.scope),
        category=rule.category,
        severity=detection.severity,
        status=IncidentStatus.OPEN,
        confidence=float(detection.confidence),
        summary=_summary_for(rule, outcome, previous),
        first_seen_at=first_seen,
        last_seen_at=last_seen,
    )
    incidents_repository.add_incident(incident)
    for event in events:
        incidents_repository.link_event(incident, event.id, detection.id)
    db.session.flush()
    audit_service.record(
        "incident.created",
        entity_type="incident",
        entity_id=incident.id,
        details={
            "incident_key": incident_key,
            "detection_id": detection.id,
            "rule_key": rule.rule_key,
            "rule_version": rule.version,
            "severity": incident.severity.value,
            "confidence": float(incident.confidence),
            "events_added": len(events),
            "event_ids": [event.id for event in events],
            "synthetic": all(event.is_synthetic for event in events),
        },
    )
    publish(
        realtime_events.INCIDENT_CREATED,
        entity_type="incident",
        entity_id=incident.id,
        occurred_at=incident.created_at,
        severity=incident.severity.value,
        status=incident.status.value,
    )
    if detection.severity in {Severity.HIGH, Severity.CRITICAL}:
        notifications_service.notify(
            notifications_service.active_user_ids(),
            kind="incident_created",
            title=f"New {detection.severity.value} incident",
            message=f"Incident #{incident.id}: {incident.title}",
            entity_type="incident",
            entity_id=incident.id,
        )
    return CorrelationResult(incident_id=incident.id, created=True, merged=False)


def attach_suppressed_evidence(
    rule: DetectionRule,
    event: SecurityEvent,
    incident_key: str,
) -> int | None:
    """Link an event to its open incident when detection was deduplicated.

    Repeated activity inside a rule's dedupe window must not create a second
    detection for the same pattern, but dropping its events would weaken the
    evidence an analyst sees. The event is therefore appended to the open,
    correlated incident without inventing a detection (`docs/18` ADR-034).
    Returns the incident id, or ``None`` when no open incident matches.
    """
    occurred = naive_utc(event.occurred_at) or naive_utc(utcnow())
    cutoff = occurred - timedelta(seconds=_correlation_window(rule))
    incident = incidents_repository.find_open_by_key(incident_key, cutoff=cutoff)
    if incident is None:
        return None

    incidents_repository.link_event(incident, event.id, None)
    incident.last_seen_at = max(naive_utc(incident.last_seen_at), occurred)
    incident.updated_at = utcnow()
    db.session.flush()
    audit_service.record(
        "incident.correlated",
        entity_type="incident",
        entity_id=incident.id,
        details={
            "incident_key": incident_key,
            "detection_id": None,
            "rule_key": rule.rule_key,
            "rule_version": rule.version,
            "events_added": 1,
            "event_ids": [event.id],
            "deduplicated": True,
            "synthetic": event.is_synthetic,
        },
    )
    return incident.id


def update_incident(
    incident: Incident,
    *,
    status: IncidentStatus | None = None,
    assigned_to: Any = UNSET,
    summary: str | None = None,
    reason: str | None = None,
    actor_id: int | None = None,
) -> Incident:
    """Apply a validated lifecycle update (`docs/18` ADR-026).

    Raises `ValidationError` for a bad field and `Conflict` for an invalid
    transition, with the current and requested status in ``details``.
    """
    status_changed = status is not None and status is not incident.status
    closing = status is not None and status in CLOSING_STATUSES

    if status_changed:
        allowed = ALLOWED_TRANSITIONS.get(incident.status, frozenset())
        if status not in allowed:
            raise Conflict(
                "That status transition is not permitted.",
                details=[
                    {
                        "field": "status",
                        "current": incident.status.value,
                        "requested": status.value,
                    }
                ],
            )

    if closing and status_changed:
        cleaned_reason = (reason or "").strip()
        if not cleaned_reason:
            raise ValidationError(
                details=[{"field": "reason", "reason": "is required when closing an incident"}]
            )
        if not MIN_CLOSURE_REASON_LENGTH <= len(cleaned_reason) <= MAX_CLOSURE_REASON_LENGTH:
            raise ValidationError(
                details=[
                    {
                        "field": "reason",
                        "reason": (
                            f"must be between {MIN_CLOSURE_REASON_LENGTH} and "
                            f"{MAX_CLOSURE_REASON_LENGTH} characters"
                        ),
                    }
                ]
            )
    elif reason is not None:
        raise ValidationError(
            details=[
                {
                    "field": "reason",
                    "reason": "is only accepted when closing an incident as resolved or "
                    "false_positive",
                }
            ]
        )

    if assigned_to is not UNSET:
        if assigned_to is not None:
            if isinstance(assigned_to, bool) or not isinstance(assigned_to, int):
                raise ValidationError(
                    details=[{"field": "assigned_to", "reason": "must be an integer or null"}]
                )
            assignee = db.session.get(User, assigned_to)
            if assignee is None or not assignee.is_active:
                raise ValidationError(
                    details=[{"field": "assigned_to", "reason": "must name an active user"}]
                )
        incident.assigned_to = assigned_to

    if summary is not None:
        cleaned_summary = summary.strip()
        if not cleaned_summary or len(cleaned_summary) > MAX_INCIDENT_SUMMARY_LENGTH:
            raise ValidationError(
                details=[
                    {
                        "field": "summary",
                        "reason": f"must be between 1 and {MAX_INCIDENT_SUMMARY_LENGTH} characters",
                    }
                ]
            )
        incident.summary = cleaned_summary

    if status_changed:
        incident.status = status
        if closing:
            incident.closure_reason = (reason or "").strip()
            incident.closed_at = utcnow()

    incident.updated_at = utcnow()
    db.session.flush()
    publish(
        realtime_events.INCIDENT_UPDATED,
        entity_type="incident",
        entity_id=incident.id,
        occurred_at=incident.updated_at,
        severity=incident.severity.value,
        status=incident.status.value,
    )
    return incident


def build_timeline(
    incident: Incident,
    detections: list[Detection],
    event_links: list[tuple[Any, SecurityEvent]],
    audit_entries: list[Any] | None = None,
    actions: list[Any] | None = None,
) -> list[dict[str, Any]]:
    """Return incident entries with distinct timestamp types (`docs/06` §7).

    Event occurrence, detection time, lifecycle time, audit time, and response
    timestamps are never conflated (`docs/18` ADR-027): each entry carries its
    own ``type`` and the timestamp that belongs to it. Status changes and
    response history come from ``audit_logs`` and ``response_actions``, which
    exist from Milestone 5.
    """
    from app.domain.schemas import iso_utc

    entries: list[dict[str, Any]] = []

    for link, event in event_links:
        entries.append(
            {
                "type": "event",
                "occurred_at": iso_utc(event.occurred_at),
                "event_id": event.id,
                "event_type": event.event_type.value,
                "host_name": event.host_name,
                "is_synthetic": event.is_synthetic,
                "detection_id": link.detection_id,
            }
        )

    for detection in detections:
        entries.append(
            {
                "type": "detection",
                "detected_at": iso_utc(detection.created_at),
                "detection_id": detection.id,
                "rule_id": detection.rule_id,
                "rule_version": detection.rule_version,
                "severity": detection.severity.value,
                "confidence": detection.confidence,
                "reason": detection.reason,
            }
        )

    entries.append(
        {
            "type": "incident",
            "lifecycle": "created",
            "created_at": iso_utc(incident.created_at),
            "incident_id": incident.id,
            "status": incident.status.value,
        }
    )
    if incident.closed_at is not None:
        entries.append(
            {
                "type": "incident",
                "lifecycle": "closed",
                "closed_at": iso_utc(incident.closed_at),
                "incident_id": incident.id,
                "status": incident.status.value,
                "reason": incident.closure_reason,
            }
        )

    for entry in audit_entries or []:
        entries.append(
            {
                "type": "audit",
                "audit_id": entry.id,
                "action": entry.action,
                "outcome": entry.outcome.value,
                "actor_user_id": entry.actor_user_id,
                "created_at": iso_utc(entry.created_at),
                "details": entry.details_json or {},
            }
        )

    for action in actions or []:
        entries.append(
            {
                "type": "response",
                "response_id": action.id,
                "action_type": action.action_type.value,
                "mode": action.mode.value,
                "policy_decision": action.policy_decision.value,
                "policy_version": action.policy_version,
                "status": action.status.value,
                "requested_by": action.requested_by,
                "approved_by": action.approved_by,
                "created_at": iso_utc(action.created_at),
                "approved_at": iso_utc(action.approved_at),
                "completed_at": iso_utc(action.completed_at),
                "summary": (action.result_json or {}).get("summary"),
            }
        )

    def _sort_key(entry: dict[str, Any]) -> str:
        for key in (
            "occurred_at",
            "detected_at",
            "created_at",
            "approved_at",
            "completed_at",
            "closed_at",
        ):
            value = entry.get(key)
            if value:
                return str(value)
        return ""

    entries.sort(key=_sort_key)
    return entries
