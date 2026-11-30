"""Detection engine (`docs/07` §2-§4, `docs/18` ADR-011).

Called after an event is flushed and before the ingestion transaction commits,
so detection, incident creation or merge, event linking, and storage share one
transaction. Only enabled rules are evaluated, only events of the rule's
declared trigger types, and each rule is isolated: an unexpected error in one
evaluator is logged and the remaining rules still run.

Duplicate suppression has two layers (`docs/18` ADR-034):

1. an event already linked to the same rule's detection is never evaluated
   again;
2. after a detection for one scope, further detections with the same incident
   key are suppressed for the rule's ``dedupe_window_seconds``.

Rule-level problems (missing fields, wrong types) are handled inside each
evaluator, which returns no detection rather than guessing.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from flask import current_app

from app.domain.enums import DetectionEventRole
from app.extensions import db
from app.models.detection import Detection
from app.models.event import SecurityEvent
from app.repositories import detections as detections_repository
from app.repositories import rules as rules_repository
from app.services import incidents as incidents_service
from app.services.rules import RULE_EVALUATORS
from app.services.rules.base import (
    RuleOutcome,
    config_contains,
    config_int,
    naive_utc,
    scope_for,
)

DEFAULT_DEDUPE_SECONDS = 300


def utcnow() -> datetime:
    """Return the current UTC time."""
    return datetime.now(UTC)


@dataclass(frozen=True)
class DetectionResult:
    """One detection and the incident it landed in."""

    detection_id: int
    incident_id: int
    incident_created: bool


def _evidence(rule: Any, outcome: RuleOutcome, incident_key: str) -> dict[str, Any]:
    """Build the evidence required by `docs/07` §3.2 (plus scope context)."""
    return {
        "rule_key": rule.rule_key,
        "rule_version": rule.version,
        "matched_fields": outcome.matched_fields,
        "threshold_summary": outcome.threshold_summary,
        "event_ids": outcome.event_ids,
        "contributing_factors": outcome.contributing_factors,
        "incident_key": incident_key,
        "scope": outcome.scope,
    }


def _load_events(event_ids: list[int]) -> list[SecurityEvent]:
    """Load the contributing events, preserving the rule's ordering."""
    loaded: list[SecurityEvent] = []
    seen: set[int] = set()
    for event_id in event_ids:
        if event_id in seen:
            continue
        seen.add(event_id)
        event = db.session.get(SecurityEvent, event_id)
        if event is not None:
            loaded.append(event)
    return loaded


def _suppressed(rule: Any, event: SecurityEvent, incident_key: str, now: datetime) -> bool:
    """Whether this activity was already detected inside the dedupe window."""
    if detections_repository.detection_for_event(rule.id, event.id) is not None:
        return True

    dedupe_seconds = config_int(
        rule.configuration_json, "dedupe_window_seconds", DEFAULT_DEDUPE_SECONDS
    )
    since = naive_utc(now) - timedelta(seconds=dedupe_seconds)
    for detection in detections_repository.recent_for_rule(rule.id, since):
        evidence = detection.evidence_json or {}
        if evidence.get("incident_key") == incident_key:
            return True
    return False


def evaluate_event(event: SecurityEvent, *, now: datetime | None = None) -> list[DetectionResult]:
    """Evaluate every enabled rule against ``event`` and store detections.

    The event must already be flushed so rules can query it. The caller owns
    the commit, keeping the whole workflow in one transaction.
    """
    moment = now or utcnow()
    results: list[DetectionResult] = []

    for rule in rules_repository.list_rules(only_enabled=True):
        if not config_contains(rule, event):
            continue
        evaluator = RULE_EVALUATORS.get(rule.rule_key)
        if evaluator is None:
            current_app.logger.warning(
                "detection rule has no evaluator and was skipped",
                extra={"action": "detection.skipped_rule", "rule_key": rule.rule_key},
            )
            continue

        scope = scope_for(rule, event)
        incident_key = incidents_service.incident_key_for(rule.rule_key, scope)
        if _suppressed(rule, event, incident_key, moment):
            # Ongoing activity inside the dedupe window produces no second
            # detection, but its evidence still belongs to the open incident
            # (`docs/18` ADR-034).
            incidents_service.attach_suppressed_evidence(rule, event, incident_key)
            continue

        try:
            outcome = evaluator(rule, event)
        except Exception:
            current_app.logger.warning(
                "detection rule raised an error and was skipped",
                extra={"action": "detection.rule_error", "rule_key": rule.rule_key},
                exc_info=True,
            )
            continue

        if outcome is None:
            continue

        primary_event_id = outcome.event_ids[0] if outcome.event_ids else event.id
        detection = Detection(
            rule_id=rule.id,
            rule_version=rule.version,
            event_id=primary_event_id,
            severity=outcome.severity,
            confidence=outcome.confidence,
            reason=outcome.reason,
            evidence_json=_evidence(rule, outcome, incident_key),
        )
        detections_repository.add_detection(detection)

        for event_id in dict.fromkeys(outcome.event_ids):
            role = (
                DetectionEventRole.PRIMARY
                if event_id == primary_event_id
                else DetectionEventRole.CORRELATED
            )
            detections_repository.link_event(detection, event_id, role)

        contributing_events = _load_events(outcome.event_ids) or [event]
        correlation = incidents_service.correlate(rule, outcome, detection, contributing_events)
        results.append(
            DetectionResult(
                detection_id=detection.id,
                incident_id=correlation.incident_id,
                incident_created=correlation.created,
            )
        )

        current_app.logger.info(
            "detection created",
            extra={
                "action": "detection.created",
                "outcome": "success",
                "rule_key": rule.rule_key,
                "rule_version": rule.version,
                "detection_id": detection.id,
                "incident_id": correlation.incident_id,
                "severity": outcome.severity.value,
                "confidence": outcome.confidence,
                "event_count": len(outcome.event_ids),
                "synthetic": event.is_synthetic,
            },
        )

    return results
