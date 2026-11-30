"""Rule A — repeated authentication failures (`docs/07` §2).

Counts ``authentication.failure`` events for one username/source-IP pair inside
the configured window. Ten failures in five minutes is a **prototype default**
from `docs/07`, configurable per rule; it is not a validated detection
threshold, and the evidence states the observed value against it.
"""

from __future__ import annotations

from sqlalchemy import select

from app.extensions import db
from app.models.detection import DetectionRule
from app.models.event import SecurityEvent
from app.services.rules.base import (
    RuleOutcome,
    confidence_from,
    config_int,
    config_mapping,
    naive_utc,
    scope_for,
    window_start,
)

MAX_WINDOW_ROWS = 5000


def _match(column, value: str | None):
    """``IS NULL`` when ``value`` is missing, equality otherwise."""
    return column.is_(None) if value is None else column == value


def _number(mapping: dict, key: str, default: float) -> float:
    """Read a numeric configuration value with a documented fallback."""
    value = mapping.get(key, default)
    return float(value) if isinstance(value, (int, float)) else default


def evaluate(rule: DetectionRule, event: SecurityEvent) -> RuleOutcome | None:
    """Fire when the failure count reaches the configured threshold."""
    config = rule.configuration_json
    threshold = config_int(config, "threshold", 10)
    window_seconds = config_int(config, "window_seconds", 300)

    source_ip = event.source_ip
    username = event.username
    if source_ip is None and username is None:
        # Nothing to attribute the failures to; a detection would be a guess
        # (`docs/07` §2, insufficient data).
        return None

    cutoff = window_start(event.occurred_at, window_seconds)
    statement = (
        select(SecurityEvent)
        .where(
            SecurityEvent.event_type == event.event_type,
            SecurityEvent.occurred_at >= cutoff,
            SecurityEvent.occurred_at <= naive_utc(event.occurred_at),
            _match(SecurityEvent.source_ip, source_ip),
            _match(SecurityEvent.username, username),
        )
        .order_by(SecurityEvent.occurred_at)
        .limit(MAX_WINDOW_ROWS)
    )
    failures = list(db.session.execute(statement).scalars())

    observed = len(failures)
    if observed < threshold:
        return None

    distinct_ips = len({row.source_ip for row in failures if row.source_ip})
    confidence_config = config_mapping(config, "confidence")
    multiplier = _number(confidence_config, "high_volume_multiplier", 3)
    confidence, factors = confidence_from(
        config,
        [
            (
                "observed_count_at_least_multiplier_x_threshold",
                _number(confidence_config, "high_volume_bonus", 0.15),
                observed >= threshold * multiplier,
            ),
            (
                "multiple_source_ips",
                _number(confidence_config, "multi_source_bonus", 0.1),
                distinct_ips > 1,
            ),
        ],
    )

    # Chronological order, so the primary event is the onset of the burst
    # rather than the event that happened to cross the threshold.
    event_ids = [row.id for row in failures]
    scope = scope_for(rule, event)
    reason = (
        f"{observed} failed authentication events matched username={username or 'any'} and "
        f"source_ip={source_ip or 'any'} within {window_seconds} seconds, reaching the "
        f"configured threshold of {threshold}. This indicates repeated credential guessing "
        f"against that account or host; it does not prove a successful compromise."
    )
    return RuleOutcome(
        severity=rule.default_severity,
        confidence=confidence,
        reason=reason,
        matched_fields={
            "source_ip": source_ip,
            "username": username,
            "failure_count": observed,
            "distinct_source_ips": distinct_ips,
        },
        threshold_summary={
            "observed_failures": observed,
            "configured_threshold": threshold,
            "window_seconds": window_seconds,
        },
        event_ids=event_ids,
        contributing_factors=factors,
        scope=scope,
    )
