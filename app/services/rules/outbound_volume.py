"""Rule D — unusual outbound volume (`docs/07` §2).

Compares one ``network.flow_summary`` event's ``bytes_out`` with a configured
per-host baseline. `docs/07` says "configured per lab" without naming a value,
so the seeded baseline (5 MB x 4 = 20 MB) is an explicit **prototype default**
that an administrator can tune (`docs/18` ADR-034). The event's own
``baseline_bytes`` attribute is reported for context but never trusted as the
threshold, because a collector must not be able to tune its own detection.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import select

from app.extensions import db
from app.models.detection import DetectionRule
from app.models.event import SecurityEvent
from app.services.rules.base import (
    RuleOutcome,
    attribute,
    confidence_from,
    config_int,
    config_mapping,
    naive_utc,
    scope_for,
    window_start,
)


def _bytes(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if value >= 0 else None


def evaluate(rule: DetectionRule, event: SecurityEvent) -> RuleOutcome | None:
    """Fire when outbound bytes cross the configured baseline multiple."""
    config = rule.configuration_json
    baseline = config_int(config, "baseline_bytes", 5_000_000)
    multiplier_value = config.get("threshold_multiplier", 4)
    multiplier = float(multiplier_value) if isinstance(multiplier_value, (int, float)) else 4.0
    threshold = int(baseline * multiplier)
    window_seconds = config_int(config, "window_seconds", 900)

    bytes_out = _bytes(attribute(event, "bytes_out"))
    if bytes_out is None or not event.host_name:
        return None
    if bytes_out < threshold:
        return None

    # Related flows in the window give the analyst context; the decision itself
    # is per event so a single oversized transfer is never averaged away.
    cutoff = window_start(event.occurred_at, window_seconds)
    related = list(
        db.session.execute(
            select(SecurityEvent)
            .where(
                SecurityEvent.event_type == event.event_type,
                SecurityEvent.host_name == event.host_name,
                SecurityEvent.occurred_at >= cutoff,
                SecurityEvent.occurred_at <= naive_utc(event.occurred_at),
            )
            .order_by(SecurityEvent.occurred_at)
            .limit(1000)
        ).scalars()
    )
    related_total = 0
    for row in related:
        value = _bytes(attribute(row, "bytes_out"))
        if value is not None:
            related_total += value

    confidence_config = config_mapping(config, "confidence")
    high_multiplier = confidence_config.get("high_volume_multiplier", 2)
    high_multiplier = float(high_multiplier) if isinstance(high_multiplier, (int, float)) else 2.0
    bonus = confidence_config.get("high_volume_bonus", 0.15)
    bonus = float(bonus) if isinstance(bonus, (int, float)) else 0.15
    confidence, factors = confidence_from(
        config,
        [
            (
                "outbound_bytes_at_least_multiplier_x_threshold",
                bonus,
                bytes_out >= threshold * high_multiplier,
            )
        ],
    )

    scope = scope_for(rule, event)
    reason = (
        f"Host {event.host_name} sent {bytes_out:,} bytes in one flow, at or above the "
        f"configured per-host threshold of {threshold:,} bytes "
        f"({multiplier:g}x a {baseline:,}-byte baseline). This is unusual outbound "
        f"volume for the configured baseline; it does not identify the destination as "
        f"malicious by itself."
    )
    return RuleOutcome(
        severity=rule.default_severity,
        confidence=confidence,
        reason=reason,
        matched_fields={
            "host_name": event.host_name,
            "bytes_out": bytes_out,
            "destination_ip": event.destination_ip,
            "collector_reported_baseline_bytes": attribute(event, "baseline_bytes"),
        },
        threshold_summary={
            "observed_bytes_out": bytes_out,
            "configured_baseline_bytes": baseline,
            "configured_multiplier": multiplier,
            "configured_threshold_bytes": threshold,
            "window_seconds": window_seconds,
            "related_flow_count": len(related),
            "related_bytes_total": related_total,
        },
        event_ids=[event.id] + [row.id for row in related if row.id != event.id],
        contributing_factors=factors,
        scope=scope,
    )
