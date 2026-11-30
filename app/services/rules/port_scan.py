"""Rule B — port-scanning behaviour (`docs/07` §2).

Counts **distinct destination ports** from one source IP across
``network.scan_probe`` and ``network.connection`` events inside a bounded
window. Ports live in ``normalized_payload_json.attributes`` (`docs/05` §2), so
this rule reads that JSON instead of a dedicated column and never scans live
traffic itself. Fifteen distinct ports in two minutes is a prototype default.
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

DEFAULT_MAX_EVENTS = 5000


def _port(event: SecurityEvent) -> int | None:
    """Return an integer destination port, or ``None`` when absent/invalid."""
    value = attribute(event, "destination_port")
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    return None


def _number(mapping: dict[str, Any], key: str, default: float) -> float:
    value = mapping.get(key, default)
    return float(value) if isinstance(value, (int, float)) else default


def evaluate(rule: DetectionRule, event: SecurityEvent) -> RuleOutcome | None:
    """Fire once a single source probes enough distinct ports."""
    config = rule.configuration_json
    threshold = config_int(config, "threshold", 15)
    window_seconds = config_int(config, "window_seconds", 120)
    max_events = config_int(config, "max_events", DEFAULT_MAX_EVENTS)

    source_ip = event.source_ip
    if not source_ip:
        return None

    trigger_types = config.get("trigger_event_types", [])
    if not isinstance(trigger_types, list) or not trigger_types:
        return None

    cutoff = window_start(event.occurred_at, window_seconds)
    statement = (
        select(SecurityEvent)
        .where(
            SecurityEvent.event_type.in_(trigger_types),
            SecurityEvent.source_ip == source_ip,
            SecurityEvent.occurred_at >= cutoff,
            SecurityEvent.occurred_at <= naive_utc(event.occurred_at),
        )
        .order_by(SecurityEvent.occurred_at)
        .limit(max_events)
    )
    rows = list(db.session.execute(statement).scalars())

    ports: set[int] = set()
    # Contributing events in occurrence order; the primary event is the first
    # probe in the window, not the probe that crossed the threshold.
    event_ids: list[int] = []
    for row in rows:
        port = _port(row)
        if port is None:
            continue
        ports.add(port)
        event_ids.append(row.id)

    if len(ports) < threshold:
        return None

    confidence_config = config_mapping(config, "confidence")
    multiplier = _number(confidence_config, "high_volume_multiplier", 2)
    confidence, factors = confidence_from(
        config,
        [
            (
                "distinct_ports_at_least_multiplier_x_threshold",
                _number(confidence_config, "high_volume_bonus", 0.15),
                len(ports) >= threshold * multiplier,
            ),
        ],
    )

    scope = scope_for(rule, event)
    reason = (
        f"{len(ports)} distinct destination ports were probed from source_ip={source_ip} "
        f"within {window_seconds} seconds, reaching the configured threshold of "
        f"{threshold}. This pattern is consistent with port scanning; it is not proof "
        f"that exploitation followed."
    )
    return RuleOutcome(
        severity=rule.default_severity,
        confidence=confidence,
        reason=reason,
        matched_fields={
            "source_ip": source_ip,
            "distinct_port_count": len(ports),
            "ports_sample": sorted(ports)[:50],
            "events_considered": len(rows),
        },
        threshold_summary={
            "observed_distinct_ports": len(ports),
            "configured_threshold": threshold,
            "window_seconds": window_seconds,
            "query_row_limit": max_events,
        },
        event_ids=event_ids,
        contributing_factors=factors,
        scope=scope,
    )
