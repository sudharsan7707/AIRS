"""Shared types and helpers for detection rules (`docs/07` §2-§4).

Each rule is a small pure-ish module: it receives the persisted triggering
event, reads only the events inside its configured window, and returns either
an outcome or ``None``. Nothing here decides incident grouping; that is
`app.services.incidents` (`docs/07` §7).

Thresholds, windows, indicator lists, and confidence weights live in
``detection_rules.configuration_json`` so an administrator can tune them
without code (`docs/07` §2). The seeded values are documented prototype
defaults, not validated security thresholds (`docs/18` ADR-034).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from app.domain.enums import Severity
from app.models.detection import DetectionRule
from app.models.event import SecurityEvent

#: Fields a rule may declare as incident scope (`docs/07` §2 column 5).
SCOPE_FIELDS: frozenset[str] = frozenset(
    {"source_ip", "destination_ip", "username", "host_name", "process_name", "event_type"}
)

UNKNOWN_SCOPE_VALUE = "unknown"


@dataclass(frozen=True)
class RuleOutcome:
    """One rule fired, with everything needed to explain and store it."""

    severity: Severity
    confidence: float
    reason: str
    matched_fields: dict[str, Any]
    threshold_summary: dict[str, Any]
    event_ids: list[int]
    contributing_factors: list[dict[str, Any]]
    scope: dict[str, str] = field(default_factory=dict)


def naive_utc(value: datetime | None) -> datetime | None:
    """Return ``value`` as naive UTC.

    SQLite hands back naive datetimes even for ``timezone=True`` columns, while
    inbound values are timezone-aware. Comparing them directly raises, so every
    comparison in this package normalises first (`docs/18` ADR-027).
    """
    if value is None:
        return None
    if value.tzinfo is None:
        return value
    return value.astimezone(UTC).replace(tzinfo=None)


def window_start(anchor: datetime, seconds: int) -> datetime:
    """Return the inclusive start of a rule window ending at ``anchor``."""
    return naive_utc(anchor) - timedelta(seconds=seconds)


def config_int(configuration: Mapping[str, Any], key: str, default: int) -> int:
    """Read an integer from a rule configuration, falling back to ``default``."""
    value = configuration.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int):
        return default
    return value


def config_mapping(configuration: Mapping[str, Any], key: str) -> dict[str, Any]:
    """Read a nested mapping from a rule configuration."""
    value = configuration.get(key, {})
    return dict(value) if isinstance(value, Mapping) else {}


def config_contains(rule: DetectionRule, event: SecurityEvent) -> bool:
    """Whether ``event.event_type`` is one this rule evaluates."""
    trigger_types = rule.configuration_json.get("trigger_event_types", [])
    if not isinstance(trigger_types, list):
        return False
    return event.event_type.value in trigger_types


def attribute(event: SecurityEvent, key: str) -> Any:
    """Return a sanitized attribute value, or ``None``."""
    payload = event.normalized_payload_json or {}
    attributes = payload.get("attributes")
    if not isinstance(attributes, Mapping):
        return None
    return attributes.get(key)


def scope_for(rule: DetectionRule, event: SecurityEvent) -> dict[str, str]:
    """Resolve the rule's declared scope fields (`docs/07` §7.1).

    Missing values become the literal ``unknown`` so the incident key is always
    computable.
    """
    declared = rule.configuration_json.get("scope_fields", [])
    scope: dict[str, str] = {}
    if not isinstance(declared, list):
        return scope
    for name in declared:
        if name not in SCOPE_FIELDS:
            continue
        value = getattr(event, name, None)
        if value is None:
            scope[name] = UNKNOWN_SCOPE_VALUE
        elif hasattr(value, "value"):
            scope[name] = str(value.value).lower()
        else:
            scope[name] = str(value).lower()
    return scope


def confidence_from(
    configuration: Mapping[str, Any],
    factors: list[tuple[str, float, bool]],
) -> tuple[float, list[dict[str, Any]]]:
    """Compute a transparent confidence score and its contributing factors.

    ``factors`` holds ``(name, weight, applies)`` entries. Every applied weight
    appears in the returned list, so `docs/07` §4's "no hidden multipliers"
    rule holds.
    """
    weights = config_mapping(configuration, "confidence")
    base = weights.get("base", 0.5)
    value = float(base) if isinstance(base, (int, float)) else 0.5
    contributions: list[dict[str, Any]] = []

    for name, weight, applies in factors:
        if not applies:
            continue
        value += weight
        contributions.append({"factor": name, "weight": round(weight, 3)})

    return max(0.0, min(1.0, round(value, 3))), contributions


def describe_scope(scope: Mapping[str, str]) -> str:
    """Render a scope mapping as a compact, human-readable phrase."""
    parts = [f"{name}={value}" for name, value in scope.items()]
    return ", ".join(parts) if parts else "no scope fields"
