"""Typed detection-rule configuration validation (`docs/06` §9, ADR-034).

A rule edit replaces ``configuration_json`` wholesale, so the whole document is
validated against the rule's schema before it is stored. Unknown keys are
rejected rather than silently ignored, and every numeric range is explicit.
The seeded configurations must pass unchanged.
"""

from __future__ import annotations

from typing import Any

from app.core.errors import ValidationError
from app.domain.enums import EventType
from app.services.rules.base import SCOPE_FIELDS

_COMMON = {
    "trigger_event_types": "event_list",
    "window_seconds": (1, 86_400),
    "scope_fields": "scope_list",
    "correlation_window_seconds": (60, 604_800),
    "dedupe_window_seconds": (0, 86_400),
    "confidence": "confidence",
}

#: Every key a rule may carry, with its validator.
RULE_SCHEMAS: dict[str, dict[str, Any]] = {
    "repeated_auth_failures": {
        **_COMMON,
        "threshold": (1, 1_000),
    },
    "port_scan_pattern": {
        **_COMMON,
        "threshold": (1, 1_000),
        "max_events": (1, 50_000),
    },
    "suspicious_process_metadata": {
        **_COMMON,
        "indicators": "indicators",
    },
    "unusual_outbound_volume": {
        **_COMMON,
        "baseline_bytes": (1, 1_000_000_000_000),
        "threshold_multiplier": (1, 100),
    },
}

_CONFIDENCE_KEYS = frozenset(
    {
        "base",
        "high_volume_multiplier",
        "high_volume_bonus",
        "multi_source_bonus",
        "multi_indicator_bonus",
    }
)
_INDICATOR_KEYS = frozenset({"process_name", "parent_process", "signer"})


def _invalid(field: str, reason: str) -> ValidationError:
    return ValidationError(details=[{"field": f"configuration_json.{field}", "reason": reason}])


def _validate(key: str, value: Any, spec: Any) -> None:
    if isinstance(spec, tuple):
        minimum, maximum = spec
        if isinstance(value, bool) or not isinstance(value, int):
            raise _invalid(key, "must be an integer")
        if not minimum <= value <= maximum:
            raise _invalid(key, f"must be between {minimum} and {maximum}")
        return

    if spec == "event_list":
        if not isinstance(value, list) or not value:
            raise _invalid(key, "must be a non-empty list of event types")
        allowed = {member.value for member in EventType}
        unknown = [item for item in value if item not in allowed]
        if unknown:
            raise _invalid(key, f"contains unsupported event type {unknown[0]!r}")
        return

    if spec == "scope_list":
        if not isinstance(value, list) or not value:
            raise _invalid(key, "must be a non-empty list of scope fields")
        unknown = [item for item in value if item not in SCOPE_FIELDS]
        if unknown:
            raise _invalid(key, f"contains unsupported scope field {unknown[0]!r}")
        return

    if spec == "confidence":
        if not isinstance(value, dict):
            raise _invalid(key, "must be an object")
        unknown = sorted(set(value) - _CONFIDENCE_KEYS)
        if unknown:
            raise _invalid(key, f"contains unsupported key {unknown[0]!r}")
        for name, weight in value.items():
            if isinstance(weight, bool) or not isinstance(weight, int | float):
                raise _invalid(f"{key}.{name}", "must be a number")
            if name.endswith("_multiplier"):
                if not 1 <= float(weight) <= 10:
                    raise _invalid(f"{key}.{name}", "must be between 1 and 10")
            elif not 0 <= float(weight) <= 1:
                raise _invalid(f"{key}.{name}", "must be between 0 and 1")
        return

    if spec == "indicators":
        if not isinstance(value, dict):
            raise _invalid(key, "must be an object")
        unknown = sorted(set(value) - _INDICATOR_KEYS)
        if unknown:
            raise _invalid(key, f"contains unsupported key {unknown[0]!r}")
        for name, items in value.items():
            if not isinstance(items, list) or not all(
                isinstance(item, str) and item.strip() for item in items
            ):
                raise _invalid(f"{key}.{name}", "must be a list of non-empty strings")
        return

    raise _invalid(key, "has no validator")


def validate_rule_configuration(rule_key: str, configuration: Any) -> dict[str, Any]:
    """Validate a replacement configuration for ``rule_key``."""
    schema = RULE_SCHEMAS.get(rule_key)
    if schema is None:
        raise ValidationError(
            details=[{"field": "rule_key", "reason": "has no configuration schema"}]
        )
    if not isinstance(configuration, dict):
        raise ValidationError(
            details=[{"field": "configuration_json", "reason": "must be a JSON object"}]
        )

    unknown = sorted(set(configuration) - set(schema))
    if unknown:
        raise _invalid(unknown[0], "is not a supported configuration key")

    for key, spec in schema.items():
        if key not in configuration:
            raise _invalid(key, "is required")
        _validate(key, configuration[key], spec)
    return configuration


__all__ = ["RULE_SCHEMAS", "validate_rule_configuration"]
