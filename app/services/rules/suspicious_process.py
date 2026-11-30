"""Rule C — suspicious process metadata (`docs/07` §2).

Matches ``process.start`` / ``process.metadata`` events against the indicator
lists in the rule configuration (process name, parent process, signer). A
process is never labelled malicious from its name alone: the detection names
the exact configured indicator that matched, and analysts see the list under
Settings in a later milestone. The seeded lists are illustrative prototypes.
"""

from __future__ import annotations

from typing import Any

from app.models.detection import DetectionRule
from app.models.event import SecurityEvent
from app.services.rules.base import (
    RuleOutcome,
    attribute,
    confidence_from,
    config_mapping,
    scope_for,
)

#: Indicator name → (event field or attribute, observed value reader).
INDICATOR_SOURCES = ("process_name", "parent_process", "signer")


def _observed(event: SecurityEvent, indicator: str) -> Any:
    if indicator == "process_name":
        return event.process_name
    if indicator == "parent_process":
        return attribute(event, "parent_process")
    if indicator == "signer":
        return attribute(event, "signer")
    return None


def _normalise(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip().lower()
    return cleaned or None


def evaluate(rule: DetectionRule, event: SecurityEvent) -> RuleOutcome | None:
    """Fire when at least one configured indicator matches exactly."""
    indicators = config_mapping(rule.configuration_json, "indicators")
    if not indicators:
        return None

    matches: list[dict[str, Any]] = []
    for indicator in INDICATOR_SOURCES:
        configured = indicators.get(indicator)
        if not isinstance(configured, list):
            continue
        observed_raw = _observed(event, indicator)
        observed = _normalise(observed_raw)
        if observed is None:
            continue
        candidates = {_normalise(item) for item in configured if isinstance(item, str)}
        if observed in candidates:
            matches.append(
                {
                    "indicator": indicator,
                    "observed": observed,
                    "configured_list": sorted(candidates),
                }
            )

    if not matches:
        return None

    confidence_config = config_mapping(rule.configuration_json, "confidence")
    bonus = confidence_config.get("multi_indicator_bonus", 0.1)
    bonus = float(bonus) if isinstance(bonus, (int, float)) else 0.1
    confidence, factors = confidence_from(
        rule.configuration_json,
        [("multiple_configured_indicators_matched", bonus, len(matches) > 1)],
    )

    matched_fields = {
        "process_name": event.process_name,
        "host_name": event.host_name,
        "indicators": [match["indicator"] for match in matches],
        "matched_values": {match["indicator"]: match["observed"] for match in matches},
    }
    indicator_text = ", ".join(f"{match['indicator']}={match['observed']}" for match in matches)
    reason = (
        f"Process activity on host {event.host_name or 'unknown'} matched "
        f"{len(matches)} configured indicator(s): {indicator_text}. The match is against "
        f"an administrator-maintained indicator list, not a malware verdict; review the "
        f"supporting events before acting."
    )
    return RuleOutcome(
        severity=rule.default_severity,
        confidence=confidence,
        reason=reason,
        matched_fields=matched_fields,
        threshold_summary={
            "observed_matches": len(matches),
            "configured_threshold": 1,
        },
        event_ids=[event.id],
        contributing_factors=factors,
        scope=scope_for(rule, event),
    )
