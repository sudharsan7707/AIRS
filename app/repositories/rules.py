"""Persistence for detection rules (`docs/05` §2, `docs/06` §9)."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select

from app.domain.enums import Severity
from app.extensions import db
from app.models.detection import DetectionRule


def get_rule(rule_id: int) -> DetectionRule | None:
    """Return the rule with ``rule_id``, or ``None``."""
    return db.session.get(DetectionRule, rule_id)


def get_rule_by_key(rule_key: str) -> DetectionRule | None:
    """Return the rule identified by ``rule_key``, or ``None``."""
    return db.session.execute(
        select(DetectionRule).where(DetectionRule.rule_key == rule_key)
    ).scalar_one_or_none()


def list_rules(*, only_enabled: bool = False) -> list[DetectionRule]:
    """Return every rule ordered by key, optionally only enabled ones."""
    statement = select(DetectionRule).order_by(DetectionRule.rule_key)
    if only_enabled:
        statement = statement.where(DetectionRule.enabled.is_(True))
    return list(db.session.execute(statement).scalars())


def update_rule(
    rule: DetectionRule,
    *,
    enabled: bool | None = None,
    configuration: dict[str, Any] | None = None,
    default_severity: Severity | None = None,
) -> DetectionRule:
    """Apply an administrator edit and increment the rule version.

    The version is what future detections record (`docs/06` §9); it is never
    decremented and never rewritten on existing detections.
    """
    changed = False
    if enabled is not None and enabled != rule.enabled:
        rule.enabled = enabled
        changed = True
    if configuration is not None and configuration != (rule.configuration_json or {}):
        rule.configuration_json = configuration
        changed = True
    if default_severity is not None and default_severity != rule.default_severity:
        rule.default_severity = default_severity
        changed = True
    if changed:
        rule.version = (rule.version or 0) + 1
        db.session.flush()
    return rule
