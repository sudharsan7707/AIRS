"""Versioned response policy engine (`docs/08` §3, `docs/18` ADR-013/ADR-031).

The active policy row decides what happens to a proposal. Rows are immutable:
an edit creates version N+1 and archives N, so every action keeps the exact
``policy_id``/``policy_version`` that produced its decision.

Decision rules (prototype defaults, documented in `docs/08` §6):

* ``containment.simulate`` is permanently ``dry_run``; it can never execute.
* ``alert.create`` and ``incident.mark`` are ``automatic_safe`` bookkeeping.
* ``denylist.add_ip`` changes state and always requires approval.
* A missing action default falls back to the severity escalation, then to
  ``response.default_decision`` (``dry_run``).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from sqlalchemy import select

from app.core.errors import ValidationError
from app.domain.enums import (
    PolicyDecision,
    ResponseActionType,
    Severity,
)
from app.extensions import db
from app.models.policy import ResponsePolicy
from app.services import settings as settings_service

DEFAULT_POLICY_KEY = "default"
POLICY_KEY_MAX_LENGTH = 64
EDITABLE_DECISIONS = frozenset(member.value for member in PolicyDecision)
_SEVERITY_VALUES = frozenset(member.value for member in Severity)
_ACTION_VALUES = frozenset(member.value for member in ResponseActionType)

#: Actions that may never be anything but dry-run (`docs/08` §6).
ALWAYS_DRY_RUN = frozenset({ResponseActionType.CONTAINMENT_SIMULATE})
#: State-changing actions that always need explicit approval.
ALWAYS_APPROVAL = frozenset({ResponseActionType.DENYLIST_ADD_IP})


@dataclass(frozen=True)
class PolicyEvaluation:
    """The decision plus the rationale captured on the action."""

    policy: ResponsePolicy
    decision: PolicyDecision
    rationale: dict[str, Any]


def get_policy(policy_key: str = DEFAULT_POLICY_KEY) -> ResponsePolicy | None:
    """Return the active version of ``policy_key``, or ``None``."""
    return db.session.execute(
        select(ResponsePolicy)
        .where(ResponsePolicy.policy_key == policy_key, ResponsePolicy.status == "active")
        .order_by(ResponsePolicy.version.desc())
        .limit(1)
    ).scalar_one_or_none()


def list_policies() -> list[ResponsePolicy]:
    """Return every policy row, newest version first within each key."""
    return list(
        db.session.execute(
            select(ResponsePolicy).order_by(
                ResponsePolicy.policy_key, ResponsePolicy.version.desc()
            )
        ).scalars()
    )


def policy_history(policy_key: str) -> list[ResponsePolicy]:
    """Return every version of ``policy_key``, newest first."""
    return list(
        db.session.execute(
            select(ResponsePolicy)
            .where(ResponsePolicy.policy_key == policy_key)
            .order_by(ResponsePolicy.version.desc())
        ).scalars()
    )


def _validate_rules(rules: Any) -> dict[str, Any]:
    """Validate the editable policy document and return it unchanged."""
    if not isinstance(rules, dict):
        raise ValidationError(details=[{"field": "rules_json", "reason": "must be a JSON object"}])

    allowed_keys = {
        "description",
        "action_defaults",
        "severity_escalation",
        "max_open_actions_per_incident",
        "max_proposals_per_user_hour",
    }
    unknown = sorted(set(rules) - allowed_keys)
    if unknown:
        raise ValidationError(
            details=[
                {"field": f"rules_json.{name}", "reason": "is not a supported policy key"}
                for name in unknown
            ]
        )

    errors: list[dict[str, str]] = []

    description = rules.get("description", "")
    if not isinstance(description, str) or len(description) > 2000:
        errors.append({"field": "rules_json.description", "reason": "must be a string ≤2000"})

    action_defaults = rules.get("action_defaults", {})
    if not isinstance(action_defaults, dict):
        errors.append({"field": "rules_json.action_defaults", "reason": "must be an object"})
    else:
        for key, value in action_defaults.items():
            if key not in _ACTION_VALUES:
                errors.append(
                    {"field": f"rules_json.action_defaults.{key}", "reason": "unknown action type"}
                )
            elif value not in EDITABLE_DECISIONS:
                errors.append(
                    {
                        "field": f"rules_json.action_defaults.{key}",
                        "reason": "must be one of: " + ", ".join(sorted(EDITABLE_DECISIONS)),
                    }
                )

    escalation = rules.get("severity_escalation", {})
    if not isinstance(escalation, dict):
        errors.append({"field": "rules_json.severity_escalation", "reason": "must be an object"})
    else:
        for key, value in escalation.items():
            if key not in _SEVERITY_VALUES:
                errors.append(
                    {"field": f"rules_json.severity_escalation.{key}", "reason": "unknown severity"}
                )
            elif value not in EDITABLE_DECISIONS:
                errors.append(
                    {
                        "field": f"rules_json.severity_escalation.{key}",
                        "reason": "must be one of: " + ", ".join(sorted(EDITABLE_DECISIONS)),
                    }
                )

    for name in ("max_open_actions_per_incident", "max_proposals_per_user_hour"):
        if name in rules:
            value = rules[name]
            if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 1000:
                errors.append(
                    {
                        "field": f"rules_json.{name}",
                        "reason": "must be an integer between 1 and 1000",
                    }
                )

    if errors:
        raise ValidationError(details=errors)
    return rules


def update_policy(
    policy_key: str,
    *,
    rules_json: dict[str, Any],
    note: str,
    actor_user_id: int | None = None,
) -> ResponsePolicy:
    """Create version N+1, archive the active row, and return the new version."""
    cleaned_key = policy_key.strip()
    if not cleaned_key or len(cleaned_key) > POLICY_KEY_MAX_LENGTH:
        raise ValidationError(
            details=[
                {
                    "field": "policy_key",
                    "reason": f"must be between 1 and {POLICY_KEY_MAX_LENGTH} characters",
                }
            ]
        )
    cleaned_note = note.strip()
    if not 3 <= len(cleaned_note) <= 500:
        raise ValidationError(
            details=[{"field": "note", "reason": "must be between 3 and 500 characters"}]
        )

    active = get_policy(cleaned_key)
    if active is None:
        raise ValidationError(
            details=[{"field": "policy_key", "reason": "has no active policy version"}]
        )

    rules = _validate_rules(rules_json)
    active.status = "archived"
    new_version = ResponsePolicy(
        policy_key=active.policy_key,
        name=active.name,
        description=active.description,
        version=active.version + 1,
        status="active",
        rules_json=rules,
        created_by=actor_user_id,
    )
    from datetime import UTC, datetime

    new_version.activated_at = datetime.now(UTC)
    db.session.add(new_version)
    db.session.flush()
    return new_version


def evaluate(
    action_type: ResponseActionType,
    severity: Severity,
    *,
    policy_key: str = DEFAULT_POLICY_KEY,
) -> PolicyEvaluation:
    """Decide how ``action_type`` is handled for an incident of ``severity``."""
    policy = get_policy(policy_key)
    if policy is None:
        decision = PolicyDecision(
            settings_service.get_string("response.default_decision", "dry_run")
            if settings_service.get_string("response.default_decision", "dry_run")
            in EDITABLE_DECISIONS
            else "dry_run"
        )
        return PolicyEvaluation(
            policy=None,  # type: ignore[arg-type]
            decision=decision,
            rationale={
                "policy_key": None,
                "policy_version": None,
                "matched": "default_setting",
                "decision": decision.value,
                "reason": "No active policy row; response.default_decision was used.",
            },
        )

    rules = policy.rules_json or {}
    action_defaults = rules.get("action_defaults", {})
    escalation = rules.get("severity_escalation", {})
    matched = "action_defaults"
    decision_value = action_defaults.get(action_type.value)
    if decision_value not in EDITABLE_DECISIONS:
        decision_value = escalation.get(severity.value)
        matched = "severity_escalation"
    if decision_value not in EDITABLE_DECISIONS:
        decision_value = settings_service.get_string("response.default_decision", "dry_run")
        matched = "default_setting"

    decision = PolicyDecision(decision_value)

    # Hard constraints override any editable default (`docs/08` §6).
    if action_type in ALWAYS_DRY_RUN:
        decision = PolicyDecision.DRY_RUN
        matched = "fixed_dry_run"
    elif action_type in ALWAYS_APPROVAL:
        decision = PolicyDecision.APPROVAL_REQUIRED
        matched = "fixed_approval_required"

    rationale = {
        "policy_key": policy.policy_key,
        "policy_version": policy.version,
        "matched": matched,
        "decision": decision.value,
        "severity": severity.value,
        "action_type": action_type.value,
        "reason": _reason(action_type, severity, decision, matched),
    }
    return PolicyEvaluation(policy=policy, decision=decision, rationale=rationale)


def _reason(
    action_type: ResponseActionType,
    severity: Severity,
    decision: PolicyDecision,
    matched: str,
) -> str:
    """Return a plain-language explanation for the stored rationale."""
    if matched == "fixed_dry_run":
        return "Containment is permanently dry-run: it can never execute against a host."
    if matched == "fixed_approval_required":
        return "A state-changing denylist action always requires explicit admin approval."
    if decision is PolicyDecision.AUTOMATIC_SAFE:
        return "Bookkeeping action allowlisted as automatic-safe; no host state changes."
    if decision is PolicyDecision.APPROVAL_REQUIRED:
        return f"{severity.value.capitalize()} severity requires explicit admin approval."
    if decision is PolicyDecision.DRY_RUN:
        return "Policy records what would happen; no system change is made."
    return "Policy returns no action for this severity."


def serialise(policy: ResponsePolicy, *, include_rules: bool = True) -> dict[str, Any]:
    """Return one policy row for the API."""
    from app.domain.schemas import iso_utc

    payload = {
        "id": policy.id,
        "policy_key": policy.policy_key,
        "name": policy.name,
        "description": policy.description,
        "version": policy.version,
        "status": policy.status,
        "created_by": policy.created_by,
        "created_at": iso_utc(policy.created_at),
        "activated_at": iso_utc(policy.activated_at),
    }
    if include_rules:
        payload["rules"] = policy.rules_json or {}
    return payload


__all__ = [
    "ALWAYS_APPROVAL",
    "ALWAYS_DRY_RUN",
    "DEFAULT_POLICY_KEY",
    "PolicyEvaluation",
    "evaluate",
    "get_policy",
    "list_policies",
    "policy_history",
    "serialise",
    "update_policy",
]
