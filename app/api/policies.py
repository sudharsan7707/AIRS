"""Response policy API (`docs/06` §9, `docs/18` ADR-013).

Every role may read the active policy and its history. Only an administrator
may publish a new version; the previous row is archived, never edited in place.
"""

from __future__ import annotations

from flask import Blueprint, current_app, jsonify, request

from app.core.errors import NotFound, ValidationError
from app.core.security import get_current_user, login_required, role_required
from app.domain.enums import UserRole
from app.extensions import db
from app.services import audit as audit_service
from app.services import policies as policies_service

api_bp = Blueprint("policies_api", __name__)


@api_bp.get("/policies")
@login_required
def list_policies():
    """Summarise every active policy."""
    active = [
        policies_service.serialise(row, include_rules=False)
        for row in policies_service.list_policies()
        if row.status == "active"
    ]
    return jsonify({"data": active})


@api_bp.get("/policies/<policy_key>")
@login_required
def get_policy(policy_key: str):
    """Return one policy's history with its active rules."""
    history = policies_service.policy_history(policy_key)
    if not history:
        raise NotFound("No response policy with that key exists.")
    active = next((row for row in history if row.status == "active"), None)
    return jsonify(
        {
            "active": (policies_service.serialise(active) if active is not None else None),
            "history": [policies_service.serialise(row, include_rules=False) for row in history],
        }
    )


@api_bp.patch("/policies/<policy_key>")
@role_required(UserRole.ADMIN)
def update_policy(policy_key: str):
    """Publish version N+1 and archive the active version."""
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        raise ValidationError(details=[{"field": "body", "reason": "must be a JSON object"}])
    unknown = sorted(set(body) - {"rules_json", "note"})
    if unknown:
        raise ValidationError(
            details=[
                {"field": name, "reason": "is not an editable policy field"} for name in unknown
            ]
        )
    if "rules_json" not in body:
        raise ValidationError(details=[{"field": "rules_json", "reason": "is required"}])
    if "note" not in body:
        raise ValidationError(details=[{"field": "note", "reason": "is required"}])

    actor = get_current_user()
    updated = policies_service.update_policy(
        policy_key,
        rules_json=body["rules_json"],
        note=body["note"],
        actor_user_id=actor.id if actor else None,
    )
    audit_service.record(
        "policy.updated",
        entity_type="response_policy",
        entity_id=updated.id,
        details={
            "policy_key": updated.policy_key,
            "previous_version": updated.version - 1,
            "new_version": updated.version,
            "note": body["note"].strip(),
        },
        actor_user_id=actor.id if actor else None,
    )
    db.session.commit()
    current_app.logger.info(
        "response policy updated",
        extra={
            "action": "policy.updated",
            "outcome": "success",
            "policy_key": updated.policy_key,
            "policy_version": updated.version,
        },
    )
    return jsonify({"policy": policies_service.serialise(updated)})
