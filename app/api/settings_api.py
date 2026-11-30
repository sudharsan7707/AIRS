"""System settings API (`docs/06` §9, `docs/18` ADR-014).

Administrators read and edit typed settings. Every changed key is audited with
its old and new value; a value outside its declared type is a 422. The kill
switch and the database real-action switch remain subject to the environment
gates in `docs/18` ADR-031, so editing them cannot enable real execution on its
own.
"""

from __future__ import annotations

from flask import Blueprint, current_app, jsonify, request

from app.core.errors import ValidationError
from app.core.security import get_current_user, role_required
from app.domain.enums import UserRole
from app.extensions import db
from app.services import audit as audit_service
from app.services import settings as settings_service

api_bp = Blueprint("settings_api", __name__)


@api_bp.get("/settings")
@role_required(UserRole.ADMIN)
def list_settings():
    """Return every setting with its type and description."""
    return jsonify(
        {"data": [settings_service.serialise(row) for row in settings_service.list_settings()]}
    )


@api_bp.patch("/settings")
@role_required(UserRole.ADMIN)
def update_settings():
    """Validate and apply a map of key → value, auditing each changed key."""
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        raise ValidationError(details=[{"field": "body", "reason": "must be a JSON object"}])
    if not body:
        raise ValidationError(
            details=[{"field": "body", "reason": "must include at least one setting"}]
        )

    unknown = [key for key in body if settings_service.get_setting(key) is None]
    if unknown:
        raise ValidationError(
            details=[{"field": key, "reason": "is not a known setting key"} for key in unknown]
        )

    actor = get_current_user()
    changed: list[dict[str, object]] = []
    for key, value in body.items():
        row, stored = settings_service.validate_setting(key, value)
        if row.value_json != stored:
            changed.append({"key": key, "old": row.value_json, "new": stored})
            settings_service.update_setting(key, stored, actor_user_id=actor.id if actor else None)

    if changed:
        audit_service.record(
            "settings.updated",
            entity_type="system_setting",
            outcome="success",
            details={"changed": changed},
            actor_user_id=actor.id if actor else None,
        )
    db.session.commit()

    current_app.logger.info(
        "settings updated",
        extra={
            "action": "settings.updated",
            "outcome": "success",
            "changed_keys": [item["key"] for item in changed],
        },
    )
    return jsonify(
        {
            "changed": [item["key"] for item in changed],
            "data": [settings_service.serialise(row) for row in settings_service.list_settings()],
        }
    )
