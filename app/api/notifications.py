"""Notification API (`docs/06` §10, `docs/18` ADR-022).

Rows are per-user. Another user's notification id is reported as 404 so the
endpoint cannot be used to probe existence. No notification body contains raw
telemetry payloads.
"""

from __future__ import annotations

from flask import Blueprint, jsonify, request

from app.core.errors import NotFound, ValidationError
from app.core.security import get_current_user, login_required
from app.domain.schemas import parse_boolean_param, parse_integer_param, reject_unknown_params
from app.extensions import db
from app.services import notifications as notifications_service

api_bp = Blueprint("notifications_api", __name__)

LIST_PARAMS = frozenset({"unread_only", "limit"})


@api_bp.get("/notifications")
@login_required
def list_notifications():
    """Return the caller's newest notifications and the unread count."""
    reject_unknown_params(request.args, LIST_PARAMS)
    unread_only = parse_boolean_param(request.args.get("unread_only"), "unread_only") or False
    limit = parse_integer_param(request.args.get("limit"), "limit")
    if limit is None:
        limit = 20
    if not 1 <= limit <= 100:
        raise ValidationError(details=[{"field": "limit", "reason": "must be between 1 and 100"}])

    user = get_current_user()
    rows = notifications_service.list_for_user(user.id, unread_only=unread_only, limit=limit)
    return jsonify(
        {
            "data": [notifications_service.serialise(row) for row in rows],
            "unread_count": notifications_service.unread_count(user.id),
        }
    )


@api_bp.post("/notifications/<int:notification_id>/read")
@login_required
def mark_notification_read(notification_id: int):
    """Mark one of the caller's notifications read."""
    user = get_current_user()
    row = notifications_service.mark_read(notification_id, user.id)
    if row is None:
        raise NotFound("No notification with that id exists.")
    db.session.commit()
    return jsonify(
        {
            "notification": notifications_service.serialise(row),
            "unread_count": notifications_service.unread_count(user.id),
        }
    )


@api_bp.post("/notifications/read-all")
@login_required
def mark_all_notifications_read():
    """Mark every unread notification of the caller read."""
    user = get_current_user()
    updated = notifications_service.mark_all_read(user.id)
    db.session.commit()
    return jsonify({"updated": updated, "unread_count": 0})
