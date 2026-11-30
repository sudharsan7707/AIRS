"""Response Center API and page (`docs/06` §8, `docs/13` §4).

Proposals are analyst/admin only, approvals and rejections are admin only, and
cancellation follows the requester/analyst/admin rule. Every mutation is
CSRF-protected and audited. Execution always happens through the dry-run
adapter, and the serialized action states that no system change was made.
"""

from __future__ import annotations

from typing import Any

from flask import Blueprint, current_app, jsonify, render_template, request

from app.core.errors import NotFound, ValidationError
from app.core.security import get_current_user, login_required, role_required
from app.domain.enums import (
    ResponseActionMode,
    ResponseActionType,
    ResponseStatus,
    UserRole,
)
from app.domain.schemas import (
    paginated,
    parse_enum_param,
    parse_integer_param,
    parse_pagination,
    reject_unknown_params,
)
from app.extensions import db
from app.models.incident import Incident
from app.services import policies as policies_service
from app.services import responses as responses_service
from app.services import settings as settings_service

api_bp = Blueprint("responses_api", __name__)
bp = Blueprint("pages_responses", __name__)

LIST_PARAMS = frozenset({"status", "mode", "action_type", "incident_id", "page", "per_page"})
PROPOSE_FIELDS = frozenset({"action_type", "parameters", "note"})
ACTION_TYPES = frozenset(member.value for member in ResponseActionType)


def _incident_titles(actions: list[Any]) -> dict[int, str]:
    ids = {action.incident_id for action in actions}
    if not ids:
        return {}
    rows = db.session.query(Incident.id, Incident.title).filter(Incident.id.in_(ids)).all()
    return {incident_id: title for incident_id, title in rows}


def _serialise_many(actions: list[Any]) -> list[dict[str, Any]]:
    users = responses_service.users_for(actions)
    titles = _incident_titles(actions)
    items = []
    for action in actions:
        payload = responses_service.serialise(action, users=users)
        payload["incident_title"] = titles.get(action.incident_id)
        items.append(payload)
    return items


@api_bp.get("/responses")
@login_required
def list_responses():
    """Paginated action queue with the documented filters."""
    reject_unknown_params(request.args, LIST_PARAMS)
    page, per_page = parse_pagination(request.args)

    status = parse_enum_param(request.args.get("status"), ResponseStatus, "status")
    mode = parse_enum_param(request.args.get("mode"), ResponseActionMode, "mode")
    action_type = parse_enum_param(
        request.args.get("action_type"), ResponseActionType, "action_type"
    )
    incident_id = parse_integer_param(request.args.get("incident_id"), "incident_id")

    rows, total = responses_service.list_actions(
        page=page,
        per_page=per_page,
        status=status,
        mode=mode,
        action_type=action_type,
        incident_id=incident_id,
    )
    body = paginated(_serialise_many(rows), page, per_page, total)
    body["meta"] = {
        "kill_switch": settings_service.kill_switch_active(),
        "dry_run": bool(current_app.config.get("DRY_RUN", True)),
        "real_actions_enabled": bool(current_app.config.get("REAL_RESPONSE_ENABLED", False)),
        "database_real_actions_enabled": settings_service.real_actions_enabled(),
        "max_open_actions_per_incident": 3,
    }
    return jsonify(body)


@api_bp.get("/responses/<int:action_id>")
@login_required
def get_response(action_id: int):
    """One action with policy rationale, result, and timestamps."""
    action = responses_service.get_action(action_id)
    if action is None:
        raise NotFound("No response action with that id exists.")
    return jsonify({"response": _serialise_many([action])[0]})


@api_bp.post("/incidents/<int:incident_id>/responses")
@role_required(UserRole.ADMIN, UserRole.ANALYST)
def propose_response(incident_id: int):
    """Propose an allowlisted action for an incident (`docs/06` §8)."""
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        raise ValidationError(details=[{"field": "body", "reason": "must be a JSON object"}])
    unknown = sorted(set(body) - PROPOSE_FIELDS)
    if unknown:
        raise ValidationError(
            details=[{"field": name, "reason": "is not a proposal field"} for name in unknown]
        )
    action_type = parse_enum_param(body.get("action_type"), ResponseActionType, "action_type")
    if action_type is None:
        raise ValidationError(details=[{"field": "action_type", "reason": "is required"}])

    incident = responses_service.require_incident(incident_id)
    actor = get_current_user()
    action = responses_service.propose(
        incident,
        action_type=action_type,
        parameters=body.get("parameters"),
        note=body.get("note"),
        actor=actor,
    )
    db.session.commit()
    current_app.logger.info(
        "response action proposed",
        extra={
            "action": "response.proposed",
            "outcome": "success",
            "response_action_id": action.id,
            "incident_id": incident.id,
            "actor_user_id": actor.id if actor else None,
        },
    )
    status_code = 202 if action.status is ResponseStatus.PENDING_APPROVAL else 201
    return jsonify({"response": _serialise_many([action])[0]}), status_code


def _action_or_404(action_id: int):
    action = responses_service.get_action(action_id)
    if action is None:
        raise NotFound("No response action with that id exists.")
    return action


@api_bp.post("/responses/<int:action_id>/approve")
@role_required(UserRole.ADMIN)
def approve_response(action_id: int):
    """Approve a pending action after the live interlock check."""
    action = _action_or_404(action_id)
    body = request.get_json(silent=True) or {}
    if not isinstance(body, dict):
        raise ValidationError(details=[{"field": "body", "reason": "must be a JSON object"}])
    unknown = sorted(set(body) - {"note"})
    if unknown:
        raise ValidationError(
            details=[{"field": name, "reason": "is not an approval field"} for name in unknown]
        )
    actor = get_current_user()
    responses_service.approve(action, actor=actor, note=body.get("note"))
    db.session.commit()
    return jsonify({"response": _serialise_many([action])[0]})


@api_bp.post("/responses/<int:action_id>/reject")
@role_required(UserRole.ADMIN)
def reject_response(action_id: int):
    """Reject a pending action; the reason is mandatory and audited."""
    action = _action_or_404(action_id)
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        raise ValidationError(details=[{"field": "body", "reason": "must be a JSON object"}])
    unknown = sorted(set(body) - {"reason"})
    if unknown:
        raise ValidationError(
            details=[{"field": name, "reason": "is not a rejection field"} for name in unknown]
        )
    if "reason" not in body:
        raise ValidationError(details=[{"field": "reason", "reason": "is required"}])
    actor = get_current_user()
    responses_service.reject(action, actor=actor, reason=body["reason"])
    db.session.commit()
    return jsonify({"response": _serialise_many([action])[0]})


@api_bp.post("/responses/<int:action_id>/cancel")
@role_required(UserRole.ADMIN, UserRole.ANALYST)
def cancel_response(action_id: int):
    """Cancel a non-terminal action before execution."""
    action = _action_or_404(action_id)
    actor = get_current_user()
    responses_service.cancel(action, actor=actor)
    db.session.commit()
    return jsonify({"response": _serialise_many([action])[0]})


@bp.get("/response-center")
@login_required
def response_center():
    """Render the Response Center; approval controls are admin-only."""
    user = get_current_user()
    policy = policies_service.get_policy()
    return render_template(
        "response_center.html",
        can_propose=user is not None and user.role in {UserRole.ADMIN, UserRole.ANALYST},
        action_types=[member.value for member in ResponseActionType],
        statuses=[member.value for member in ResponseStatus],
        policy=policy,
    )
