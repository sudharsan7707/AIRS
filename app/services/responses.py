"""Response proposal, approval, and dry-run execution (`docs/08`, ADR-031).

Safety properties enforced here, not in the UI:

* only the four documented action types exist, each with a typed parameter
  schema; no free-form command, path, or URL is accepted;
* a proposal is refused while the kill switch is on (409 ``KILL_SWITCH_ACTIVE``);
* every approval re-checks the six-condition interlock against live
  configuration and database settings, never a cached value;
* execution always goes through the dry-run adapter; there is no real adapter in
  the MVP, and every result states that no system change was made;
* transitions outside the documented table return 409 with the current status.
"""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime, timedelta
from typing import Any

from flask import current_app
from sqlalchemy import func, select

from app.adapters.responses.dry_run import DryRunResponseAdapter
from app.core.errors import Conflict, KillSwitchActive, NotFound, PolicyBlocked, ValidationError
from app.core.limits import (
    MAX_ACTION_MESSAGE_LENGTH,
    MAX_ACTION_TITLE_LENGTH,
    MAX_CLOSURE_REASON_LENGTH,
    MAX_DENYLIST_DURATION_SECONDS,
    MAX_OPEN_ACTIONS_PER_INCIDENT,
    MAX_PROPOSALS_PER_USER_HOUR,
    MAX_REJECTION_REASON_LENGTH,
    MAX_RESPONSE_NOTE_LENGTH,
    MIN_CLOSURE_REASON_LENGTH,
    MIN_DENYLIST_DURATION_SECONDS,
    MIN_REJECTION_REASON_LENGTH,
)
from app.domain.enums import (
    IncidentStatus,
    PolicyDecision,
    ResponseActionMode,
    ResponseActionType,
    ResponseErrorCategory,
    ResponseStatus,
    Severity,
    UserRole,
)
from app.extensions import db
from app.models.incident import Incident
from app.models.response import ResponseAction
from app.models.user import User
from app.realtime import events as realtime_events
from app.realtime.publisher import publish
from app.services import audit as audit_service
from app.services import notifications as notifications_service
from app.services import policies as policies_service
from app.services import settings as settings_service

ALLOWED_TRANSITIONS: dict[ResponseStatus, frozenset[ResponseStatus]] = {
    ResponseStatus.PROPOSED: frozenset(
        {ResponseStatus.PENDING_APPROVAL, ResponseStatus.QUEUED, ResponseStatus.CANCELLED}
    ),
    ResponseStatus.PENDING_APPROVAL: frozenset(
        {ResponseStatus.APPROVED, ResponseStatus.REJECTED, ResponseStatus.CANCELLED}
    ),
    ResponseStatus.APPROVED: frozenset({ResponseStatus.QUEUED, ResponseStatus.CANCELLED}),
    ResponseStatus.QUEUED: frozenset({ResponseStatus.RUNNING, ResponseStatus.CANCELLED}),
    ResponseStatus.RUNNING: frozenset(
        {ResponseStatus.SUCCEEDED, ResponseStatus.FAILED, ResponseStatus.CANCELLED}
    ),
    ResponseStatus.SUCCEEDED: frozenset(),
    ResponseStatus.FAILED: frozenset(),
    ResponseStatus.REJECTED: frozenset(),
    ResponseStatus.CANCELLED: frozenset(),
}

OPEN_STATUSES = (
    ResponseStatus.PROPOSED,
    ResponseStatus.PENDING_APPROVAL,
    ResponseStatus.APPROVED,
    ResponseStatus.QUEUED,
    ResponseStatus.RUNNING,
)

CANCELLABLE_STATUSES = frozenset(
    {
        ResponseStatus.PROPOSED,
        ResponseStatus.PENDING_APPROVAL,
        ResponseStatus.APPROVED,
        ResponseStatus.QUEUED,
    }
)

ADAPTER = DryRunResponseAdapter()


def utcnow() -> datetime:
    """Return the current UTC time."""
    return datetime.now(UTC)


def _publish_change(action: ResponseAction) -> None:
    """Queue the minimal `response.updated` frame for a committed change."""
    publish(
        realtime_events.RESPONSE_UPDATED,
        entity_type="response_action",
        entity_id=action.id,
        occurred_at=action.updated_at,
        status=action.status.value,
    )


# --- parameter validation ---------------------------------------------------


def _invalid(field: str, reason: str) -> ValidationError:
    return ValidationError(details=[{"field": field, "reason": reason}])


def _ip_value(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise _invalid(field, "must be an IPv4 or IPv6 address")
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError as exc:
        raise _invalid(field, "must be an IPv4 or IPv6 address") from exc


def _reason_value(value: Any, field: str = "reason") -> str:
    if not isinstance(value, str):
        raise _invalid(field, "must be a string")
    cleaned = value.strip()
    if not MIN_CLOSURE_REASON_LENGTH <= len(cleaned) <= MAX_CLOSURE_REASON_LENGTH:
        raise _invalid(
            field,
            "must be between "
            f"{MIN_CLOSURE_REASON_LENGTH} and {MAX_CLOSURE_REASON_LENGTH} characters",
        )
    return cleaned


def _integer_in_range(value: Any, field: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise _invalid(field, "must be an integer")
    if not minimum <= value <= maximum:
        raise _invalid(field, f"must be between {minimum} and {maximum}")
    return value


def validate_parameters(action_type: ResponseActionType, parameters: Any) -> dict[str, Any]:
    """Validate and normalise the typed parameters for ``action_type``."""
    if parameters is None:
        parameters = {}
    if not isinstance(parameters, dict):
        raise _invalid("parameters", "must be a JSON object")

    if not isinstance(action_type, ResponseActionType):
        raise _invalid("action_type", "is not a supported action type")

    if action_type is ResponseActionType.ALERT_CREATE:
        allowed = {"title", "message", "severity"}
        unknown = sorted(set(parameters) - allowed)
        if unknown:
            raise _invalid(f"parameters.{unknown[0]}", "is not accepted for alert.create")
        title = parameters.get("title")
        message = parameters.get("message")
        if not isinstance(title, str) or not 1 <= len(title.strip()) <= MAX_ACTION_TITLE_LENGTH:
            raise _invalid("parameters.title", f"must be 1-{MAX_ACTION_TITLE_LENGTH} characters")
        if (
            not isinstance(message, str)
            or not 1 <= len(message.strip()) <= MAX_ACTION_MESSAGE_LENGTH
        ):
            raise _invalid(
                "parameters.message", f"must be 1-{MAX_ACTION_MESSAGE_LENGTH} characters"
            )
        severity = parameters.get("severity")
        if severity is not None and severity not in {member.value for member in Severity}:
            raise _invalid("parameters.severity", "must be a canonical severity")
        cleaned = {"title": title.strip(), "message": message.strip()}
        if severity is not None:
            cleaned["severity"] = severity
        return cleaned

    if action_type is ResponseActionType.INCIDENT_MARK:
        allowed = {"status", "reason"}
        unknown = sorted(set(parameters) - allowed)
        if unknown:
            raise _invalid(f"parameters.{unknown[0]}", "is not accepted for incident.mark")
        status = parameters.get("status")
        if status not in {member.value for member in IncidentStatus}:
            raise _invalid("parameters.status", "must be a canonical incident status")
        return {"status": status, "reason": _reason_value(parameters.get("reason"))}

    if action_type is ResponseActionType.DENYLIST_ADD_IP:
        allowed = {"ip", "duration_seconds", "reason"}
        unknown = sorted(set(parameters) - allowed)
        if unknown:
            raise _invalid(f"parameters.{unknown[0]}", "is not accepted for denylist.add_ip")
        return {
            "ip": _ip_value(parameters.get("ip"), "parameters.ip"),
            "duration_seconds": _integer_in_range(
                parameters.get("duration_seconds"),
                "parameters.duration_seconds",
                MIN_DENYLIST_DURATION_SECONDS,
                MAX_DENYLIST_DURATION_SECONDS,
            ),
            "reason": _reason_value(parameters.get("reason")),
        }

    # containment.simulate
    allowed = {"target_ip", "method", "reason"}
    unknown = sorted(set(parameters) - allowed)
    if unknown:
        raise _invalid(f"parameters.{unknown[0]}", "is not accepted for containment.simulate")
    if parameters.get("method") != "dry_run":
        raise _invalid("parameters.method", "must be 'dry_run'; containment can never execute")
    return {
        "target_ip": _ip_value(parameters.get("target_ip"), "parameters.target_ip"),
        "method": "dry_run",
        "reason": _reason_value(parameters.get("reason")),
    }


def target_of(action: ResponseAction) -> str | None:
    """Return the address an action addresses, if any."""
    parameters = action.parameters_json or {}
    value = parameters.get("ip") or parameters.get("target_ip")
    return value if isinstance(value, str) else None


def is_protected_target(target: str | None) -> bool:
    """Whether ``target`` is denied by `docs/18` ADR-031 condition 6."""
    if not target:
        return False
    try:
        address = ipaddress.ip_address(target)
    except ValueError:
        return False

    if (
        address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_unspecified
        or str(address) == "255.255.255.255"
    ):
        return True

    for configured in settings_service.protected_targets():
        try:
            if "/" in configured:
                if address in ipaddress.ip_network(configured, strict=False):
                    return True
            elif address == ipaddress.ip_address(configured):
                return True
        except ValueError:
            if configured == target:
                return True
    return False


def interlock_failures(
    action: ResponseAction, *, approver: User | None = None
) -> list[dict[str, Any]]:
    """Return every unsatisfied condition of the six-condition interlock.

    ``approver`` is the administrator requesting approval; when omitted the
    stored ``approved_by`` is used (execution-time re-validation).
    """
    config = current_app.config
    candidate = approver or (
        db.session.get(User, action.approved_by) if action.approved_by else None
    )
    checks = [
        (
            "dry_run_disabled",
            "AIRS_DRY_RUN must be false",
            bool(config.get("DRY_RUN", True)) is False,
        ),
        (
            "real_response_enabled",
            "AIRS_REAL_RESPONSE_ENABLED must be true",
            bool(config.get("REAL_RESPONSE_ENABLED", False)) is True,
        ),
        (
            "db_real_actions_enabled",
            "response.real_actions_enabled must be true",
            settings_service.real_actions_enabled(),
        ),
        (
            "kill_switch_off",
            "response.kill_switch must be false",
            not settings_service.kill_switch_active(),
        ),
        (
            "admin_approved",
            "the action must be approved by an active administrator",
            candidate is not None and candidate.is_active and candidate.role is UserRole.ADMIN,
        ),
        (
            "target_allowed",
            "the target must not be a protected address",
            not is_protected_target(target_of(action)),
        ),
    ]
    return [
        {"condition": name, "detail": detail} for name, detail, satisfied in checks if not satisfied
    ]


# --- lifecycle --------------------------------------------------------------


def get_action(action_id: int) -> ResponseAction | None:
    """Return the action with ``action_id``, or ``None``."""
    return db.session.get(ResponseAction, action_id)


def require_incident(incident_id: int) -> Incident:
    """Return the incident or raise 404."""
    incident = db.session.get(Incident, incident_id)
    if incident is None:
        raise NotFound("No incident with that id exists.")
    return incident


def _open_actions(incident_id: int) -> int:
    return int(
        db.session.execute(
            select(func.count(ResponseAction.id)).where(
                ResponseAction.incident_id == incident_id,
                ResponseAction.status.in_(OPEN_STATUSES),
            )
        ).scalar_one()
    )


def _proposals_last_hour(user_id: int) -> int:
    since = utcnow() - timedelta(hours=1)
    return int(
        db.session.execute(
            select(func.count(ResponseAction.id)).where(
                ResponseAction.requested_by == user_id,
                ResponseAction.created_at >= since,
            )
        ).scalar_one()
    )


def _transitions(action: ResponseAction) -> set[ResponseStatus]:
    return set(ALLOWED_TRANSITIONS.get(action.status, frozenset()))


def _conflict(action: ResponseAction, requested: ResponseStatus) -> Conflict:
    return Conflict(
        "That response action cannot move to the requested state.",
        details=[
            {
                "field": "status",
                "current": action.status.value,
                "requested": requested.value,
            }
        ],
    )


def _require_admin(actor: User | None) -> User:
    if actor is None or actor.role is not UserRole.ADMIN or not actor.is_active:
        from app.core.errors import Forbidden

        raise Forbidden("Only an active administrator may perform this action.")
    return actor


def propose(
    incident: Incident,
    *,
    action_type: ResponseActionType,
    parameters: Any,
    note: str | None,
    actor: User,
) -> ResponseAction:
    """Create a proposal and evaluate the active policy for it."""
    if incident.status in {IncidentStatus.RESOLVED, IncidentStatus.FALSE_POSITIVE}:
        raise Conflict(
            "Closed incidents cannot receive new response actions.",
            details=[{"field": "incident_id", "reason": "incident is closed"}],
        )
    if settings_service.kill_switch_active():
        audit_service.record(
            "response.proposed",
            entity_type="incident",
            entity_id=incident.id,
            outcome="denied",
            details={"action_type": action_type.value, "reason": "kill_switch"},
            actor_user_id=actor.id,
        )
        raise KillSwitchActive()

    cleaned = validate_parameters(action_type, parameters)
    if note is not None:
        if not isinstance(note, str):
            raise _invalid("note", "must be a string")
        note = note.strip() or None
        if note is not None and len(note) > MAX_RESPONSE_NOTE_LENGTH:
            raise _invalid("note", f"must be at most {MAX_RESPONSE_NOTE_LENGTH} characters")

    if _open_actions(incident.id) >= MAX_OPEN_ACTIONS_PER_INCIDENT:
        raise Conflict(
            f"An incident may have at most {MAX_OPEN_ACTIONS_PER_INCIDENT} open actions.",
            details=[{"field": "incident_id", "reason": "open-action limit reached"}],
        )
    if _proposals_last_hour(actor.id) >= MAX_PROPOSALS_PER_USER_HOUR:
        raise Conflict(
            f"At most {MAX_PROPOSALS_PER_USER_HOUR} proposals per user per hour.",
            details=[{"field": "requested_by", "reason": "proposal-rate limit reached"}],
        )

    evaluation = policies_service.evaluate(action_type, incident.severity)
    decision = evaluation.decision
    mode = {
        PolicyDecision.DRY_RUN: ResponseActionMode.DRY_RUN,
        PolicyDecision.AUTOMATIC_SAFE: ResponseActionMode.AUTOMATIC,
        PolicyDecision.APPROVAL_REQUIRED: ResponseActionMode.APPROVAL,
        PolicyDecision.NO_ACTION: ResponseActionMode.DRY_RUN,
    }[decision]
    status = {
        PolicyDecision.DRY_RUN: ResponseStatus.QUEUED,
        PolicyDecision.AUTOMATIC_SAFE: ResponseStatus.QUEUED,
        PolicyDecision.APPROVAL_REQUIRED: ResponseStatus.PENDING_APPROVAL,
        PolicyDecision.NO_ACTION: ResponseStatus.REJECTED,
    }[decision]

    action = ResponseAction(
        incident_id=incident.id,
        action_type=action_type,
        mode=mode,
        policy_id=evaluation.policy.id if evaluation.policy is not None else None,
        policy_version=evaluation.policy.version if evaluation.policy is not None else None,
        policy_decision=decision,
        status=status,
        parameters_json=cleaned,
        policy_rationale_json=evaluation.rationale,
        note=note,
        requested_by=actor.id,
    )
    if decision is PolicyDecision.NO_ACTION:
        action.error_category = ResponseErrorCategory.POLICY_BLOCKED
        action.result_json = {"reason": evaluation.rationale.get("reason")}
    db.session.add(action)
    db.session.flush()
    _publish_change(action)

    audit_service.record(
        "response.proposed",
        entity_type="response_action",
        entity_id=action.id,
        details={
            "incident_id": incident.id,
            "action_type": action_type.value,
            "policy_decision": decision.value,
            "policy_key": evaluation.rationale.get("policy_key"),
            "policy_version": evaluation.rationale.get("policy_version"),
            "mode": mode.value,
            "status": status.value,
        },
        actor_user_id=actor.id,
    )

    if status is ResponseStatus.PENDING_APPROVAL:
        notifications_service.notify_admins(
            kind="response_pending",
            title="Response action awaiting approval",
            message=(
                f"{action_type.value} proposed for incident #{incident.id} "
                f"({incident.severity.value} severity)."
            ),
            entity_type="response_action",
            entity_id=action.id,
        )
    elif status is ResponseStatus.QUEUED:
        execute_action(action)
    else:
        audit_service.record(
            "response.rejected",
            entity_type="response_action",
            entity_id=action.id,
            outcome="denied",
            details={"reason": "policy returned no_action"},
            actor_user_id=actor.id,
        )
    return action


def approve(action: ResponseAction, *, actor: User, note: str | None = None) -> ResponseAction:
    """Approve a pending action after re-checking the live safety interlock."""
    _require_admin(actor)
    if action.status is not ResponseStatus.PENDING_APPROVAL:
        raise _conflict(action, ResponseStatus.APPROVED)
    if settings_service.kill_switch_active():
        audit_service.record(
            "response.approved",
            entity_type="response_action",
            entity_id=action.id,
            outcome="denied",
            details={"reason": "kill_switch"},
            actor_user_id=actor.id,
        )
        raise KillSwitchActive()

    failures = interlock_failures(action, approver=actor)
    if action.mode is ResponseActionMode.APPROVAL and failures:
        audit_service.record(
            "response.approved",
            entity_type="response_action",
            entity_id=action.id,
            outcome="denied",
            details={"reason": "policy_blocked", "failed_conditions": failures},
            actor_user_id=actor.id,
        )
        raise PolicyBlocked(
            "The safety interlock refused this action.",
            details=failures,
        )

    if note is not None:
        if not isinstance(note, str):
            raise _invalid("note", "must be a string")
        note = note.strip() or None
        if note is not None and len(note) > MAX_RESPONSE_NOTE_LENGTH:
            raise _invalid("note", f"must be at most {MAX_RESPONSE_NOTE_LENGTH} characters")

    action.status = ResponseStatus.APPROVED
    action.approved_by = actor.id
    action.approved_at = utcnow()
    action.updated_at = utcnow()
    db.session.flush()
    audit_service.record(
        "response.approved",
        entity_type="response_action",
        entity_id=action.id,
        details={
            "incident_id": action.incident_id,
            "action_type": action.action_type.value,
            "policy_id": action.policy_id,
            "policy_version": action.policy_version,
            "self_approved": action.requested_by == actor.id,
            "note": note,
        },
        actor_user_id=actor.id,
    )

    action.status = ResponseStatus.QUEUED
    db.session.flush()
    execute_action(action)
    return action


def reject(action: ResponseAction, *, actor: User, reason: str) -> ResponseAction:
    """Reject a pending action with a mandatory reason."""
    _require_admin(actor)
    if action.status is not ResponseStatus.PENDING_APPROVAL:
        raise _conflict(action, ResponseStatus.REJECTED)
    if not isinstance(reason, str):
        raise _invalid("reason", "must be a string")
    cleaned = reason.strip()
    if not MIN_REJECTION_REASON_LENGTH <= len(cleaned) <= MAX_REJECTION_REASON_LENGTH:
        raise _invalid(
            "reason",
            "must be between "
            f"{MIN_REJECTION_REASON_LENGTH} and {MAX_REJECTION_REASON_LENGTH} characters",
        )

    action.status = ResponseStatus.REJECTED
    action.error_category = ResponseErrorCategory.POLICY_BLOCKED
    action.result_json = {"reason": cleaned}
    action.updated_at = utcnow()
    action.completed_at = utcnow()
    db.session.flush()
    audit_service.record(
        "response.rejected",
        entity_type="response_action",
        entity_id=action.id,
        details={"reason": cleaned, "incident_id": action.incident_id},
        actor_user_id=actor.id,
    )
    _publish_change(action)
    return action


def cancel(action: ResponseAction, *, actor: User) -> ResponseAction:
    """Cancel a non-terminal action; the requester may cancel their own."""
    if action.status not in CANCELLABLE_STATUSES:
        raise _conflict(action, ResponseStatus.CANCELLED)
    if actor.role not in {UserRole.ADMIN, UserRole.ANALYST}:
        from app.core.errors import Forbidden

        raise Forbidden("Your role cannot cancel response actions.")
    if (
        actor.role is UserRole.ANALYST
        and action.requested_by is not None
        and action.requested_by != actor.id
    ):
        from app.core.errors import Forbidden

        raise Forbidden("An analyst may cancel only their own proposal.")

    action.status = ResponseStatus.CANCELLED
    action.completed_at = utcnow()
    action.updated_at = utcnow()
    db.session.flush()
    audit_service.record(
        "response.cancelled",
        entity_type="response_action",
        entity_id=action.id,
        details={"incident_id": action.incident_id},
        actor_user_id=actor.id,
    )
    _publish_change(action)
    return action


def _apply_app_effect(action: ResponseAction) -> None:
    """Apply the bookkeeping effects that are not host/network changes."""
    if action.action_type is ResponseActionType.ALERT_CREATE:
        parameters = action.parameters_json or {}
        recipients = [action.requested_by] if action.requested_by else []
        if str(parameters.get("severity", "")).lower() in {"high", "critical"}:
            recipients = list(recipients) + notifications_service.active_user_ids()
        notifications_service.notify(
            [user_id for user_id in recipients if user_id is not None],
            kind="system",
            title=str(parameters.get("title", "Incident alert")),
            message=str(parameters.get("message", "")),
            entity_type="incident",
            entity_id=action.incident_id,
        )
    elif action.action_type is ResponseActionType.INCIDENT_MARK:
        from app.services import incidents as incidents_service

        parameters = action.parameters_json or {}
        incident = db.session.get(Incident, action.incident_id)
        if incident is None:
            raise NotFound("The linked incident no longer exists.")
        target_status = IncidentStatus(parameters["status"])
        incidents_service.update_incident(
            incident,
            status=target_status,
            reason=(
                parameters.get("reason")
                if target_status in {IncidentStatus.RESOLVED, IncidentStatus.FALSE_POSITIVE}
                else None
            ),
            actor_id=action.requested_by,
        )
        audit_service.record(
            "incident.updated",
            entity_type="incident",
            entity_id=incident.id,
            details={
                "status": incident.status.value,
                "via": "response_action",
                "response_action_id": action.id,
            },
            actor_user_id=action.requested_by,
        )


def execute_action(action: ResponseAction) -> ResponseAction:
    """Execute one queued action through the dry-run adapter."""
    if action.status not in {ResponseStatus.QUEUED, ResponseStatus.RUNNING}:
        raise _conflict(action, ResponseStatus.RUNNING)
    if settings_service.kill_switch_active() and action.status is ResponseStatus.QUEUED:
        action.status = ResponseStatus.CANCELLED
        action.error_category = ResponseErrorCategory.KILLED
        action.result_json = {"reason": "kill switch active before execution"}
        action.completed_at = utcnow()
        action.updated_at = utcnow()
        db.session.flush()
        audit_service.record(
            "response.cancelled",
            entity_type="response_action",
            entity_id=action.id,
            details={"reason": "kill_switch"},
            actor_user_id=action.requested_by,
        )
        _publish_change(action)
        return action

    action.status = ResponseStatus.RUNNING
    action.started_at = utcnow()
    action.updated_at = utcnow()
    db.session.flush()

    try:
        _apply_app_effect(action)
        result = ADAPTER.execute(action)
    except Exception as exc:  # adapter/result failures are recorded, never hidden
        from app.core.errors import AppError

        reason = exc.message if isinstance(exc, AppError) else "The action could not be applied."
        action.status = ResponseStatus.FAILED
        action.error_category = ResponseErrorCategory.INTERNAL_ERROR
        action.result_json = {"status": "failed", "summary": reason, "system_change": False}
        action.completed_at = utcnow()
        action.updated_at = utcnow()
        db.session.flush()
        audit_service.record(
            "response.failed",
            entity_type="response_action",
            entity_id=action.id,
            outcome="failure",
            details={"reason": reason, "incident_id": action.incident_id},
            actor_user_id=action.approved_by or action.requested_by,
        )
        notifications_service.notify(
            [user_id for user_id in (action.requested_by, action.approved_by) if user_id],
            kind="response_completed",
            title="Response action failed",
            message=f"{action.action_type.value} failed for incident #{action.incident_id}.",
            entity_type="response_action",
            entity_id=action.id,
        )
        _publish_change(action)
        return action

    action.status = ResponseStatus.SUCCEEDED
    action.result_json = result
    action.error_category = None
    action.completed_at = utcnow()
    action.updated_at = utcnow()
    db.session.flush()
    audit_service.record(
        "response.completed",
        entity_type="response_action",
        entity_id=action.id,
        details={
            "incident_id": action.incident_id,
            "action_type": action.action_type.value,
            "simulated": True,
            "system_change": False,
        },
        actor_user_id=action.approved_by or action.requested_by,
    )
    notifications_service.notify(
        [user_id for user_id in (action.requested_by, action.approved_by) if user_id],
        kind="response_completed",
        title="Response action completed (simulated)",
        message=(
            f"{action.action_type.value} for incident #{action.incident_id} completed in "
            "dry-run mode; no system change was made."
        ),
        entity_type="response_action",
        entity_id=action.id,
    )
    _publish_change(action)
    return action


def execute_queued(*, limit: int = 10) -> int:
    """Execute queued actions; used by the in-process worker."""
    rows = list(
        db.session.execute(
            select(ResponseAction)
            .where(ResponseAction.status == ResponseStatus.QUEUED)
            .order_by(ResponseAction.created_at, ResponseAction.id)
            .limit(limit)
        ).scalars()
    )
    for row in rows:
        try:
            execute_action(row)
        except Exception:
            db.session.rollback()
    if rows:
        db.session.commit()
    return len(rows)


def open_action_counts(incident_ids: list[int]) -> dict[int, int]:
    """Return open action counts per incident for list responses."""
    if not incident_ids:
        return {}
    rows = db.session.execute(
        select(ResponseAction.incident_id, func.count(ResponseAction.id))
        .where(
            ResponseAction.incident_id.in_(incident_ids),
            ResponseAction.status.in_(OPEN_STATUSES),
        )
        .group_by(ResponseAction.incident_id)
    ).all()
    return {incident_id: int(count) for incident_id, count in rows}


def list_actions(
    *,
    page: int,
    per_page: int,
    status: ResponseStatus | None = None,
    mode: ResponseActionMode | None = None,
    action_type: ResponseActionType | None = None,
    incident_id: int | None = None,
) -> tuple[list[ResponseAction], int]:
    """Return a filtered page of actions, newest first."""
    statement = select(ResponseAction)
    conditions = []
    if status is not None:
        conditions.append(ResponseAction.status == status)
    if mode is not None:
        conditions.append(ResponseAction.mode == mode)
    if action_type is not None:
        conditions.append(ResponseAction.action_type == action_type)
    if incident_id is not None:
        conditions.append(ResponseAction.incident_id == incident_id)
    if conditions:
        statement = statement.where(*conditions)
    total = db.session.execute(select(func.count()).select_from(statement.subquery())).scalar_one()
    rows = db.session.execute(
        statement.order_by(ResponseAction.created_at.desc(), ResponseAction.id.desc())
        .offset((page - 1) * per_page)
        .limit(per_page)
    ).scalars()
    return list(rows), int(total)


def actions_for_incident(incident_id: int) -> list[ResponseAction]:
    """Return every action linked to an incident, oldest first."""
    return list(
        db.session.execute(
            select(ResponseAction)
            .where(ResponseAction.incident_id == incident_id)
            .order_by(ResponseAction.created_at, ResponseAction.id)
        ).scalars()
    )


def count_created_since(since: datetime) -> int:
    """Return how many actions were created at or after ``since``."""
    return int(
        db.session.execute(
            select(func.count(ResponseAction.id)).where(ResponseAction.created_at >= since)
        ).scalar_one()
    )


def counts_by_status_since(since: datetime) -> dict[str, int]:
    """Return ``{status: count}`` for actions created inside the range.

    Every canonical status is present, including zeros (`docs/06` §4.4.3); the
    JSON contract does not omit keys for empty statuses.
    """
    counts = {member.value: 0 for member in ResponseStatus}
    rows = db.session.execute(
        select(ResponseAction.status, func.count(ResponseAction.id))
        .where(ResponseAction.created_at >= since)
        .group_by(ResponseAction.status)
    ).all()
    for status, count in rows:
        counts[status.value] = int(count)
    return counts


def counts_by_action_type_since(since: datetime) -> dict[str, int]:
    """Return ``{action_type: count}`` for actions created inside the range.

    Types with no rows are omitted, matching the documented example; the values
    sum to the range total.
    """
    rows = db.session.execute(
        select(ResponseAction.action_type, func.count(ResponseAction.id))
        .where(ResponseAction.created_at >= since)
        .group_by(ResponseAction.action_type)
    ).all()
    counted = {action_type.value: int(count) for action_type, count in rows}
    return {
        member.value: counted[member.value]
        for member in ResponseActionType
        if counted.get(member.value)
    }


def counts_by_status() -> dict[str, int]:
    """Return ``{status: count}`` for every canonical status."""
    counts = {member.value: 0 for member in ResponseStatus}
    rows = db.session.execute(
        select(ResponseAction.status, func.count(ResponseAction.id)).group_by(ResponseAction.status)
    ).all()
    for status, count in rows:
        counts[status.value] = int(count)
    return counts


def serialise(action: ResponseAction, *, users: dict[int, User] | None = None) -> dict[str, Any]:
    """Return one action with its policy rationale and timestamps."""
    from app.domain.schemas import iso_utc

    people = users or {}

    def person(user_id: int | None) -> dict[str, Any] | None:
        if user_id is None:
            return None
        user = people.get(user_id)
        if user is None:
            return {"id": user_id, "username": None}
        return {"id": user.id, "username": user.username, "role": user.role.value}

    result = action.result_json or {}
    return {
        "id": action.id,
        "incident_id": action.incident_id,
        "action_type": action.action_type.value,
        "mode": action.mode.value,
        "policy_id": action.policy_id,
        "policy_version": action.policy_version,
        "policy_decision": action.policy_decision.value,
        "policy_rationale": action.policy_rationale_json,
        "status": action.status.value,
        "parameters": action.parameters_json or {},
        "note": action.note,
        "requested_by": person(action.requested_by),
        "approved_by": person(action.approved_by),
        "approved_at": iso_utc(action.approved_at),
        "started_at": iso_utc(action.started_at),
        "completed_at": iso_utc(action.completed_at),
        "result": result or None,
        "error_category": action.error_category.value if action.error_category else None,
        "created_at": iso_utc(action.created_at),
        "updated_at": iso_utc(action.updated_at),
    }


def users_for(actions: list[ResponseAction]) -> dict[int, User]:
    """Load the users referenced by ``actions`` for serialisation."""
    ids = {
        user_id
        for action in actions
        for user_id in (action.requested_by, action.approved_by)
        if user_id is not None
    }
    if not ids:
        return {}
    rows = db.session.execute(select(User).where(User.id.in_(ids))).scalars()
    return {user.id: user for user in rows}


__all__ = [
    "ALLOWED_TRANSITIONS",
    "CANCELLABLE_STATUSES",
    "OPEN_STATUSES",
    "actions_for_incident",
    "approve",
    "cancel",
    "counts_by_status",
    "execute_action",
    "execute_queued",
    "get_action",
    "interlock_failures",
    "is_protected_target",
    "list_actions",
    "open_action_counts",
    "propose",
    "reject",
    "require_incident",
    "serialise",
    "target_of",
    "users_for",
    "validate_parameters",
]
