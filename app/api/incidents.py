"""Incidents API and page (`docs/06` §7, `docs/13` §3, `docs/18` ADR-026).

Collection, detail, timeline, and the lifecycle ``PATCH``. Analysts and admins
may change status, assignment, and summary; viewers read. Closing as
``resolved`` or ``false_positive`` requires a 3-500 character reason, which is
stored in ``incidents.closure_reason``. Invalid transitions are a 409 with the
current and requested status.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from flask import Blueprint, current_app, jsonify, render_template, request

from app.core.errors import NotFound, ValidationError
from app.core.security import get_current_user, login_required, role_required
from app.domain.enums import IncidentCategory, IncidentStatus, Severity, UserRole
from app.domain.schemas import (
    paginated,
    parse_datetime_param,
    parse_enum_param,
    parse_integer_param,
    parse_pagination,
    reject_unknown_params,
    serialize_incident,
    serialize_incident_detail,
)
from app.extensions import db
from app.models.incident import Incident
from app.repositories import incidents as incidents_repository
from app.repositories import rules as rules_repository
from app.services import audit as audit_service
from app.services import incidents as incidents_service

api_bp = Blueprint("incidents_api", __name__)
pages_bp = Blueprint("pages_incidents", __name__)

LIST_PARAMS = frozenset(
    {
        "severity",
        "status",
        "category",
        "assigned_to",
        "from",
        "to",
        "q",
        "sort",
        "page",
        "per_page",
    }
)
UPDATE_FIELDS = frozenset({"status", "assigned_to", "summary", "reason"})
SEARCH_MAX_LENGTH = 200


def _sort_value(args: Mapping[str, str]) -> str:
    sort = args.get("sort", "-last_seen_at")
    field_name = sort[1:] if sort.startswith("-") else sort
    if field_name not in incidents_repository.SORTABLE_FIELDS:
        raise ValidationError(
            details=[
                {
                    "field": "sort",
                    "reason": (
                        "must be one of: " + ", ".join(sorted(incidents_repository.SORTABLE_FIELDS))
                    ),
                }
            ]
        )
    return sort


def _detail_payload(incident: Incident) -> dict[str, Any]:
    user = get_current_user()
    # Analysts and admins see sanitized attributes for evidence; viewers and
    # everyone else see metadata only, and no role receives the raw payload.
    include_attributes = user is not None and user.role is not UserRole.VIEWER
    detections = incidents_repository.detections_for_incident(incident.id)
    event_links = incidents_repository.events_for_incident(incident.id)
    rules_by_id = {
        rule.id: rule
        for rule in (rules_repository.get_rule(detection.rule_id) for detection in detections)
        if rule is not None
    }
    assignee = (
        incidents_repository.users_by_ids([incident.assigned_to]).get(incident.assigned_to)
        if incident.assigned_to is not None
        else None
    )
    return serialize_incident_detail(
        incident,
        detections=detections,
        event_links=event_links,
        rules_by_id=rules_by_id,
        assignee=assignee,
        include_attributes=include_attributes,
    )


def parse_list_filters(args: Mapping[str, str]) -> dict[str, Any]:
    """Validate the documented incident filters (`docs/06` §7.2).

    Shared with `app/api/exports.py` so an export applies exactly the filters
    the incident queue applies, including the 422 for an invalid value.
    """
    severity = parse_enum_param(args.get("severity"), Severity, "severity")
    status = parse_enum_param(args.get("status"), IncidentStatus, "status")
    category = parse_enum_param(args.get("category"), IncidentCategory, "category")
    assigned_to = parse_integer_param(args.get("assigned_to"), "assigned_to")
    seen_from = parse_datetime_param(args.get("from"), "from")
    seen_to = parse_datetime_param(args.get("to"), "to")

    query = args.get("q")
    if query is not None:
        query = query.strip()
        if len(query) > SEARCH_MAX_LENGTH:
            raise ValidationError(
                details=[
                    {"field": "q", "reason": f"must be at most {SEARCH_MAX_LENGTH} characters"}
                ]
            )
        query = query or None

    return {
        "severity": severity,
        "status": status,
        "category": category,
        "assigned_to": assigned_to,
        "seen_from": seen_from,
        "seen_to": seen_to,
        "query": query,
        "sort": _sort_value(args),
    }


@api_bp.get("/incidents")
@login_required
def list_incidents():
    """Paginated incident queue with the documented filters."""
    reject_unknown_params(request.args, LIST_PARAMS)
    page, per_page = parse_pagination(request.args)

    rows, total = incidents_repository.list_incidents(
        page=page,
        per_page=per_page,
        **parse_list_filters(request.args),
    )

    event_counts, detection_counts = incidents_repository.link_counts(
        [incident.id for incident in rows]
    )
    assignees = incidents_repository.users_by_ids(
        [incident.assigned_to for incident in rows if incident.assigned_to is not None]
    )
    items = [
        serialize_incident(
            incident,
            event_count=event_counts.get(incident.id, 0),
            detection_count=detection_counts.get(incident.id, 0),
            assignee=assignees.get(incident.assigned_to) if incident.assigned_to else None,
        )
        for incident in rows
    ]
    return jsonify(paginated(items, page, per_page, total))


@api_bp.get("/incidents/<int:incident_id>")
@login_required
def get_incident(incident_id: int):
    """Incident detail: summary, why detected, evidence, related events."""
    incident = incidents_repository.get_incident(incident_id)
    if incident is None:
        raise NotFound("No incident with that id exists.")
    return jsonify({"incident": _detail_payload(incident)})


@api_bp.get("/incidents/<int:incident_id>/timeline")
@login_required
def get_incident_timeline(incident_id: int):
    """Ordered events, detections, and lifecycle entries (`docs/06` §7)."""
    incident = incidents_repository.get_incident(incident_id)
    if incident is None:
        raise NotFound("No incident with that id exists.")

    from app.services import responses as responses_service

    detections = incidents_repository.detections_for_incident(incident.id)
    event_links = incidents_repository.events_for_incident(incident.id)
    entries = incidents_service.build_timeline(
        incident,
        detections,
        event_links,
        audit_entries=audit_service.entries_for_entity("incident", incident.id),
        actions=responses_service.actions_for_incident(incident.id),
    )
    return jsonify({"incident_id": incident.id, "data": entries})


def _update_body() -> dict[str, Any]:
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        raise ValidationError(details=[{"field": "body", "reason": "must be a JSON object"}])

    unknown = sorted(set(body) - UPDATE_FIELDS)
    if unknown:
        raise ValidationError(
            details=[
                {"field": name, "reason": "is not an editable incident field"} for name in unknown
            ]
        )
    if not body:
        raise ValidationError(
            details=[{"field": "body", "reason": "must include at least one editable field"}]
        )

    if "status" in body and not isinstance(body["status"], str):
        raise ValidationError(details=[{"field": "status", "reason": "must be a string"}])

    if "summary" in body and not isinstance(body["summary"], str):
        raise ValidationError(details=[{"field": "summary", "reason": "must be a string"}])

    if "reason" in body and not isinstance(body["reason"], str):
        raise ValidationError(details=[{"field": "reason", "reason": "must be a string"}])

    if "assigned_to" in body:
        value = body["assigned_to"]
        if value is not None and (isinstance(value, bool) or not isinstance(value, int)):
            raise ValidationError(
                details=[{"field": "assigned_to", "reason": "must be an integer or null"}]
            )

    status = (
        parse_enum_param(body["status"], IncidentStatus, "status") if "status" in body else None
    )
    return {
        "status": status,
        "assigned_to": body.get("assigned_to", incidents_service.UNSET),
        "summary": body.get("summary"),
        "reason": body.get("reason"),
    }


@api_bp.patch("/incidents/<int:incident_id>")
@role_required(UserRole.ADMIN, UserRole.ANALYST)
def update_incident(incident_id: int):
    """Change status/assignment/summary with validated transitions."""
    incident = incidents_repository.get_incident(incident_id)
    if incident is None:
        raise NotFound("No incident with that id exists.")

    changes = _update_body()
    user = get_current_user()
    previous_status = incident.status
    previous_assignee = incident.assigned_to
    incidents_service.update_incident(
        incident,
        status=changes["status"],
        assigned_to=changes["assigned_to"],
        summary=changes["summary"],
        reason=changes["reason"],
        actor_id=user.id if user is not None else None,
    )
    closing = (
        incident.status in incidents_service.CLOSING_STATUSES
        and previous_status is not incident.status
    )
    action = "incident.closed" if closing else "incident.updated"
    audit_service.record(
        action,
        entity_type="incident",
        entity_id=incident.id,
        details={
            "previous_status": previous_status.value,
            "status": incident.status.value,
            "previous_assigned_to": previous_assignee,
            "assigned_to": incident.assigned_to,
            "closure_reason": incident.closure_reason,
        },
        actor_user_id=user.id if user is not None else None,
    )
    db.session.commit()

    current_app.logger.info(
        action,
        extra={
            "action": action,
            "outcome": "success",
            "incident_id": incident.id,
            "status": incident.status.value,
            "actor_user_id": user.id if user is not None else None,
        },
    )
    return jsonify({"incident": _detail_payload(incident)})


@pages_bp.get("/incidents")
@login_required
def incidents_page():
    user = get_current_user()
    return render_template(
        "incidents.html",
        severities=[member.value for member in Severity],
        statuses=[member.value for member in IncidentStatus],
        categories=[member.value for member in IncidentCategory],
        can_update=user is not None and user.role in {UserRole.ADMIN, UserRole.ANALYST},
    )
