"""Detections and rules API (`docs/07` §3, `docs/06` §7 and §9).

Every role may read detections and rules; the detection evidence is already the
sanitized, explainable view and never includes raw event payloads. Only an
administrator may edit a rule, and any effective change increments its version,
which future detections record.
"""

from __future__ import annotations

from typing import Any

from flask import Blueprint, jsonify, request

from app.core.errors import NotFound, ValidationError
from app.core.security import get_current_user, login_required, role_required
from app.domain.enums import Severity, UserRole
from app.domain.schemas import (
    paginated,
    parse_datetime_param,
    parse_enum_param,
    parse_integer_param,
    parse_pagination,
    reject_unknown_params,
    serialize_detection,
    serialize_event,
    serialize_rule,
)
from app.extensions import db
from app.models.detection import DetectionRule
from app.repositories import detections as detections_repository
from app.repositories import rules as rules_repository
from app.services import audit as audit_service
from app.services.rules.schema import validate_rule_configuration

api_bp = Blueprint("detections_api", __name__)

LIST_PARAMS = frozenset(
    {"rule_id", "severity", "event_id", "from", "to", "sort", "page", "per_page"}
)
RULE_UPDATE_FIELDS = frozenset({"enabled", "configuration_json", "default_severity"})


def _sort_value() -> str:
    sort = request.args.get("sort", "-created_at")
    field_name = sort[1:] if sort.startswith("-") else sort
    if field_name not in detections_repository.SORTABLE_FIELDS:
        raise ValidationError(
            details=[
                {
                    "field": "sort",
                    "reason": (
                        "must be one of: "
                        + ", ".join(sorted(detections_repository.SORTABLE_FIELDS))
                    ),
                }
            ]
        )
    return sort


@api_bp.get("/detections")
@login_required
def list_detections():
    """Paginated detections with their rule, severity, and explanation."""
    reject_unknown_params(request.args, LIST_PARAMS)
    page, per_page = parse_pagination(request.args)

    rule_id = parse_integer_param(request.args.get("rule_id"), "rule_id")
    event_id = parse_integer_param(request.args.get("event_id"), "event_id")
    severity = parse_enum_param(request.args.get("severity"), Severity, "severity")
    created_from = parse_datetime_param(request.args.get("from"), "from")
    created_to = parse_datetime_param(request.args.get("to"), "to")

    rows, total = detections_repository.list_detections(
        page=page,
        per_page=per_page,
        rule_id=rule_id,
        severity=severity,
        event_id=event_id,
        created_from=created_from,
        created_to=created_to,
        sort=_sort_value(),
    )

    rules = {rule.id: rule for rule in rules_repository.list_rules()}
    items = [serialize_detection(row, rule=rules.get(row.rule_id)) for row in rows]
    return jsonify(paginated(items, page, per_page, total))


@api_bp.get("/detections/<int:detection_id>")
@login_required
def get_detection(detection_id: int):
    """One detection with its sanitized supporting events."""
    detection = detections_repository.get_detection(detection_id)
    if detection is None:
        raise NotFound("No detection with that id exists.")

    user = get_current_user()
    include_attributes = user is not None and user.role is not UserRole.VIEWER
    events = []
    event_ids = []
    for link, event in detections_repository.events_for_detection(detection.id):
        event_ids.append(event.id)
        events.append(
            {
                **serialize_event(event, include_attributes=include_attributes),
                "role": link.role.value,
            }
        )

    return jsonify(
        {
            "detection": serialize_detection(
                detection,
                rule=rules_repository.get_rule(detection.rule_id),
                event_ids=event_ids,
            ),
            "events": events,
        }
    )


@api_bp.get("/rules")
@login_required
def list_rules():
    """Detection rules with their editable thresholds (`docs/06` §9)."""
    return jsonify({"data": [serialize_rule(rule) for rule in rules_repository.list_rules()]})


def _rule_body(rule: DetectionRule) -> dict[str, Any]:
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        raise ValidationError(details=[{"field": "body", "reason": "must be a JSON object"}])

    unknown = sorted(set(body) - RULE_UPDATE_FIELDS)
    if unknown:
        raise ValidationError(
            details=[{"field": name, "reason": "is not an editable rule field"} for name in unknown]
        )
    if not body:
        raise ValidationError(
            details=[{"field": "body", "reason": "must include at least one editable field"}]
        )

    enabled: bool | None = None
    if "enabled" in body:
        if not isinstance(body["enabled"], bool):
            raise ValidationError(details=[{"field": "enabled", "reason": "must be a boolean"}])
        enabled = body["enabled"]

    configuration: dict[str, Any] | None = None
    if "configuration_json" in body:
        if not isinstance(body["configuration_json"], dict):
            raise ValidationError(
                details=[{"field": "configuration_json", "reason": "must be a JSON object"}]
            )
        configuration = validate_rule_configuration(rule.rule_key, body["configuration_json"])

    severity: Severity | None = None
    if "default_severity" in body:
        severity = parse_enum_param(
            body["default_severity"] if isinstance(body["default_severity"], str) else "",
            Severity,
            "default_severity",
        )

    return {"enabled": enabled, "configuration": configuration, "default_severity": severity}


@api_bp.patch("/rules/<int:rule_id>")
@role_required(UserRole.ADMIN)
def update_rule(rule_id: int):
    """Edit a rule; any effective change increments its version (`docs/06` §9)."""
    rule = rules_repository.get_rule(rule_id)
    if rule is None:
        raise NotFound("No detection rule with that id exists.")

    changes = _rule_body(rule)
    previous = {
        "enabled": rule.enabled,
        "configuration_json": dict(rule.configuration_json or {}),
        "default_severity": rule.default_severity.value,
    }
    rules_repository.update_rule(rule, **changes)
    audit_service.record(
        "rule.updated",
        entity_type="detection_rule",
        entity_id=rule.id,
        details={
            "rule_key": rule.rule_key,
            "previous_version": rule.version - 1 if rule.version > 1 else rule.version,
            "new_version": rule.version,
            "previous": previous,
            "current": {
                "enabled": rule.enabled,
                "configuration_json": rule.configuration_json,
                "default_severity": rule.default_severity.value,
            },
        },
        actor_user_id=get_current_user().id if get_current_user() else None,
    )
    db.session.commit()

    from flask import current_app

    current_app.logger.info(
        "detection rule updated",
        extra={
            "action": "rules.updated",
            "outcome": "success",
            "rule_key": rule.rule_key,
            "rule_version": rule.version,
        },
    )
    return jsonify({"rule": serialize_rule(rule)})
