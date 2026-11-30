"""Request validation and response serialisation (`docs/04` §2).

Validation raises `ValidationError`, which the API layer renders as the
standard envelope from `docs/06` §1.5. Serialisers never include a password
hash or any other secret.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Any

from app.core.errors import ValidationError
from app.core.limits import DEFAULT_PER_PAGE, MAX_PER_PAGE

USERNAME_MAX_LENGTH = 64


def iso_utc(value: datetime | None) -> str | None:
    """Render ``value`` as ISO-8601 UTC with a trailing ``Z`` (`docs/06` §1)."""
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def serialize_user(user: Any) -> dict[str, Any]:
    """Return the public representation of ``user`` (no password material)."""
    return {
        "id": user.id,
        "username": user.username,
        "role": user.role.value,
        "is_active": user.is_active,
        "last_login_at": iso_utc(user.last_login_at),
    }


def validate_login_payload(payload: Any) -> tuple[str, str, bool]:
    """Validate a login body and return ``(username, password, remember)``."""
    if not isinstance(payload, Mapping):
        raise ValidationError(
            details=[{"field": "body", "reason": "must be a JSON object"}],
        )

    errors: list[dict[str, str]] = []

    username = payload.get("username")
    password = payload.get("password")
    remember = payload.get("remember", False)

    if not isinstance(username, str) or not username.strip():
        errors.append({"field": "username", "reason": "is required"})
    elif len(username.strip()) > USERNAME_MAX_LENGTH:
        errors.append(
            {"field": "username", "reason": f"must be at most {USERNAME_MAX_LENGTH} characters"}
        )

    if not isinstance(password, str) or not password:
        errors.append({"field": "password", "reason": "is required"})

    if not isinstance(remember, bool):
        errors.append({"field": "remember", "reason": "must be a boolean"})

    if errors:
        raise ValidationError(details=errors)

    return username.strip(), password, remember


def parse_pagination(args: Mapping[str, str]) -> tuple[int, int]:
    """Validate ``page``/``per_page`` (`docs/06` §1.3, §12)."""
    errors: list[dict[str, str]] = []
    page = 1
    per_page = DEFAULT_PER_PAGE

    raw_page = args.get("page")
    if raw_page is not None:
        try:
            page = int(raw_page)
        except (TypeError, ValueError):
            errors.append({"field": "page", "reason": "must be an integer"})
            page = 1
        else:
            if page < 1:
                errors.append({"field": "page", "reason": "must be at least 1"})
                page = 1

    raw_per_page = args.get("per_page")
    if raw_per_page is not None:
        try:
            per_page = int(raw_per_page)
        except (TypeError, ValueError):
            errors.append({"field": "per_page", "reason": "must be an integer"})
            per_page = DEFAULT_PER_PAGE
        else:
            if not 1 <= per_page <= MAX_PER_PAGE:
                errors.append(
                    {"field": "per_page", "reason": f"must be between 1 and {MAX_PER_PAGE}"}
                )
                per_page = DEFAULT_PER_PAGE

    if errors:
        raise ValidationError(details=errors)
    return page, per_page


def reject_unknown_params(args: Mapping[str, str], allowed: frozenset[str]) -> None:
    """Reject unknown query parameters instead of ignoring them (`docs/06` §1.4)."""
    unknown = [key for key in args if key not in allowed]
    if unknown:
        raise ValidationError(
            details=[
                {"field": key, "reason": "is not a supported query parameter"} for key in unknown
            ]
        )


#: Range vocabulary shared by the dashboard summary and the analytics endpoints
#: (`docs/06` §4.1, §4.4). Keys are the only accepted ``range`` values.
RANGE_OPTIONS: dict[str, timedelta] = {
    "1h": timedelta(hours=1),
    "24h": timedelta(hours=24),
    "7d": timedelta(days=7),
    "30d": timedelta(days=30),
}

#: Bucket vocabulary for time series (`docs/06` §4.2, §4.4.2).
BUCKET_OPTIONS: dict[str, timedelta] = {
    "hour": timedelta(hours=1),
    "day": timedelta(days=1),
}

#: `docs/06` §4.2 keeps a trend series under this many points.
MAX_TREND_POINTS = 200


def parse_range_param(value: str | None, *, default: str = "24h") -> tuple[str, datetime]:
    """Validate a ``range`` query value and return ``(range, since)`` in UTC.

    ``since`` is ``now - range``; the window is inclusive of both ends so the
    endpoints, the dashboard summary and the trend series share one definition
    (`docs/06` §4.1, §4.4).
    """
    selected = value or default
    if selected not in RANGE_OPTIONS:
        allowed = ", ".join(RANGE_OPTIONS)
        raise ValidationError(details=[{"field": "range", "reason": f"must be one of: {allowed}"}])
    return selected, datetime.now(UTC) - RANGE_OPTIONS[selected]


def parse_bucket_param(
    value: str | None,
    *,
    default: str,
    allowed: Mapping[str, timedelta] = BUCKET_OPTIONS,
) -> tuple[str, timedelta]:
    """Validate a ``bucket`` query value against the endpoint's vocabulary."""
    selected = value or default
    if selected not in allowed:
        options = ", ".join(allowed)
        raise ValidationError(details=[{"field": "bucket", "reason": f"must be one of: {options}"}])
    return selected, allowed[selected]


def parse_boolean_param(value: str | None, name: str) -> bool | None:
    """Parse ``true``/``false`` query values; anything else is a 422."""
    if value is None:
        return None
    lowered = value.strip().lower()
    if lowered in {"true", "1"}:
        return True
    if lowered in {"false", "0"}:
        return False
    raise ValidationError(details=[{"field": name, "reason": "must be true or false"}])


def parse_integer_param(value: str | None, name: str) -> int | None:
    """Parse an integer query value; anything else is a 422."""
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise ValidationError(details=[{"field": name, "reason": "must be an integer"}]) from exc


def parse_datetime_param(value: str | None, name: str) -> datetime | None:
    """Parse an ISO-8601 query value into UTC; anything else is a 422."""
    if value is None:
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = f"{text[:-1]}+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValidationError(
            details=[{"field": name, "reason": "must be an ISO-8601 timestamp"}]
        ) from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def paginated(items: list[Any], page: int, per_page: int, total: int) -> dict[str, Any]:
    """Wrap a page of serialized rows in the documented envelope (`docs/06` §1.3)."""
    pages = (total + per_page - 1) // per_page if per_page else 0
    return {
        "data": items,
        "pagination": {"page": page, "per_page": per_page, "total": total, "pages": pages},
    }


def serialize_source(
    source: Any,
    event_count: int = 0,
    *,
    health: str | None = None,
    health_reason: str | None = None,
) -> dict[str, Any]:
    """Return a source with its token *prefix* only — never the token or hash.

    ``health`` and ``health_reason`` are derived by the caller at read time
    (`docs/06` §4.3, `docs/18` ADR-039) and are omitted when not supplied, so a
    serializer cannot silently claim a stored health value.
    """
    payload: dict[str, Any] = {
        "id": source.id,
        "name": source.name,
        "source_type": source.source_type.value,
        "mode": source.mode.value,
        "status": source.status.value,
        "last_seen_at": iso_utc(source.last_seen_at),
        "event_count": event_count,
        "token_prefix": source.token_prefix,
        "token_created_at": iso_utc(source.token_created_at),
        "token_last_used_at": iso_utc(source.token_last_used_at),
        "token_revoked_at": iso_utc(source.token_revoked_at),
        "has_token": source.has_token,
        "configuration": source.configuration_json or {},
    }
    if health is not None:
        payload["health"] = health
        payload["health_reason"] = health_reason
    return payload


def serialize_event(event: Any, *, include_attributes: bool) -> dict[str, Any]:
    """Return event metadata; attributes only for roles allowed to see them."""
    payload: dict[str, Any] = {
        "id": event.id,
        "source_id": event.source_id,
        "external_event_id": event.external_event_id,
        "event_type": event.event_type.value,
        "occurred_at": iso_utc(event.occurred_at),
        "received_at": iso_utc(event.received_at),
        "host_name": event.host_name,
        "source_ip": event.source_ip,
        "destination_ip": event.destination_ip,
        "username": event.username,
        "process_name": event.process_name,
        "severity_hint": event.severity_hint.value if event.severity_hint else None,
        "is_synthetic": event.is_synthetic,
        "has_raw_payload": bool(event.raw_payload_json),
        "raw_payload_truncated": event.raw_payload_truncated,
    }
    if include_attributes:
        attributes = (event.normalized_payload_json or {}).get("attributes", {})
        payload["attributes"] = attributes
    return payload


def serialize_event_detail(
    event: Any, *, include_attributes: bool, include_raw_payload: bool
) -> dict[str, Any]:
    """Return one event, adding the raw payload only for administrators."""
    payload = serialize_event(event, include_attributes=include_attributes)
    if include_raw_payload:
        payload["raw_payload_json"] = event.raw_payload_json
    else:
        payload["raw_payload_available"] = bool(event.raw_payload_json)
    return payload


def parse_enum_param(value: str | None, enum_class: Any, name: str) -> Any | None:
    """Parse an enum query value; unknown values are a 422 (`docs/06` §1.4)."""
    if value is None:
        return None
    try:
        return enum_class(value)
    except ValueError as exc:
        allowed = ", ".join(member.value for member in enum_class)
        raise ValidationError(
            details=[{"field": name, "reason": f"must be one of: {allowed}"}]
        ) from exc


def serialize_rule(rule: Any) -> dict[str, Any]:
    """Return a detection rule with its editable configuration (`docs/06` §9)."""
    return {
        "id": rule.id,
        "rule_key": rule.rule_key,
        "name": rule.name,
        "description": rule.description,
        "version": rule.version,
        "enabled": rule.enabled,
        "default_severity": rule.default_severity.value,
        "category": rule.category.value,
        "configuration": rule.configuration_json or {},
        "updated_at": iso_utc(rule.updated_at),
    }


def serialize_detection(
    detection: Any,
    *,
    rule: Any | None = None,
    event_ids: list[int] | None = None,
) -> dict[str, Any]:
    """Return a detection with its explanation (`docs/07` §3)."""
    payload: dict[str, Any] = {
        "id": detection.id,
        "rule_id": detection.rule_id,
        "rule_version": detection.rule_version,
        "severity": detection.severity.value,
        "confidence": detection.confidence,
        "reason": detection.reason,
        "event_id": detection.event_id,
        "evidence": detection.evidence_json or {},
        "created_at": iso_utc(detection.created_at),
    }
    if rule is not None:
        payload["rule"] = {
            "id": rule.id,
            "rule_key": rule.rule_key,
            "name": rule.name,
            "version": rule.version,
        }
    if event_ids is not None:
        payload["event_ids"] = event_ids
    return payload


def serialize_incident(
    incident: Any,
    *,
    event_count: int = 0,
    detection_count: int = 0,
    assignee: Any | None = None,
) -> dict[str, Any]:
    """Return an incident row for collection responses (`docs/06` §7)."""
    return {
        "id": incident.id,
        "title": incident.title,
        "category": incident.category.value,
        "severity": incident.severity.value,
        "status": incident.status.value,
        "confidence": incident.confidence,
        "first_seen_at": iso_utc(incident.first_seen_at),
        "last_seen_at": iso_utc(incident.last_seen_at),
        "created_at": iso_utc(incident.created_at),
        "closed_at": iso_utc(incident.closed_at),
        "assigned_to": (
            {"id": assignee.id, "username": assignee.username} if assignee is not None else None
        ),
        "event_count": event_count,
        "detection_count": detection_count,
    }


def serialize_incident_export(
    incident: Any, *, assignee_username: str | None = None
) -> dict[str, Any]:
    """Return one incident row for an export (`docs/06` §11).

    Only the collection's public columns are exported. ``closure_reason`` is
    free text an analyst wrote about a specific incident, so it stays out of
    bulk files just as it stays out of the false-positive metric.
    """
    return {
        "id": incident.id,
        "incident_key": incident.incident_key,
        "title": incident.title,
        "category": incident.category.value,
        "severity": incident.severity.value,
        "status": incident.status.value,
        "confidence": incident.confidence,
        "summary": incident.summary,
        "first_seen_at": iso_utc(incident.first_seen_at),
        "last_seen_at": iso_utc(incident.last_seen_at),
        "created_at": iso_utc(incident.created_at),
        "closed_at": iso_utc(incident.closed_at),
        "assigned_to": assignee_username,
    }


def serialize_event_export(event: Any) -> dict[str, Any]:
    """Return one event row for an export: metadata only (`docs/09` §2.1).

    Sanitized attributes are omitted so a downloaded file cannot spread
    telemetry detail further than the viewer's own screen, and the raw payload
    is never included for any role.
    """
    return {
        "id": event.id,
        "source_id": event.source_id,
        "external_event_id": event.external_event_id,
        "event_type": event.event_type.value,
        "occurred_at": iso_utc(event.occurred_at),
        "received_at": iso_utc(event.received_at),
        "host_name": event.host_name,
        "source_ip": event.source_ip,
        "destination_ip": event.destination_ip,
        "username": event.username,
        "process_name": event.process_name,
        "severity_hint": event.severity_hint.value if event.severity_hint else None,
        "is_synthetic": event.is_synthetic,
    }


def serialize_incident_detail(
    incident: Any,
    *,
    detections: list[Any],
    event_links: list[Any],
    rules_by_id: Mapping[int, Any],
    assignee: Any | None = None,
    include_attributes: bool = False,
) -> dict[str, Any]:
    """Return an incident with explanation, evidence, and related events."""
    detection_items = []
    for detection in detections:
        detection_items.append(
            serialize_detection(
                detection,
                rule=rules_by_id.get(detection.rule_id),
                event_ids=[link.event_id for link in detection.event_links],
            )
        )

    events = [
        {
            **serialize_event(event, include_attributes=include_attributes),
            "linked_at": iso_utc(link.linked_at),
            "detection_id": link.detection_id,
        }
        for link, event in event_links
    ]

    return {
        **serialize_incident(
            incident,
            event_count=len(event_links),
            detection_count=len(detections),
            assignee=assignee,
        ),
        "incident_key": incident.incident_key,
        "summary": incident.summary,
        "closure_reason": incident.closure_reason,
        "detections": detection_items,
        "events": events,
    }
