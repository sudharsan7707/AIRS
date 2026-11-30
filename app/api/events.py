"""Events API (`docs/06` §5) and the Live Monitoring page (`docs/13` §2).

Ingestion accepts either a collector bearer token or a signed-in session.
Bearer requests carry no ambient credentials and are CSRF-exempt; a
cookie-authenticated ingest validates the CSRF token explicitly, so the
exemption cannot be abused by a browser request (`docs/06` §1.2).

Roles (`docs/09` §2.1): every role reads event metadata, analysts and admins
see sanitized attributes, and only admins receive the raw payload.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from flask import Blueprint, current_app, jsonify, render_template, request
from flask_wtf.csrf import ValidationError as CsrfValidationError
from flask_wtf.csrf import validate_csrf

from app.core.errors import (
    AuthenticationRequired,
    CsrfError,
    InvalidCredentials,
    NotFound,
    SourceDisabled,
    UnsupportedMediaType,
    ValidationError,
)
from app.core.limits import MAX_EVENT_BYTES
from app.core.security import (
    get_current_user,
    hash_source_token,
    login_required,
    rate_limit_key,
    source_tokens_match,
)
from app.domain.enums import EventType, UserRole
from app.domain.schemas import (
    paginated,
    parse_boolean_param,
    parse_datetime_param,
    parse_integer_param,
    parse_pagination,
    reject_unknown_params,
    serialize_event,
    serialize_event_detail,
)
from app.extensions import csrf, db, limiter
from app.models.source import DataSource
from app.repositories import events as events_repository
from app.repositories import sources as sources_repository
from app.services.ingestion import ingest_event

api_bp = Blueprint("events_api", __name__)
pages_bp = Blueprint("pages_events", __name__)

LIST_PARAMS = frozenset(
    {"source_id", "event_type", "is_synthetic", "from", "to", "sort", "page", "per_page"}
)
DEFAULT_SORT = "-received_at"


def _bearer_token() -> str | None:
    """Return the collector token, or ``None`` when the request uses a session."""
    header = request.headers.get("Authorization", "")
    if not header:
        return None
    scheme, _, value = header.partition(" ")
    if scheme.lower() != "bearer" or not value.strip():
        raise InvalidCredentials("The source token is missing or invalid.")
    return value.strip()


def _resolve_bearer_source(token: str) -> DataSource:
    """Resolve a collector token to its source, refusing revoked credentials."""
    secret = current_app.config["SECRET_KEY"]
    candidate_hash = hash_source_token(token, secret)
    source = sources_repository.get_source_by_token_hash(candidate_hash)
    if source is None or source.token_revoked_at is not None or not source.token_hash:
        raise InvalidCredentials("The source token is missing or invalid.")
    if not source_tokens_match(source.token_hash, token, secret):
        raise InvalidCredentials("The source token is missing or invalid.")
    return source


def _resolve_session_source() -> DataSource:
    """Resolve the source named in the payload for a signed-in ingest request."""
    user = get_current_user()
    if user is None:
        raise AuthenticationRequired()
    try:
        validate_csrf(request.headers.get("X-CSRF-Token"))
    except CsrfValidationError as exc:
        raise CsrfError() from exc

    payload = request.get_json(silent=True)
    name = payload.get("source") if isinstance(payload, dict) else None
    if not isinstance(name, str) or not name.strip():
        raise ValidationError(
            details=[
                {
                    "field": "source",
                    "reason": "is required when the request is authenticated by session",
                }
            ]
        )
    source = sources_repository.get_source_by_name(name.strip())
    if source is None:
        raise ValidationError(
            details=[{"field": "source", "reason": "must name a registered source"}]
        )
    return source


def _ingest_rate_key() -> str:
    """Throttle ingestion per collector token (`docs/06` §1.7)."""
    token = _bearer_token() if request.headers.get("Authorization") else None
    if token:
        secret = current_app.config["SECRET_KEY"]
        return f"token:{hash_source_token(token, secret)[:16]}"
    return rate_limit_key()


def _ingest_limit() -> str:
    return current_app.config.get("INGEST_RATE_LIMIT", "600 per minute")


def parse_list_filters(args: Mapping[str, str]) -> dict[str, Any]:
    """Validate the documented event filters (`docs/06` §5.1).

    Shared with `app/api/exports.py` so an export applies exactly the filters
    the event list applies, including the 422 for an invalid value.
    """
    source_id = parse_integer_param(args.get("source_id"), "source_id")
    is_synthetic = parse_boolean_param(args.get("is_synthetic"), "is_synthetic")
    occurred_from = parse_datetime_param(args.get("from"), "from")
    occurred_to = parse_datetime_param(args.get("to"), "to")

    event_type = None
    raw_event_type = args.get("event_type")
    if raw_event_type is not None:
        try:
            event_type = EventType(raw_event_type)
        except ValueError as exc:
            allowed = ", ".join(member.value for member in EventType)
            raise ValidationError(
                details=[{"field": "event_type", "reason": f"must be one of: {allowed}"}]
            ) from exc

    sort = args.get("sort", DEFAULT_SORT)
    field_name = sort[1:] if sort.startswith("-") else sort
    if field_name not in events_repository.SORTABLE_FIELDS:
        raise ValidationError(
            details=[
                {
                    "field": "sort",
                    "reason": (
                        "must be one of: " + ", ".join(sorted(events_repository.SORTABLE_FIELDS))
                    ),
                }
            ]
        )

    return {
        "source_id": source_id,
        "event_type": event_type,
        "is_synthetic": is_synthetic,
        "occurred_from": occurred_from,
        "occurred_to": occurred_to,
        "sort": sort,
    }


@api_bp.get("/events")
@login_required
def list_events():
    """Paginated event list with the documented filters (`docs/06` §5.1)."""
    reject_unknown_params(request.args, LIST_PARAMS)
    page, per_page = parse_pagination(request.args)

    rows, total = events_repository.list_events(
        page=page,
        per_page=per_page,
        **parse_list_filters(request.args),
    )

    user = get_current_user()
    include_attributes = user is not None and user.role is not UserRole.VIEWER
    items = [serialize_event(row, include_attributes=include_attributes) for row in rows]
    return jsonify(paginated(items, page, per_page, total))


@api_bp.get("/events/<int:event_id>")
@login_required
def get_event(event_id: int):
    """One event; the raw payload is returned to administrators only."""
    event = events_repository.get_event(event_id)
    if event is None:
        raise NotFound("No event with that id exists.")

    user = get_current_user()
    is_admin = user is not None and user.role is UserRole.ADMIN
    include_attributes = user is not None and user.role is not UserRole.VIEWER
    return jsonify(
        {
            "event": serialize_event_detail(
                event,
                include_attributes=include_attributes,
                include_raw_payload=is_admin,
            )
        }
    )


@api_bp.post("/events/ingest")
@csrf.exempt
@limiter.limit(_ingest_limit, key_func=_ingest_rate_key)
def ingest():
    """Accept one collector event (`docs/06` §5.3)."""
    if not request.is_json:
        raise UnsupportedMediaType()

    event_size = len(request.get_data(cache=True))
    max_event_bytes = int(current_app.config.get("MAX_EVENT_BYTES", MAX_EVENT_BYTES))
    if event_size > max_event_bytes:
        raise ValidationError(
            details=[
                {
                    "field": "body",
                    "reason": f"must be at most {max_event_bytes} bytes",
                }
            ]
        )

    token = _bearer_token()
    source = _resolve_bearer_source(token) if token is not None else _resolve_session_source()

    if not source.is_accepting_events:
        raise SourceDisabled()

    result = ingest_event(source, request.get_json(silent=True))
    if token is not None:
        # `ingest_event` committed already, so the token's last use is recorded
        # in its own short transaction.
        source.token_last_used_at = source.last_seen_at
        db.session.commit()

    body = {
        "event_id": result.event_id,
        "status": result.status,
        # Detections are created inside the ingestion transaction (Milestone 4).
        "detections_created": result.detections_created,
    }
    if not result.created:
        current_app.logger.info(
            "duplicate event ignored: source_id=%s event_id=%s", source.id, result.event_id
        )
        return jsonify(body), 200
    return jsonify(body), 201


@pages_bp.get("/monitoring")
@login_required
def monitoring():
    return render_template("monitoring.html", event_types=[member.value for member in EventType])
