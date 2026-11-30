"""Export API (`docs/06` §11, `docs/18` ADR-021, ADR-045).

Three read-only downloads: incidents and events for analysts and admins, audit
logs for admins only. Each imports its collection's filter parser instead of
re-declaring the parameters, so an export can never apply a filter the list
does not, and an invalid value produces the same 422.

The 50,000-row cap is checked with a count before any row is read: an export is
complete or refused, never truncated. The body is built before the
``export.generated`` audit row is written, so a failed generation cannot be
recorded as a successful export, and no temporary file is created.
"""

from __future__ import annotations

from flask import Blueprint, Response, current_app, request

from app.api.audit import parse_list_filters as parse_audit_filters
from app.api.events import parse_list_filters as parse_event_filters
from app.api.incidents import parse_list_filters as parse_incident_filters
from app.core.errors import ValidationError
from app.core.security import ANALYST_ROLES, get_current_user, role_required
from app.domain.enums import UserRole
from app.domain.schemas import (
    reject_unknown_params,
    serialize_event_export,
    serialize_incident_export,
)
from app.extensions import db, limiter
from app.repositories import events as events_repository
from app.repositories import incidents as incidents_repository
from app.services import audit as audit_service
from app.services import exports as exports_service

api_bp = Blueprint("exports_api", __name__)

INCIDENT_PARAMS = frozenset(
    {
        "severity",
        "status",
        "category",
        "assigned_to",
        "from",
        "to",
        "q",
        "sort",
        "format",
    }
)
EVENT_PARAMS = frozenset(
    {"source_id", "event_type", "is_synthetic", "from", "to", "sort", "format"}
)
AUDIT_PARAMS = frozenset(
    {
        "actor_user_id",
        "action",
        "entity_type",
        "entity_id",
        "outcome",
        "from",
        "to",
        "format",
    }
)


def _export_limit() -> str:
    """Return the documented export throttle (`docs/06` §1.7)."""
    return current_app.config.get("EXPORT_RATE_LIMIT", "5 per minute")


def _check_capacity(row_count: int) -> None:
    """Refuse an export larger than the cap instead of truncating it."""
    if row_count > exports_service.MAX_EXPORT_ROWS:
        raise ValidationError(
            details=[
                {
                    "field": "rows",
                    "reason": (
                        f"matches {row_count} rows; the maximum export is "
                        f"{exports_service.MAX_EXPORT_ROWS}. Narrow the range or filters."
                    ),
                }
            ]
        )


def _download(document: exports_service.ExportDocument) -> Response:
    """Return the document as an attachment that must not be cached."""
    return Response(
        document.body,
        status=200,
        content_type=document.content_type,
        headers={
            "Content-Disposition": f'attachment; filename="{document.filename}"',
            "Cache-Control": "no-store",
        },
    )


def _record_export(
    *,
    export_type: str,
    export_format: str,
    document: exports_service.ExportDocument,
    filters: dict[str, object],
) -> None:
    """Write the one ``export.generated`` entry for a successful export.

    Only the type, format, row count and applied filters are recorded. The
    rows themselves, payloads and any credential never reach the audit table.
    """
    user = get_current_user()
    audit_service.record(
        "export.generated",
        entity_type="export",
        details={
            "export_type": export_type,
            "format": export_format,
            "row_count": document.row_count,
            "filters": filters,
        },
        actor_user_id=user.id if user is not None else None,
    )
    db.session.commit()


@api_bp.get("/exports/incidents")
@role_required(*ANALYST_ROLES)
@limiter.shared_limit(_export_limit, scope="exports")
def export_incidents():
    """Download incidents as CSV (default) or JSON (`docs/06` §11)."""
    reject_unknown_params(request.args, INCIDENT_PARAMS)
    export_format = exports_service.parse_format(request.args.get("format"))
    filters = parse_incident_filters(request.args)
    sort = filters["sort"]
    query_filters = {name: value for name, value in filters.items() if name != "sort"}

    _check_capacity(incidents_repository.count_filtered(**query_filters))
    rows = [
        serialize_incident_export(incident, assignee_username=username)
        for incident, username in incidents_repository.iter_incidents(sort=sort, **query_filters)
    ]
    document = exports_service.build_document(
        export_type="incidents",
        export_format=export_format,
        columns=exports_service.INCIDENT_COLUMNS,
        rows=rows,
    )
    _record_export(
        export_type="incidents",
        export_format=export_format,
        document=document,
        filters=exports_service.filter_summary(**query_filters),
    )
    return _download(document)


@api_bp.get("/exports/events")
@role_required(*ANALYST_ROLES)
@limiter.shared_limit(_export_limit, scope="exports")
def export_events():
    """Download security events as CSV (default) or JSON (`docs/06` §11)."""
    reject_unknown_params(request.args, EVENT_PARAMS)
    export_format = exports_service.parse_format(request.args.get("format"))
    filters = parse_event_filters(request.args)
    sort = filters.pop("sort")

    _check_capacity(events_repository.count_filtered(**filters))
    rows = [
        serialize_event_export(event)
        for event in events_repository.iter_events(sort=sort, **filters)
    ]
    document = exports_service.build_document(
        export_type="events",
        export_format=export_format,
        columns=exports_service.EVENT_COLUMNS,
        rows=rows,
    )
    _record_export(
        export_type="events",
        export_format=export_format,
        document=document,
        filters=exports_service.filter_summary(**filters),
    )
    return _download(document)


@api_bp.get("/exports/audit-logs")
@role_required(UserRole.ADMIN)
@limiter.shared_limit(_export_limit, scope="exports")
def export_audit_logs():
    """Download the audit trail as CSV (default) or JSON; admin only."""
    reject_unknown_params(request.args, AUDIT_PARAMS)
    export_format = exports_service.parse_format(request.args.get("format"))
    filters = parse_audit_filters(request.args)

    _check_capacity(audit_service.count_audit_logs(**filters))
    entries = list(audit_service.iter_audit_logs(**filters))
    rows = audit_service.export_rows(entries)
    document = exports_service.build_document(
        export_type="audit-logs",
        export_format=export_format,
        columns=exports_service.AUDIT_COLUMNS,
        rows=rows,
    )
    _record_export(
        export_type="audit-logs",
        export_format=export_format,
        document=document,
        filters=exports_service.filter_summary(**filters),
    )
    return _download(document)
