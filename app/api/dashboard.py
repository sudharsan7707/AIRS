"""Overview page and its summary endpoint (`docs/13` §1, `docs/06` §4.1).

Every value is a SQL aggregate over persisted rows. Response actions do not
exist before Milestone 5, so that section is reported as unavailable instead of
being filled with a invented zero-only panel.
"""

from __future__ import annotations

from datetime import datetime

from flask import Blueprint, current_app, jsonify, render_template, request

from app.core.security import VIEW_ROLES, login_required, role_required
from app.domain.enums import UserRole
from app.domain.schemas import (
    iso_utc,
    parse_bucket_param,
    parse_range_param,
    reject_unknown_params,
)
from app.repositories import detections as detections_repository
from app.repositories import events as events_repository
from app.repositories import incidents as incidents_repository
from app.repositories import sources as sources_repository
from app.services import analytics as analytics_service
from app.services import responses as responses_service
from app.services import settings as settings_service
from app.services import source_health as source_health_service

bp = Blueprint("pages_dashboard", __name__)
api_bp = Blueprint("dashboard_api", __name__)

TREND_PARAMS = frozenset({"range", "bucket"})


def _range_value() -> tuple[str, datetime]:
    """Validate ``range`` and return ``(range, since)`` (`docs/06` §4.1)."""
    reject_unknown_params(request.args, frozenset({"range"}))
    return parse_range_param(request.args.get("range"))


@api_bp.get("/dashboard/summary")
@role_required(UserRole.ADMIN, UserRole.ANALYST, UserRole.VIEWER)
def summary():
    """Real counts for the overview page (`docs/06` §4.1)."""
    selected, since = _range_value()
    open_by_severity = incidents_repository.open_counts_by_severity()
    body = {
        "range": selected,
        "since": since.isoformat().replace("+00:00", "Z"),
        "mode": current_app.config.get("MODE", "demo"),
        "incidents_in_range": incidents_repository.count_seen_since(since),
        "open_incidents": incidents_repository.count_open(),
        "open_by_severity": open_by_severity,
        "events_ingested": events_repository.count_events(),
        "detections_in_range": detections_repository.count_since(since),
        "response_actions": responses_service.counts_by_status(),
        "response_actions_available": True,
        "response_actions_detail": None,
        "kill_switch": settings_service.kill_switch_active(),
    }
    return jsonify(body)


@api_bp.get("/dashboard/trends")
@role_required(UserRole.ADMIN, UserRole.ANALYST, UserRole.VIEWER)
def trends():
    """Events and incidents per bucket for the selected range (`docs/06` §4.2)."""
    reject_unknown_params(request.args, TREND_PARAMS)
    selected, since = parse_range_param(request.args.get("range"))
    bucket_key, _bucket = parse_bucket_param(request.args.get("bucket"), default="hour")
    return jsonify(analytics_service.trend(selected, bucket_key, since))


@api_bp.get("/dashboard/source-health")
@role_required(*VIEW_ROLES)
def source_health():
    """Derived per-source health and counts by state (`docs/06` §4.3).

    One source query plus one event-count aggregate, so the payload never
    issues a query per source. Ordering comes from the repository (by name), so
    two identical requests return the same order. `health` is computed here and
    is never written back (`docs/18` ADR-039).
    """
    reject_unknown_params(request.args, frozenset())
    counts = sources_repository.event_counts_by_source()
    items = []
    for source in sources_repository.list_sources():
        derived = source_health_service.describe(source)
        items.append(
            {
                "source_id": source.id,
                "name": source.name,
                "source_type": source.source_type.value,
                "mode": source.mode.value,
                "status": source.status.value,
                "health": derived.health,
                "health_reason": derived.health_reason,
                "last_seen_at": iso_utc(source.last_seen_at),
                "event_count": counts.get(source.id, 0),
            }
        )
    return jsonify(
        {
            "data": items,
            "counts": source_health_service.counts(item["health"] for item in items),
        }
    )


@bp.get("/")
@login_required
def overview():
    return render_template("dashboard.html")


@bp.get("/analytics")
@login_required
def analytics():
    return render_template("analytics.html")
