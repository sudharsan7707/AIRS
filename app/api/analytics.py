"""Analytics API (`docs/06` §4.4, `docs/18` ADR-037).

Three read-only endpoints. Every signed-in role holds ``analytics.view``
(`docs/09` §2.1), so authorization reuses the existing role matrix through
``role_required``; nothing here writes, and no parameter changes state.

Validation reuses the shared helpers in `app.domain.schemas`, so the range
vocabulary, 422 envelope and unknown-parameter rejection are the same ones the
dashboard already uses.
"""

from __future__ import annotations

from datetime import timedelta

from flask import Blueprint, jsonify, request

from app.core.security import VIEW_ROLES, role_required
from app.domain.enums import Severity
from app.domain.schemas import (
    BUCKET_OPTIONS,
    parse_bucket_param,
    parse_enum_param,
    parse_integer_param,
    parse_range_param,
    reject_unknown_params,
)
from app.services import analytics as analytics_service

api_bp = Blueprint("analytics_api", __name__)

#: `docs/06` §4.4.2 accepts only day buckets for the false-positive series.
FALSE_POSITIVE_BUCKETS: dict[str, timedelta] = {"day": BUCKET_OPTIONS["day"]}

RULE_FREQUENCY_PARAMS = frozenset({"range", "limit", "severity"})
FALSE_POSITIVE_PARAMS = frozenset({"range", "bucket"})
RESPONSE_OUTCOME_PARAMS = frozenset({"range"})


@api_bp.get("/analytics/rule-frequency")
@role_required(*VIEW_ROLES)
def rule_frequency():
    """Detection counts per rule for the selected range."""
    reject_unknown_params(request.args, RULE_FREQUENCY_PARAMS)
    selected, since = parse_range_param(request.args.get("range"))
    limit = parse_integer_param(request.args.get("limit"), "limit")
    severity = parse_enum_param(request.args.get("severity"), Severity, "severity")
    return jsonify(
        analytics_service.rule_frequency(selected, since, severity=severity, limit=limit)
    )


@api_bp.get("/analytics/false-positives")
@role_required(*VIEW_ROLES)
def false_positives():
    """Incidents closed as false positives inside the selected range."""
    reject_unknown_params(request.args, FALSE_POSITIVE_PARAMS)
    selected, since = parse_range_param(request.args.get("range"))
    _bucket_key, bucket = parse_bucket_param(
        request.args.get("bucket"), default="day", allowed=FALSE_POSITIVE_BUCKETS
    )
    return jsonify(analytics_service.false_positives(selected, since, bucket=bucket))


@api_bp.get("/analytics/response-outcomes")
@role_required(*VIEW_ROLES)
def response_outcomes():
    """Response actions created in the range, by status and action type."""
    reject_unknown_params(request.args, RESPONSE_OUTCOME_PARAMS)
    selected, since = parse_range_param(request.args.get("range"))
    return jsonify(analytics_service.response_outcomes(selected, since))
