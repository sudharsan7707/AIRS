"""Polling fallback: ``GET /api/v1/stream/changes`` (`docs/06` §13.2).

The endpoint is a thin wrapper over the change-feed read model: it validates
the cursor and limit, filters by the caller's existing capabilities and returns
only minimal change references. It never returns raw payloads, attributes,
host details, token material or another user's notification content.
"""

from __future__ import annotations

from flask import Blueprint, jsonify, request

from app.core.errors import ValidationError
from app.core.headers import no_store
from app.core.security import get_current_user, login_required
from app.domain.schemas import (
    parse_integer_param,
    reject_unknown_params,
)
from app.services import change_feed

api_bp = Blueprint("stream_api", __name__)

PARAMS = frozenset({"since", "limit"})


@api_bp.get("/stream/changes")
@login_required
def stream_changes():
    """Return one bounded page of timestamp-ordered change references."""
    reject_unknown_params(request.args, PARAMS)
    cursor = change_feed.parse_cursor(request.args.get("since"))
    limit = parse_integer_param(request.args.get("limit"), "limit")
    if limit is None:
        limit = change_feed.DEFAULT_LIMIT
    if not 1 <= limit <= change_feed.MAX_LIMIT:
        raise ValidationError(
            details=[
                {
                    "field": "limit",
                    "reason": f"must be between 1 and {change_feed.MAX_LIMIT}",
                }
            ]
        )

    user = get_current_user()
    items, next_cursor = change_feed.collect(user, cursor=cursor, limit=limit)
    return no_store(jsonify(change_feed.serialize(items, next_cursor)))


__all__ = ["api_bp"]
