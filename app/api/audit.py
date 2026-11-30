"""Audit Logs API and page (`docs/06` §11, `docs/13` §6).

Analysts and administrators may read; viewers cannot open the page or call the
API. There is no create, update, or delete endpoint: the table is append-only
(`docs/18` ADR-025).
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from flask import Blueprint, jsonify, render_template, request

from app.core.security import ANALYST_ROLES, role_required
from app.domain.enums import AuditOutcome
from app.domain.schemas import (
    paginated,
    parse_datetime_param,
    parse_enum_param,
    parse_integer_param,
    parse_pagination,
    reject_unknown_params,
)
from app.models.user import User
from app.services import audit as audit_service

bp = Blueprint("pages_audit", __name__)
api_bp = Blueprint("audit_api", __name__)

LIST_PARAMS = frozenset(
    {
        "actor_user_id",
        "action",
        "entity_type",
        "entity_id",
        "outcome",
        "from",
        "to",
        "page",
        "per_page",
    }
)


def parse_list_filters(args: Mapping[str, str]) -> dict[str, Any]:
    """Validate the documented audit filters (`docs/06` §11).

    Shared with `app/api/exports.py` so the export and the page agree on what
    a filter means, and both return the same 422 for an invalid value.
    """
    return {
        "actor_user_id": parse_integer_param(args.get("actor_user_id"), "actor_user_id"),
        "action": args.get("action") or None,
        "entity_type": args.get("entity_type") or None,
        "entity_id": parse_integer_param(args.get("entity_id"), "entity_id"),
        "outcome": parse_enum_param(args.get("outcome"), AuditOutcome, "outcome"),
        "created_from": parse_datetime_param(args.get("from"), "from"),
        "created_to": parse_datetime_param(args.get("to"), "to"),
    }


@api_bp.get("/audit-logs")
@role_required(*ANALYST_ROLES)
def list_audit_logs():
    """Paginated, filtered audit trail, newest first."""
    reject_unknown_params(request.args, LIST_PARAMS)
    page, per_page = parse_pagination(request.args)

    rows, total = audit_service.list_audit_logs(
        page=page,
        per_page=per_page,
        **parse_list_filters(request.args),
    )
    actor_ids = [row.actor_user_id for row in rows if row.actor_user_id is not None]
    actors: dict[int, User] = {}
    if actor_ids:
        from sqlalchemy import select

        from app.extensions import db

        actors = {
            user.id: user
            for user in db.session.execute(select(User).where(User.id.in_(actor_ids)))
            .scalars()
            .all()
        }
    serialised = [audit_service.serialise(row, actors=actors) for row in rows]
    return jsonify(paginated(serialised, page, per_page, total))


@bp.get("/audit-logs")
@role_required(*ANALYST_ROLES)
def audit_logs():
    return render_template("audit_logs.html")
