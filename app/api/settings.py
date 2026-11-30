"""Settings page (`docs/13` §8).

`docs/03` §2 requires an admin-only page to indicate read-only access rather
than hiding itself, so every signed-in role can open the page and only
administrators see editable controls. The demo simulator and demo reset are
admin-only too, and the page reports whether real execution is actually
possible rather than echoing a single flag.
"""

from __future__ import annotations

from flask import Blueprint, current_app, render_template

from app.adapters.sources.simulator import (
    MAX_EVENTS_PER_RUN,
    MIN_EVENTS_PER_RUN,
    scenario_catalog,
)
from app.core.security import get_current_user, login_required
from app.domain.enums import DataMode, UserRole
from app.services import settings as settings_service

bp = Blueprint("pages_settings", __name__)


@bp.get("/settings")
@login_required
def settings_page():
    user = get_current_user()
    read_only = user.role != UserRole.ADMIN
    real_execution_ready = (
        not current_app.config.get("DRY_RUN", True)
        and bool(current_app.config.get("REAL_RESPONSE_ENABLED", False))
        and settings_service.real_actions_enabled()
        and not settings_service.kill_switch_active()
    )
    simulator_available = current_app.config.get("MODE") == DataMode.DEMO.value
    return render_template(
        "settings.html",
        read_only=read_only,
        real_execution_ready=real_execution_ready,
        simulator_available=simulator_available,
        simulator_scenarios=scenario_catalog() if not read_only else [],
        simulator_min=MIN_EVENTS_PER_RUN,
        simulator_max=MAX_EVENTS_PER_RUN,
    )
