"""Blueprint registration for HTTP transport.

Two groups (`docs/06` §1): versioned JSON endpoints under ``/api/v1`` and the
unprefixed HTML pages plus the ``GET /health`` liveness probe
(`docs/18` ADR-009).
"""

from __future__ import annotations

from flask import Flask

from app.api import (
    analytics,
    audit,
    dashboard,
    detections,
    events,
    exports,
    incidents,
    notifications,
    policies,
    responses,
    settings,
    settings_api,
    simulator,
    sources,
    stream,
)
from app.api.auth import api_bp as auth_api_bp
from app.api.auth import pages_bp as auth_pages_bp
from app.api.health import diagnostics_bp, liveness_bp
from app.core.headers import init_no_store_policy

API_PREFIX = "/api/v1"

_API_BLUEPRINTS = (
    diagnostics_bp,
    auth_api_bp,
    dashboard.api_bp,
    analytics.api_bp,
    detections.api_bp,
    events.api_bp,
    incidents.api_bp,
    notifications.api_bp,
    policies.api_bp,
    responses.api_bp,
    settings_api.api_bp,
    audit.api_bp,
    exports.api_bp,
    sources.api_bp,
    simulator.api_bp,
    stream.api_bp,
)
#: Every versioned JSON blueprint is authenticated and personalised, so its
#: responses must not be cacheable. The diagnostic health report is public and
#: excluded; ``liveness_bp`` is not under the API prefix at all.
PRIVATE_API_BLUEPRINTS = frozenset(
    blueprint.name for blueprint in _API_BLUEPRINTS if blueprint is not diagnostics_bp
)
_PAGE_BLUEPRINTS = (
    auth_pages_bp,
    dashboard.bp,
    events.pages_bp,
    incidents.pages_bp,
    responses.bp,
    audit.bp,
    sources.pages_bp,
    settings.bp,
)


def register_blueprints(app: Flask) -> None:
    """Attach every blueprint to ``app``."""
    app.register_blueprint(liveness_bp)

    for blueprint in _API_BLUEPRINTS:
        app.register_blueprint(blueprint, url_prefix=API_PREFIX)

    for blueprint in _PAGE_BLUEPRINTS:
        app.register_blueprint(blueprint)

    init_no_store_policy(app, PRIVATE_API_BLUEPRINTS)
