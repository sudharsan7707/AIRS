"""AIRS application factory.

Startup order follows `docs/04` §3: load and validate configuration, configure
logging, initialise extensions, register blueprints and error handlers,
register CLI commands, attach the security headers and realtime transport,
then warn when no active administrator exists and start the in-process worker.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from flask import Flask
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError

# Importing the package registers every model with the metadata Alembic sees.
from app import models  # noqa: F401  (imported for its side effect)
from app.api import register_blueprints
from app.cli import register_cli
from app.config import Config
from app.core.errors import register_error_handlers
from app.core.headers import init_security_headers
from app.core.logging import configure_logging, init_request_context
from app.core.security import register_template_helpers
from app.domain.enums import UserRole
from app.extensions import csrf, db, limiter, migrate
from app.models.user import User
from app.realtime.socket import init_realtime

__all__ = ["create_app"]


def create_app(config_object: Any = None) -> Flask:
    """Build and configure an application instance."""
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_object(config_object if config_object is not None else Config())

    Path(app.instance_path).mkdir(parents=True, exist_ok=True)
    app.extensions["airs_started_at"] = time.monotonic()

    configure_logging(app)
    init_request_context(app)

    db.init_app(app)
    migrate.init_app(app, db)
    csrf.init_app(app)
    limiter.init_app(app)

    register_template_helpers(app)
    register_blueprints(app)
    register_error_handlers(app)
    register_cli(app)
    init_security_headers(app)
    init_realtime(app)

    _warn_when_no_active_admin(app)
    _start_worker(app)
    return app


def _start_worker(app: Flask) -> None:
    """Start the in-process worker when enabled (`docs/18` ADR-004)."""
    from app.tasks import start_worker

    start_worker(app)


def _warn_when_no_active_admin(app: Flask) -> None:
    """Warn (never create) when no active administrator exists (`docs/18` ADR-007)."""
    with app.app_context():
        try:
            active_admins = db.session.execute(
                select(func.count())
                .select_from(User)
                .where(User.role == UserRole.ADMIN, User.is_active.is_(True))
            ).scalar_one()
        except SQLAlchemyError:
            db.session.rollback()
            app.logger.warning(
                "Database schema not found; run 'flask --app run.py db upgrade' first."
            )
            return
        if not active_admins:
            app.logger.warning(
                "No active administrator exists. Run 'flask --app run.py create-admin'."
            )
