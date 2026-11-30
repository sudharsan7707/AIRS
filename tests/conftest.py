"""Shared pytest fixtures (`docs/10` §1).

Every test gets its own application instance on a temporary SQLite database,
with the schema created by running the real Alembic migration rather than
``create_all`` so the migration itself is exercised.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

import pytest
from app import create_app
from app.config import Config
from app.core.security import (
    generate_source_token,
    hash_source_token,
    source_token_prefix,
)
from app.domain.enums import DataMode, DataSourceStatus, DataSourceType, UserRole
from app.extensions import db, limiter
from app.models.source import DataSource
from app.models.user import User
from app.repositories.sources import apply_token
from flask_migrate import upgrade as alembic_upgrade

MIGRATIONS_DIRECTORY = Path(__file__).resolve().parent.parent / "migrations"
TEST_SECRET_KEY = "test-secret-key-0123456789abcdef0123456789abcdef"
TEST_PASSWORD = "correct horse battery staple"


def build_config(database_path: Path, **overrides: str) -> Config:
    """Build a test configuration; rate limiting is off unless a test asks."""
    environ = {
        "AIRS_ENV": "test",
        "AIRS_MODE": "demo",
        "AIRS_SECRET_KEY": TEST_SECRET_KEY,
        "AIRS_DATABASE_URL": f"sqlite:///{database_path.as_posix()}",
        "AIRS_LOG_LEVEL": "WARNING",
        "AIRS_BACKGROUND_WORKER": "false",
        "AIRS_REALTIME_ENABLED": "false",
        "AIRS_RATE_LIMIT_ENABLED": "false",
    }
    environ.update(overrides)
    return Config(environ=environ)


def create_user(
    username: str,
    role: UserRole = UserRole.VIEWER,
    password: str = TEST_PASSWORD,
    is_active: bool = True,
) -> User:
    """Persist a user with a real Argon2id hash."""
    user = User(username=username, role=role, is_active=is_active)
    user.set_password(password)
    db.session.add(user)
    db.session.commit()
    return user


@pytest.fixture()
def app(tmp_path: Path):
    """Application bound to a fresh temporary database, migrations applied."""
    application = create_app(build_config(tmp_path / "airs-test.db"))
    with application.app_context():
        alembic_upgrade(directory=str(MIGRATIONS_DIRECTORY))
        # Flask-Limiter only creates storage when it is enabled.
        if application.config.get("RATELIMIT_ENABLED", True):
            limiter.reset()
        yield application
        db.session.remove()


@pytest.fixture()
def client(app):
    """HTTP test client for the application."""
    return app.test_client()


@pytest.fixture()
def make_user(app) -> Callable[..., User]:
    """Create a user inside the active application context."""

    def _make(
        username: str,
        role: UserRole = UserRole.VIEWER,
        password: str = TEST_PASSWORD,
        is_active: bool = True,
    ) -> User:
        return create_user(username, role=role, password=password, is_active=is_active)

    return _make


@pytest.fixture()
def make_source(app) -> Callable[..., tuple[DataSource, str]]:
    """Create a source with a known token, as `POST /sources` would."""

    def _make(
        name: str = "test-source",
        *,
        status: DataSourceStatus = DataSourceStatus.ACTIVE,
        mode: DataMode = DataMode.DEMO,
        token: str | None = None,
        revoked: bool = False,
    ) -> tuple[DataSource, str]:
        token_value = token or generate_source_token()
        secret = app.config["SECRET_KEY"]
        source = DataSource(
            name=name,
            source_type=DataSourceType.SIMULATOR,
            mode=mode,
            status=status,
            configuration_json={},
        )
        apply_token(
            source,
            token_hash=hash_source_token(token_value, secret),
            token_prefix=source_token_prefix(token_value),
            issued_at=datetime.now(UTC),
        )
        if revoked:
            source.token_revoked_at = datetime.now(UTC)
        db.session.add(source)
        db.session.commit()
        return source, token_value

    return _make


@pytest.fixture()
def ingest(client) -> Callable[..., object]:
    """POST one event with a collector token, as a real collector would."""

    def _ingest(token: str, payload: dict, **headers: str):
        return client.post(
            "/api/v1/events/ingest",
            json=payload,
            headers={"Authorization": f"Bearer {token}", **headers},
        )

    return _ingest


@pytest.fixture()
def make_event() -> Callable[..., dict]:
    """Build a valid canonical event payload with overridable fields."""

    def _event(**overrides: object) -> dict:
        payload = {
            "event_type": "authentication.failure",
            "occurred_at": "2026-11-14T10:00:00Z",
            "host_name": "LAB-WIN-01",
            "source_ip": "192.0.2.25",
            "username": "lab-user",
            "severity_hint": "medium",
            "attributes": {},
            "is_synthetic": True,
        }
        payload.update(overrides)
        return payload

    return _event


@pytest.fixture()
def csrf_token(client) -> Callable[[], str]:
    """Fetch a CSRF token and the matching cookie for the client."""

    def _token() -> str:
        return client.get("/api/v1/auth/csrf").get_json()["csrf_token"]

    return _token


@pytest.fixture()
def login(client, csrf_token) -> Callable[..., object]:
    """Sign in through the real endpoint, CSRF header included."""

    def _login(username: str, password: str = TEST_PASSWORD):
        return client.post(
            "/api/v1/auth/login",
            json={"username": username, "password": password},
            headers={"X-CSRF-Token": csrf_token()},
        )

    return _login


@pytest.fixture()
def realtime_app(tmp_path: Path):
    """Application with the realtime transport enabled (`docs/18` ADR-040)."""
    application = create_app(
        build_config(tmp_path / "airs-realtime.db", AIRS_REALTIME_ENABLED="true")
    )
    with application.app_context():
        alembic_upgrade(directory=str(MIGRATIONS_DIRECTORY))
        yield application
        application.extensions["airs_connections"].clear()
        db.session.remove()


@pytest.fixture()
def limited_app(tmp_path: Path):
    """Application with rate limiting enabled, for the login throttle test."""
    application = create_app(
        build_config(tmp_path / "airs-limited.db", AIRS_RATE_LIMIT_ENABLED="true")
    )
    with application.app_context():
        alembic_upgrade(directory=str(MIGRATIONS_DIRECTORY))
        limiter.reset()
        yield application
        db.session.remove()
