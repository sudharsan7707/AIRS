"""Application configuration.

This is the only module that reads environment variables (`docs/04` §2,
`docs/18` ADR-002). Everything else receives values through Flask's
``app.config`` mapping.

Startup fails fast on invalid configuration (`docs/11` §5, `docs/18` ADR-028)
rather than silently falling back to a default that hides a mistake.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from datetime import timedelta
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent.parent
ENV_FILE = PROJECT_ROOT / ".env"

APP_VERSION = "0.1.0"

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 5000
DEFAULT_DATABASE_URL = "sqlite:///airs.db"
DEFAULT_MAX_CONTENT_LENGTH = 256 * 1024
DEFAULT_SESSION_LIFETIME_HOURS = 8
MIN_SECRET_KEY_LENGTH = 32
MIN_CONTENT_LENGTH = 1024
MAX_CONTENT_LENGTH_CEILING = 16 * 1024 * 1024
MAX_SESSION_LIFETIME_HOURS = 168

_ALLOWED_ENVIRONMENTS = frozenset({"development", "test", "production"})
_ALLOWED_MODES = frozenset({"demo", "live"})
_ALLOWED_LOG_LEVELS = frozenset({"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"})
_PLACEHOLDER_SECRETS = frozenset(
    {
        "replace-with-a-long-random-secret",
        "changeme",
        "change-me",
        "change_me",
        "secret",
        "dev",
        "test",
    }
)
_TRUE_VALUES = frozenset({"1", "true", "yes", "on"})
_FALSE_VALUES = frozenset({"0", "false", "no", "off"})


class ConfigError(RuntimeError):
    """Raised when configuration is missing, contradictory, or invalid."""


def _clean(value: str | None) -> str | None:
    if value is None:
        return None
    stripped = value.strip()
    return stripped or None


def _read_environ(environ: Mapping[str, str] | None) -> dict[str, str]:
    """Return the effective environment.

    An explicit mapping is used verbatim so tests are deterministic; otherwise
    ``.env`` is loaded (without overriding real environment variables) and the
    process environment is used.
    """
    if environ is not None:
        return {str(key): str(value) for key, value in environ.items()}
    load_dotenv(ENV_FILE, override=False)
    return dict(os.environ)


def _as_bool(environ: Mapping[str, str], key: str, default: bool) -> bool:
    raw = _clean(environ.get(key))
    if raw is None:
        return default
    lowered = raw.lower()
    if lowered in _TRUE_VALUES:
        return True
    if lowered in _FALSE_VALUES:
        return False
    raise ConfigError(f"{key} must be a boolean such as true or false, got {raw!r}.")


def _as_int(
    environ: Mapping[str, str],
    key: str,
    default: int,
    *,
    minimum: int,
    maximum: int,
) -> int:
    raw = _clean(environ.get(key))
    if raw is None:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ConfigError(f"{key} must be an integer, got {raw!r}.") from exc
    if not minimum <= value <= maximum:
        raise ConfigError(f"{key} must be between {minimum} and {maximum}, got {value}.")
    return value


def _as_choice(
    environ: Mapping[str, str],
    key: str,
    default: str,
    allowed: frozenset[str],
) -> str:
    raw = _clean(environ.get(key))
    if raw is None:
        return default
    lowered = raw.lower()
    if lowered not in allowed:
        options = ", ".join(sorted(allowed))
        raise ConfigError(f"{key} must be one of: {options}. Got {raw!r}.")
    return lowered


def _log_level(environ: Mapping[str, str]) -> str:
    raw = _clean(environ.get("AIRS_LOG_LEVEL"))
    if raw is None:
        return "INFO"
    upper = raw.upper()
    if upper not in _ALLOWED_LOG_LEVELS:
        options = ", ".join(sorted(_ALLOWED_LOG_LEVELS))
        raise ConfigError(f"AIRS_LOG_LEVEL must be one of: {options}. Got {raw!r}.")
    return upper


def _secret_key(environ: Mapping[str, str]) -> str:
    value = _clean(environ.get("AIRS_SECRET_KEY"))
    if value is None:
        raise ConfigError(
            "AIRS_SECRET_KEY is required: copy .env.example to .env and set a random "
            "secret of at least 32 characters (`docs/09` §3)."
        )
    if value.lower() in _PLACEHOLDER_SECRETS:
        raise ConfigError(
            "AIRS_SECRET_KEY still holds a documented placeholder value; set a real random "
            "secret (`docs/09` §3)."
        )
    if len(value) < MIN_SECRET_KEY_LENGTH:
        raise ConfigError(
            f"AIRS_SECRET_KEY must be at least {MIN_SECRET_KEY_LENGTH} characters (`docs/09` §3)."
        )
    return value


def _database_url(environ: Mapping[str, str]) -> str:
    value = _clean(environ.get("AIRS_DATABASE_URL")) or DEFAULT_DATABASE_URL
    if not value.startswith("sqlite:///"):
        raise ConfigError(
            "AIRS_DATABASE_URL must be a sqlite:/// URL; the MVP does not support another "
            "backend (`docs/18` ADR-028)."
        )
    relative_path = value[len("sqlite:///") :]
    if relative_path.lower().startswith("instance/"):
        raise ConfigError(
            "AIRS_DATABASE_URL must be 'sqlite:///airs.db'. Flask-SQLAlchemy resolves a "
            "relative SQLite path inside the instance folder, so "
            "'sqlite:///instance/airs.db' creates instance/instance/airs.db "
            "(`docs/18` ADR-028, `docs/12` §7)."
        )
    return value


class Config:
    """Environment-backed configuration object consumed by the factory."""

    def __init__(self, environ: Mapping[str, str] | None = None) -> None:
        env = _read_environ(environ)

        self.ENVIRONMENT = _as_choice(env, "AIRS_ENV", "development", _ALLOWED_ENVIRONMENTS)
        self.MODE = _as_choice(env, "AIRS_MODE", "demo", _ALLOWED_MODES)
        self.SECRET_KEY = _secret_key(env)
        self.SQLALCHEMY_DATABASE_URI = _database_url(env)
        self.SQLALCHEMY_TRACK_MODIFICATIONS = False
        self.SQLALCHEMY_ENGINE_OPTIONS = {"pool_pre_ping": True}

        self.HOST = _clean(env.get("AIRS_HOST")) or DEFAULT_HOST
        self.PORT = _as_int(env, "AIRS_PORT", DEFAULT_PORT, minimum=1, maximum=65535)

        self.DRY_RUN = _as_bool(env, "AIRS_DRY_RUN", True)
        self.REAL_RESPONSE_ENABLED = _as_bool(env, "AIRS_REAL_RESPONSE_ENABLED", False)
        if self.REAL_RESPONSE_ENABLED and self.DRY_RUN:
            raise ConfigError(
                "AIRS_REAL_RESPONSE_ENABLED=true requires AIRS_DRY_RUN=false; the "
                "contradictory pair is reported rather than reconciled (`docs/11` §5, "
                "`docs/18` ADR-031)."
            )

        self.BACKGROUND_WORKER = _as_bool(env, "AIRS_BACKGROUND_WORKER", True)
        self.REALTIME_ENABLED = _as_bool(env, "AIRS_REALTIME_ENABLED", False)
        # Only a deployment behind a proxy that overwrites `X-Forwarded-Proto`
        # may trust it; a direct client can send the header itself (`docs/09`
        # §4.1, `docs/11` §4).
        self.TRUST_PROXY_HEADERS = _as_bool(env, "AIRS_TRUST_PROXY_HEADERS", False)
        self.RATE_LIMIT_ENABLED = _as_bool(env, "AIRS_RATE_LIMIT_ENABLED", True)
        self.MAX_CONTENT_LENGTH = _as_int(
            env,
            "AIRS_MAX_CONTENT_LENGTH",
            DEFAULT_MAX_CONTENT_LENGTH,
            minimum=MIN_CONTENT_LENGTH,
            maximum=MAX_CONTENT_LENGTH_CEILING,
        )
        self.SESSION_LIFETIME_HOURS = _as_int(
            env,
            "AIRS_SESSION_LIFETIME_HOURS",
            DEFAULT_SESSION_LIFETIME_HOURS,
            minimum=1,
            maximum=MAX_SESSION_LIFETIME_HOURS,
        )
        self.LOG_LEVEL = _log_level(env)

        # Session authentication (`docs/09` §1.1, `docs/18` ADR-005/ADR-006).
        self.LOGIN_RATE_LIMIT = "10 per minute"
        self.CSRF_COOKIE_NAME = "airs_csrf"
        self.ABSOLUTE_SESSION_LIFETIME = timedelta(days=7)

        # Flask-WTF double-submit CSRF, header-based for the JSON client.
        self.WTF_CSRF_ENABLED = True
        self.WTF_CSRF_HEADERS = ["X-CSRF-Token"]
        # Flask-WTF forwards this to itsdangerous, which expects seconds.
        self.WTF_CSRF_TIME_LIMIT = self.SESSION_LIFETIME_HOURS * 3600

        # Flask-Limiter: in-memory storage for the single-process MVP (ADR-024).
        self.RATELIMIT_ENABLED = self.RATE_LIMIT_ENABLED
        self.RATELIMIT_STORAGE_URI = "memory://"
        # `docs/06` §1.7: 600/min for other API groups, per authenticated user.
        self.RATELIMIT_DEFAULT = "600 per minute"
        # `docs/06` §1.7: limited responses carry `X-RateLimit-*` (epoch seconds).
        self.RATELIMIT_HEADERS_ENABLED = True
        self.INGEST_RATE_LIMIT = "600 per minute"
        self.SIMULATOR_RATE_LIMIT = "10 per minute"
        # `docs/06` §1.7: exports are throttled separately from the general limit.
        self.EXPORT_RATE_LIMIT = "5 per minute"
        self.SOURCE_TOKEN_PREFIX = "airs_src_"
        self.SIMULATOR_SOURCE_NAME = "airs-simulator"

        self.APP_VERSION = APP_VERSION
        self.TESTING = self.ENVIRONMENT == "test"
        self.DEBUG = self.ENVIRONMENT == "development"
        self.JSON_SORT_KEYS = False

        self.SESSION_COOKIE_NAME = "airs_session"
        self.SESSION_COOKIE_HTTPONLY = True
        self.SESSION_COOKIE_SAMESITE = "Lax"
        self.SESSION_COOKIE_SECURE = self.ENVIRONMENT == "production"
        self.SESSION_REFRESH_EACH_REQUEST = True
        self.PERMANENT_SESSION_LIFETIME = timedelta(hours=self.SESSION_LIFETIME_HOURS)
