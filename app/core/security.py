"""Password hashing, session handling, and role-based access control.

Passwords use Argon2id with library defaults and a transparent re-hash on
parameter change (`docs/18` ADR-006). Sessions are cookie-based with a
double-submit CSRF token (`docs/18` ADR-005) and end after eight idle hours
or seven days absolute (`docs/09` §1.1).

The model layer imports this module, so models are imported lazily inside
functions to avoid a circular import.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from functools import wraps
from typing import Any

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from flask import Flask, current_app, g, redirect, render_template, request, session, url_for
from flask_limiter.util import get_remote_address

from app.core.errors import AuthenticationRequired, Forbidden
from app.core.limits import MAX_SOURCE_TOKEN_PREFIX_LENGTH
from app.domain.enums import UserRole

PASSWORD_MIN_LENGTH = 12
PASSWORD_MAX_LENGTH = 128

SESSION_USER_KEY = "user_id"
SESSION_ISSUED_KEY = "issued_at"
SESSION_REMEMBER_KEY = "remember"
SESSION_EPOCH_KEY = "session_epoch"
#: Random identifier of one signed session, used to drop its sockets on logout.
SESSION_ID_KEY = "sid"
SESSION_ID_BYTES = 18
_USER_CACHE_KEY = "airs_current_user"

VIEW_ROLES: tuple[UserRole, ...] = (UserRole.ADMIN, UserRole.ANALYST, UserRole.VIEWER)
ANALYST_ROLES: tuple[UserRole, ...] = (UserRole.ADMIN, UserRole.ANALYST)
ADMIN_ROLES: tuple[UserRole, ...] = (UserRole.ADMIN,)

# --- permission matrix (`docs/09` §2.1, mirrored by `docs/18` ADR-032) --------

_VIEWER_PERMISSIONS = frozenset(
    {
        "analytics.view",
        "dashboard.view",
        "events.view",
        "incidents.view",
        "responses.view",
        "rules.view",
        "sources.view",
    }
)

_ANALYST_PERMISSIONS = _VIEWER_PERMISSIONS | frozenset(
    {
        "audit.view",
        "events.attributes",
        "exports.events",
        "exports.incidents",
        "incident.update",
        "response.cancel",
        "response.propose",
    }
)

_ADMIN_PERMISSIONS = _ANALYST_PERMISSIONS | frozenset(
    {
        "demo.reset",
        "events.raw",
        "exports.audit",
        "policies.edit",
        "response.approve",
        "rules.edit",
        "settings.edit",
        "simulator.run",
        "sources.manage",
        "users.manage",
    }
)

PERMISSIONS_BY_ROLE: dict[UserRole, frozenset[str]] = {
    UserRole.VIEWER: _VIEWER_PERMISSIONS,
    UserRole.ANALYST: _ANALYST_PERMISSIONS,
    UserRole.ADMIN: _ADMIN_PERMISSIONS,
}

#: Library defaults: time_cost=3, memory_cost=64 MiB, parallelism=4.
_hasher = PasswordHasher()


class PasswordPolicyError(ValueError):
    """Raised when a candidate password violates the documented policy."""


def validate_password(password: str) -> None:
    """Raise :class:`PasswordPolicyError` when ``password`` is not acceptable."""
    if not isinstance(password, str):
        raise PasswordPolicyError("Password must be a string.")
    if len(password) < PASSWORD_MIN_LENGTH:
        raise PasswordPolicyError(f"Password must be at least {PASSWORD_MIN_LENGTH} characters.")
    if len(password) > PASSWORD_MAX_LENGTH:
        raise PasswordPolicyError(f"Password must be at most {PASSWORD_MAX_LENGTH} characters.")


def hash_password(password: str) -> str:
    """Validate and hash ``password`` with Argon2id."""
    validate_password(password)
    return _hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    """Return ``True`` when ``password`` matches ``password_hash``."""
    try:
        return _hasher.verify(password_hash, password)
    except (VerificationError, InvalidHashError):
        return False


def password_needs_rehash(password_hash: str) -> bool:
    """Return ``True`` when the stored hash uses outdated parameters."""
    try:
        return _hasher.check_needs_rehash(password_hash)
    except InvalidHashError:
        return True


def permissions_for(role: UserRole) -> frozenset[str]:
    """Return the capabilities granted to ``role``."""
    return PERMISSIONS_BY_ROLE.get(role, frozenset())


# --- collector tokens (`docs/18` ADR-016) ------------------------------------

SOURCE_TOKEN_PREFIX = "airs_src_"
SOURCE_TOKEN_BYTES = 32


def generate_source_token() -> str:
    """Return a new collector token. It is shown once and never stored."""
    return SOURCE_TOKEN_PREFIX + secrets.token_urlsafe(SOURCE_TOKEN_BYTES)


def source_token_prefix(token: str) -> str:
    """Return the short display prefix that identifies a token (`docs/05` §2)."""
    return token[:MAX_SOURCE_TOKEN_PREFIX_LENGTH]


def hash_source_token(token: str, secret: str) -> str:
    """Return the HMAC-SHA256 hash stored in ``data_sources.token_hash``.

    The hash is keyed with ``AIRS_SECRET_KEY`` so a stolen database alone does
    not let an attacker verify guessed tokens offline (`docs/09` §3).
    """
    return hmac.new(secret.encode("utf-8"), token.encode("utf-8"), hashlib.sha256).hexdigest()


def source_tokens_match(stored_hash: str, candidate: str, secret: str) -> bool:
    """Compare a candidate token with a stored hash in constant time."""
    return hmac.compare_digest(stored_hash, hash_source_token(candidate, secret))


def rate_limit_key() -> str:
    """Key rate limits by session user, falling back to the client address.

    `docs/06` §1.7 limits most API groups per authenticated user and anonymous
    requests (login, CSRF) per address.
    """
    user_id = session.get(SESSION_USER_KEY)
    if user_id is not None:
        return f"user:{user_id}"
    return get_remote_address()


# --- session handling --------------------------------------------------------


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _absolute_lifetime() -> timedelta:
    return current_app.config.get("ABSOLUTE_SESSION_LIFETIME", timedelta(days=7))


def start_session(user: Any, *, remember: bool = False) -> None:
    """Begin an authenticated session for ``user``.

    The user's ``session_epoch`` is embedded so a password change invalidates
    every other browser session (`docs/18` ADR-033).
    """
    session.clear()
    session.permanent = remember
    session[SESSION_USER_KEY] = user.id
    session[SESSION_ISSUED_KEY] = _utcnow().timestamp()
    session[SESSION_REMEMBER_KEY] = remember
    session[SESSION_EPOCH_KEY] = int(getattr(user, "session_epoch", 0) or 0)
    # A fresh, unguessable identifier per sign-in (`docs/18` ADR-047). It is
    # what lets logout disconnect exactly this browser's realtime sockets.
    session[SESSION_ID_KEY] = secrets.token_urlsafe(SESSION_ID_BYTES)


def end_session() -> None:
    """Destroy the current session and any user cached for it."""
    session.clear()
    g.pop(_USER_CACHE_KEY, None)


def session_timestamp_expired(issued: Any, lifetime: timedelta) -> bool:
    """Return ``True`` when ``issued`` is older than ``lifetime``."""
    if not isinstance(issued, int | float):
        return False
    return _utcnow().timestamp() - float(issued) > lifetime.total_seconds()


def session_expired() -> bool:
    """Return ``True`` when the session passed its absolute lifetime."""
    return session_timestamp_expired(session.get(SESSION_ISSUED_KEY), _absolute_lifetime())


def resolve_session_user(session_data: Any) -> Any | None:
    """Validate a signed session payload and return its user, or ``None``.

    This is the single authentication path shared by HTTP requests and the
    realtime handshake and revalidation (`docs/09` §2.2, `docs/18` ADR-040):
    it checks the absolute session lifetime, that the account still exists and
    is active, and that the stored ``session_epoch`` matches the database so a
    password change revokes the session. ``session_data`` is cleared when the
    payload is refused, so a stale cookie cannot be reused.
    """
    user_id = session_data.get(SESSION_USER_KEY)
    if not user_id:
        return None
    if session_timestamp_expired(session_data.get(SESSION_ISSUED_KEY), _absolute_lifetime()):
        session_data.clear()
        return None

    from app.extensions import db
    from app.models.user import User

    user = db.session.get(User, user_id)
    if user is None or not user.is_active:
        session_data.clear()
        return None
    if int(session_data.get(SESSION_EPOCH_KEY, 0) or 0) != int(user.session_epoch or 0):
        # The password changed (or sessions were revoked) after this cookie
        # was issued; the session is no longer valid (`docs/18` ADR-033).
        session_data.clear()
        return None
    return user


def get_current_user() -> Any | None:
    """Return the signed-in user for this request, or ``None``."""
    cached = g.get(_USER_CACHE_KEY)
    if cached is not None:
        # Only trust the cache while the session names the same user *and* the
        # same session epoch; a password change must invalidate it.
        same_user = session.get(SESSION_USER_KEY) == cached.id
        same_epoch = int(session.get(SESSION_EPOCH_KEY, 0) or 0) == int(cached.session_epoch or 0)
        if same_user and same_epoch:
            return cached
        g.pop(_USER_CACHE_KEY, None)

    user = resolve_session_user(session)
    if user is None:
        return None

    setattr(g, _USER_CACHE_KEY, user)
    return user


# --- access decorators -------------------------------------------------------


def _is_api_request() -> bool:
    return request.path.startswith("/api/")


def _unauthenticated() -> Any:
    if _is_api_request():
        raise AuthenticationRequired()
    return redirect(url_for("auth_pages.login_page"))


def _forbidden(message: str | None = None) -> Any:
    if _is_api_request():
        raise Forbidden(message)
    return render_template("403.html"), 403


def login_required(view: Callable[..., Any]) -> Callable[..., Any]:
    """Require an authenticated session."""

    @wraps(view)
    def wrapped(*args: Any, **kwargs: Any) -> Any:
        if get_current_user() is None:
            return _unauthenticated()
        return view(*args, **kwargs)

    return wrapped


def role_required(*roles: UserRole) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Require one of ``roles``; signed-out requests are handled as 401."""
    allowed = frozenset(roles)

    def decorator(view: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(view)
        def wrapped(*args: Any, **kwargs: Any) -> Any:
            user = get_current_user()
            if user is None:
                return _unauthenticated()
            if user.role not in allowed:
                return _forbidden("Your role does not permit this action.")
            return view(*args, **kwargs)

        return wrapped

    return decorator


# --- template helpers --------------------------------------------------------


def register_template_helpers(app: Flask) -> None:
    """Expose the signed-in user, permissions, and mode to every template."""

    @app.context_processor
    def _auth_context() -> dict[str, Any]:
        user = get_current_user()
        permissions = permissions_for(user.role) if user is not None else frozenset()
        return {
            "current_user": user,
            "current_permissions": permissions,
            "has_permission": permissions.__contains__,
            "app_mode": current_app.config.get("MODE", "demo"),
            "app_version": current_app.config.get("APP_VERSION", ""),
            "deployment_env": current_app.config.get("ENVIRONMENT", "development"),
            "dry_run": bool(current_app.config.get("DRY_RUN", True)),
            "real_actions_enabled": bool(current_app.config.get("REAL_RESPONSE_ENABLED", False)),
            "realtime_enabled": bool(current_app.config.get("REALTIME_ENABLED", False)),
        }
