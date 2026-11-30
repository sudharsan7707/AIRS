"""Authentication endpoints and the login page (`docs/06` §2).

CSRF uses the double-submit pattern (`docs/18` ADR-005): `GET …/auth/csrf`
returns a token and sets the non-HttpOnly ``airs_csrf`` cookie; every mutation
must echo the token in ``X-CSRF-Token``. Login is throttled to ten attempts
per minute per IP (`docs/09` §1.1, ADR-024).

Wrong username and wrong password produce the same 401 body, so the endpoint
does not reveal which accounts exist. No password or hash is ever returned.
"""

from __future__ import annotations

from datetime import UTC, datetime

from flask import (
    Blueprint,
    Response,
    current_app,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import generate_csrf
from sqlalchemy import select

from app.core.errors import (
    AuthenticationRequired,
    Forbidden,
    InvalidCredentials,
    ValidationError,
)
from app.core.headers import no_store
from app.core.limits import MAX_USERNAME_LENGTH
from app.core.security import (
    PasswordPolicyError,
    end_session,
    get_current_user,
    login_required,
    permissions_for,
    start_session,
    validate_password,
)
from app.domain.schemas import serialize_user, validate_login_payload
from app.extensions import db, limiter
from app.models.user import User
from app.realtime import socket as realtime_socket
from app.services import audit as audit_service
from app.services import settings as settings_service

api_bp = Blueprint("auth_api", __name__)
pages_bp = Blueprint("auth_pages", __name__)

DEFAULT_LOGIN_LIMIT = "10 per minute"


def _set_csrf_cookie(response: Response, token: str) -> Response:
    response.set_cookie(
        current_app.config.get("CSRF_COOKIE_NAME", "airs_csrf"),
        token,
        httponly=False,
        samesite="Lax",
        secure=bool(current_app.config.get("SESSION_COOKIE_SECURE", False)),
        path="/",
    )
    return response


def _login_limit() -> str:
    return current_app.config.get("LOGIN_RATE_LIMIT", DEFAULT_LOGIN_LIMIT)


def _record_failed_login(
    username: str, *, reason: str, outcome: str = "failure", user: User | None = None
) -> None:
    """Audit a refused attempt without ever storing the credential.

    The attempted username is a safe identifier: it is already supplied by the
    caller, it is truncated to the documented account-name limit, and no
    password, hash, cookie, or token is included.
    """
    audit_service.record(
        "auth.login_failed",
        entity_type="user",
        entity_id=user.id if user is not None else None,
        outcome=outcome,
        details={"username": username[:MAX_USERNAME_LENGTH], "reason": reason},
        actor_user_id=user.id if user is not None else None,
    )
    db.session.commit()


@api_bp.get("/auth/csrf")
def issue_csrf() -> Response:
    """Issue a CSRF token and mirror it into the readable cookie.

    Flask-WTF caches the token on ``g``. After login the session is replaced,
    so a cached token would no longer be bound to the session it validates
    against; the cache is cleared so the token always matches the current
    session (`docs/06` §2.4: the client fetches a token again after login).
    """
    g.pop(current_app.config.get("WTF_CSRF_FIELD_NAME", "csrf_token"), None)
    token = generate_csrf()
    return _set_csrf_cookie(jsonify({"csrf_token": token}), token)


@api_bp.post("/auth/login")
@limiter.limit(_login_limit, key_func=get_remote_address)
def login():
    """Authenticate a user and start a session."""
    username, password, remember = validate_login_payload(request.get_json(silent=True))

    user = db.session.execute(select(User).where(User.username == username)).scalar_one_or_none()

    if user is None:
        _record_failed_login(username, reason="unknown_user")
        current_app.logger.warning(
            "login failed", extra={"action": "auth.login_failed", "outcome": "failure"}
        )
        raise InvalidCredentials()

    if not user.is_active:
        _record_failed_login(username, reason="inactive_account", outcome="denied", user=user)
        current_app.logger.warning(
            "login refused for inactive account",
            extra={"action": "auth.login_failed", "outcome": "denied"},
        )
        raise Forbidden("This account is inactive.")

    if not user.check_password(password):
        _record_failed_login(username, reason="invalid_credentials", user=user)
        current_app.logger.warning(
            "login failed", extra={"action": "auth.login_failed", "outcome": "failure"}
        )
        raise InvalidCredentials()

    user.last_login_at = datetime.now(UTC)
    audit_service.record(
        "auth.login",
        entity_type="user",
        entity_id=user.id,
        details={"username": user.username, "remember": remember},
        actor_user_id=user.id,
    )
    db.session.commit()

    start_session(user, remember=remember)
    current_app.logger.info(
        "login succeeded",
        extra={"action": "auth.login", "outcome": "success", "actor_user_id": user.id},
    )
    return jsonify({"user": serialize_user(user)})


@api_bp.post("/auth/logout")
def logout():
    """Clear the session. Idempotent."""
    user = get_current_user()
    if user is not None:
        audit_service.record(
            "auth.logout",
            entity_type="user",
            entity_id=user.id,
            details={"username": user.username},
            actor_user_id=user.id,
        )
        db.session.commit()
        current_app.logger.info("logout", extra={"action": "auth.logout", "actor_user_id": user.id})
    # Drop this browser's realtime sockets before the cookie is cleared; the
    # server-side disconnect is what makes logout take effect immediately
    # (`docs/09` §2.2, `docs/18` ADR-040).
    realtime_socket.disconnect_session(session.get("sid"))
    end_session()
    return "", 204


@api_bp.get("/auth/me")
def me():
    """Return the signed-in user and the capabilities their role grants."""
    user = get_current_user()
    if user is None:
        raise AuthenticationRequired()
    return no_store(
        jsonify(
            {
                "user": serialize_user(user),
                "permissions": sorted(permissions_for(user.role)),
                # `docs/06` §2.3, ADR-041: the effective polling interval,
                # clamped to 5-60 seconds before it leaves the server.
                "settings": {
                    "polling_interval_seconds": settings_service.polling_interval_seconds()
                },
            }
        )
    )


@api_bp.post("/auth/change-password")
@login_required
def change_password():
    """Change the caller's password and invalidate other sessions.

    The session epoch is incremented, so every other browser cookie stops
    authenticating immediately; the current session is re-issued so the user
    who just changed the password stays signed in (`docs/18` ADR-033).
    """
    user = get_current_user()
    if user is None:
        raise AuthenticationRequired()

    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        raise ValidationError(details=[{"field": "body", "reason": "must be a JSON object"}])
    unknown = sorted(set(body) - {"current_password", "new_password"})
    if unknown:
        raise ValidationError(
            details=[{"field": name, "reason": "is not accepted"} for name in unknown]
        )

    current = body.get("current_password")
    new = body.get("new_password")
    if not isinstance(current, str) or not current:
        raise ValidationError(details=[{"field": "current_password", "reason": "is required"}])
    if not isinstance(new, str) or not new:
        raise ValidationError(details=[{"field": "new_password", "reason": "is required"}])
    if not user.check_password(current):
        audit_service.record(
            "auth.password_changed",
            entity_type="user",
            entity_id=user.id,
            outcome="denied",
            details={"reason": "current password incorrect"},
            actor_user_id=user.id,
        )
        db.session.commit()
        raise InvalidCredentials("The current password is incorrect.")
    try:
        validate_password(new)
    except PasswordPolicyError as exc:
        raise ValidationError(details=[{"field": "new_password", "reason": str(exc)}]) from exc

    user.set_password(new)
    user.session_epoch = int(user.session_epoch or 0) + 1
    db.session.commit()

    audit_service.record(
        "auth.password_changed",
        entity_type="user",
        entity_id=user.id,
        details={"sessions_invalidated": True},
        actor_user_id=user.id,
    )
    db.session.commit()

    # Every socket of this user was authenticated at the old epoch, so none of
    # them may keep receiving frames (`docs/18` ADR-035/ADR-040).
    realtime_socket.disconnect_user(user.id)

    start_session(user, remember=bool(session.get("remember", False)))
    current_app.logger.info(
        "password changed",
        extra={"action": "auth.password_changed", "actor_user_id": user.id},
    )
    return "", 204


@pages_bp.get("/login")
def login_page():
    """Render the sign-in page, or leave when already signed in."""
    if get_current_user() is not None:
        return redirect(url_for("pages_dashboard.overview"))
    return render_template("auth/login.html")
