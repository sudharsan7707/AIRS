"""Password change and server-side session invalidation (`docs/18` ADR-033)."""

from __future__ import annotations

from app.domain.enums import UserRole
from app.extensions import db
from app.models.audit import AuditLog
from app.models.user import User
from sqlalchemy import select
from tests.conftest import TEST_PASSWORD

NEW_PASSWORD = "a much longer replacement passphrase"


def test_change_password_requires_csrf_and_the_current_password(
    client, make_user, login, csrf_token
):
    make_user("admin", UserRole.ADMIN)
    assert login("admin").status_code == 200

    missing_csrf = client.post(
        "/api/v1/auth/change-password",
        json={"current_password": TEST_PASSWORD, "new_password": NEW_PASSWORD},
    )
    assert missing_csrf.status_code == 403
    assert missing_csrf.get_json()["error"]["code"] == "CSRF_ERROR"

    wrong = client.post(
        "/api/v1/auth/change-password",
        json={"current_password": "not the password", "new_password": NEW_PASSWORD},
        headers={"X-CSRF-Token": csrf_token()},
    )
    assert wrong.status_code == 401
    assert wrong.get_json()["error"]["code"] == "INVALID_CREDENTIALS"

    short = client.post(
        "/api/v1/auth/change-password",
        json={"current_password": TEST_PASSWORD, "new_password": "short"},
        headers={"X-CSRF-Token": csrf_token()},
    )
    assert short.status_code == 422
    assert short.get_json()["error"]["details"][0]["field"] == "new_password"

    unknown = client.post(
        "/api/v1/auth/change-password",
        json={
            "current_password": TEST_PASSWORD,
            "new_password": NEW_PASSWORD,
            "extra": True,
        },
        headers={"X-CSRF-Token": csrf_token()},
    )
    assert unknown.status_code == 422


def test_password_change_invalidates_other_sessions_but_keeps_the_current_one(
    app, client, make_user, login, csrf_token
):
    make_user("admin", UserRole.ADMIN)
    assert login("admin").status_code == 200
    old_cookie = client.get_cookie("airs_session").value

    # A second browser shares the old cookie before the change.
    other = client.application.test_client()
    other.set_cookie("airs_session", old_cookie)
    assert other.get("/api/v1/auth/me").status_code == 200

    changed = client.post(
        "/api/v1/auth/change-password",
        json={"current_password": TEST_PASSWORD, "new_password": NEW_PASSWORD},
        headers={"X-CSRF-Token": csrf_token()},
    )
    assert changed.status_code == 204

    # The current session was re-issued and still works.
    assert client.get("/api/v1/auth/me").status_code == 200
    # The captured old cookie no longer authenticates.
    stale = client.application.test_client()
    stale.set_cookie("airs_session", old_cookie)
    assert stale.get("/api/v1/auth/me").status_code == 401
    assert stale.get("/api/v1/dashboard/summary").status_code == 401

    # The new password works and the epoch was incremented.
    with app.app_context():
        user = db.session.execute(select(User)).scalar_one()
        assert user.session_epoch == 1
        assert user.check_password(NEW_PASSWORD)
        assert not user.check_password(TEST_PASSWORD)
        audit = (
            db.session.execute(select(AuditLog).where(AuditLog.action == "auth.password_changed"))
            .scalars()
            .all()
        )
        assert any(entry.outcome.value == "success" for entry in audit)
        assert all("password" not in str(entry.details_json).lower() for entry in audit)
