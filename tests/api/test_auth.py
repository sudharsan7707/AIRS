"""Authentication endpoint tests (`docs/06` §2, `docs/09` §1.1, `docs/18` ADR-005/006)."""

from __future__ import annotations

from app.domain.enums import UserRole
from app.extensions import db
from tests.conftest import TEST_PASSWORD

WRONG_PASSWORD = "definitely-not-the-password"


def test_csrf_endpoint_issues_token_and_readable_cookie(client):
    response = client.get("/api/v1/auth/csrf")

    assert response.status_code == 200
    token = response.get_json()["csrf_token"]
    assert isinstance(token, str) and token

    set_cookies = response.headers.getlist("Set-Cookie")
    csrf_cookie = next(cookie for cookie in set_cookies if cookie.startswith("airs_csrf="))
    # The CSRF cookie must be readable by the client so it can echo the token.
    assert "HttpOnly" not in csrf_cookie
    assert "SameSite=Lax" in csrf_cookie


def test_login_starts_a_session_and_returns_the_user(client, csrf_token, make_user):
    make_user("alice", UserRole.ADMIN)

    response = client.post(
        "/api/v1/auth/login",
        json={"username": "alice", "password": TEST_PASSWORD, "remember": True},
        headers={"X-CSRF-Token": csrf_token()},
    )

    assert response.status_code == 200
    body = response.get_json()
    assert body["user"]["username"] == "alice"
    assert body["user"]["role"] == "admin"
    assert body["user"]["is_active"] is True
    assert "password_hash" not in response.get_data(as_text=True)

    set_cookies = response.headers.getlist("Set-Cookie")
    session_cookie = next(cookie for cookie in set_cookies if cookie.startswith("airs_session="))
    assert "HttpOnly" in session_cookie
    assert "SameSite=Lax" in session_cookie


def test_login_records_last_login(client, csrf_token, make_user):
    user = make_user("bob", UserRole.ANALYST)
    assert user.last_login_at is None

    client.post(
        "/api/v1/auth/login",
        json={"username": "bob", "password": TEST_PASSWORD},
        headers={"X-CSRF-Token": csrf_token()},
    )

    db.session.refresh(user)
    assert user.last_login_at is not None


def test_wrong_password_and_unknown_user_are_indistinguishable(client, csrf_token, make_user):
    make_user("carol", UserRole.VIEWER)

    wrong_password = client.post(
        "/api/v1/auth/login",
        json={"username": "carol", "password": WRONG_PASSWORD},
        headers={"X-CSRF-Token": csrf_token()},
    )
    unknown_user = client.post(
        "/api/v1/auth/login",
        json={"username": "nobody-here", "password": WRONG_PASSWORD},
        headers={"X-CSRF-Token": csrf_token()},
    )

    assert wrong_password.status_code == unknown_user.status_code == 401
    assert wrong_password.get_json()["error"]["code"] == "INVALID_CREDENTIALS"
    assert unknown_user.get_json()["error"]["code"] == "INVALID_CREDENTIALS"
    assert (
        wrong_password.get_json()["error"]["message"] == unknown_user.get_json()["error"]["message"]
    )


def test_inactive_account_is_refused(client, csrf_token, make_user):
    make_user("dave", UserRole.VIEWER, is_active=False)

    response = client.post(
        "/api/v1/auth/login",
        json={"username": "dave", "password": TEST_PASSWORD},
        headers={"X-CSRF-Token": csrf_token()},
    )

    assert response.status_code == 403
    assert response.get_json()["error"]["code"] == "FORBIDDEN"


def test_login_without_csrf_token_is_refused(client, make_user):
    make_user("erin", UserRole.VIEWER)

    response = client.post(
        "/api/v1/auth/login",
        json={"username": "erin", "password": TEST_PASSWORD},
    )

    assert response.status_code == 403
    assert response.get_json()["error"]["code"] == "CSRF_ERROR"


def test_login_validation_reports_the_field(client, csrf_token):
    response = client.post(
        "/api/v1/auth/login",
        json={"username": "frank"},
        headers={"X-CSRF-Token": csrf_token()},
    )

    assert response.status_code == 422
    body = response.get_json()["error"]
    assert body["code"] == "VALIDATION_ERROR"
    assert any(detail["field"] == "password" for detail in body["details"])


def test_me_requires_a_session(client):
    response = client.get("/api/v1/auth/me")

    assert response.status_code == 401
    assert response.get_json()["error"]["code"] == "AUTHENTICATION_REQUIRED"


def test_me_returns_permissions_for_the_role(client, make_user, login):
    make_user("gina", UserRole.ADMIN)

    assert login("gina").status_code == 200
    body = client.get("/api/v1/auth/me").get_json()

    assert body["user"]["username"] == "gina"
    assert "settings.edit" in body["permissions"]
    assert "response.approve" in body["permissions"]


def test_viewer_permissions_exclude_admin_capabilities(client, make_user, login):
    make_user("harry", UserRole.VIEWER)

    assert login("harry").status_code == 200
    permissions = client.get("/api/v1/auth/me").get_json()["permissions"]

    assert "dashboard.view" in permissions
    assert "audit.view" not in permissions
    assert "settings.edit" not in permissions


def test_logout_clears_the_session(client, make_user, login, csrf_token):
    make_user("ivy", UserRole.ANALYST)
    assert login("ivy").status_code == 200

    response = client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf_token()})

    assert response.status_code == 204
    assert client.get("/api/v1/auth/me").status_code == 401


def test_logout_is_idempotent(client, make_user, login, csrf_token):
    make_user("jane", UserRole.ADMIN)
    assert login("jane").status_code == 200

    assert (
        client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf_token()}).status_code
        == 204
    )
    assert (
        client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf_token()}).status_code
        == 204
    )


def test_expired_absolute_session_is_rejected(client, make_user, login):
    make_user("kate", UserRole.ADMIN)
    assert login("kate").status_code == 200

    with client.session_transaction() as session:
        session["issued_at"] = 0  # 1970 — far beyond the seven-day absolute lifetime

    assert client.get("/api/v1/auth/me").status_code == 401


def test_login_is_rate_limited(limited_app):
    from tests.conftest import create_user

    create_user("throttled-admin", role=UserRole.ADMIN)
    client = limited_app.test_client()

    for attempt in range(10):
        token = client.get("/api/v1/auth/csrf").get_json()["csrf_token"]
        response = client.post(
            "/api/v1/auth/login",
            json={"username": "throttled-admin", "password": TEST_PASSWORD},
            headers={"X-CSRF-Token": token},
        )
        assert response.status_code == 200, f"attempt {attempt + 1} returned {response.status_code}"

    token = client.get("/api/v1/auth/csrf").get_json()["csrf_token"]
    blocked = client.post(
        "/api/v1/auth/login",
        json={"username": "throttled-admin", "password": TEST_PASSWORD},
        headers={"X-CSRF-Token": token},
    )

    assert blocked.status_code == 429
    assert blocked.headers.get("Retry-After")
    assert blocked.get_json()["error"]["code"] == "RATE_LIMITED"
