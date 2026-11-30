"""Permission matrix and access-control decorator tests (`docs/09` §2.1, ADR-032)."""

from __future__ import annotations

from app.core.security import login_required, permissions_for, role_required
from app.domain.enums import UserRole


def test_viewer_permissions_are_read_only():
    permissions = permissions_for(UserRole.VIEWER)

    assert "dashboard.view" in permissions
    assert "events.attributes" not in permissions
    assert "audit.view" not in permissions
    assert "response.approve" not in permissions
    assert "settings.edit" not in permissions


def test_analyst_gains_investigation_capabilities_but_not_approval():
    permissions = permissions_for(UserRole.ANALYST)

    assert "audit.view" in permissions
    assert "response.propose" in permissions
    assert "exports.incidents" in permissions
    assert "response.approve" not in permissions
    assert "users.manage" not in permissions


def test_admin_holds_every_documented_capability():
    permissions = permissions_for(UserRole.ADMIN)

    for capability in (
        "events.raw",
        "response.approve",
        "sources.manage",
        "rules.edit",
        "policies.edit",
        "settings.edit",
        "simulator.run",
        "demo.reset",
        "exports.audit",
        "users.manage",
    ):
        assert capability in permissions


def test_admin_permissions_include_viewer_and_analyst_capabilities():
    assert permissions_for(UserRole.VIEWER) <= permissions_for(UserRole.ADMIN)
    assert permissions_for(UserRole.ANALYST) <= permissions_for(UserRole.ADMIN)


def test_role_required_blocks_the_wrong_role_on_an_api_route(app, client, make_user, login):
    @app.get("/api/v1/_test/admin-only")
    @role_required(UserRole.ADMIN)
    def _admin_only():
        return {"ok": True}

    make_user("val", UserRole.VIEWER)
    assert login("val").status_code == 200

    response = client.get("/api/v1/_test/admin-only")

    assert response.status_code == 403
    assert response.get_json()["error"]["code"] == "FORBIDDEN"


def test_role_required_allows_a_matching_role(app, client, make_user, login):
    @app.get("/api/v1/_test/admin-only")
    @role_required(UserRole.ADMIN)
    def _admin_only():
        return {"ok": True}

    make_user("root", UserRole.ADMIN)
    assert login("root").status_code == 200

    response = client.get("/api/v1/_test/admin-only")

    assert response.status_code == 200
    assert response.get_json() == {"ok": True}


def test_login_required_returns_401_for_api_requests(app, client):
    @app.get("/api/v1/_test/private")
    @login_required
    def _private():
        return {"ok": True}

    response = client.get("/api/v1/_test/private")

    assert response.status_code == 401
    assert response.get_json()["error"]["code"] == "AUTHENTICATION_REQUIRED"


def test_login_required_redirects_page_requests(app, client):
    @app.get("/_test/private-page")
    @login_required
    def _private_page():
        return "private"

    response = client.get("/_test/private-page")

    assert response.status_code == 302
    assert "/login" in response.headers["Location"]
