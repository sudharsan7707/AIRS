"""Typed settings, kill switch, and audit linkage (`docs/06` §9, ADR-014)."""

from __future__ import annotations

from app.domain.enums import UserRole
from app.extensions import db
from app.models.audit import AuditLog
from app.services import settings as settings_service
from sqlalchemy import select


def test_settings_are_admin_only(client, make_user, login):
    make_user("admin", UserRole.ADMIN)
    make_user("ana", UserRole.ANALYST)
    make_user("view", UserRole.VIEWER)

    assert login("view").status_code == 200
    assert client.get("/api/v1/settings").status_code == 403
    assert login("ana").status_code == 200
    assert client.get("/api/v1/settings").status_code == 403

    assert login("admin").status_code == 200
    response = client.get("/api/v1/settings")
    assert response.status_code == 200
    keys = {row["key"] for row in response.get_json()["data"]}
    assert {
        "response.kill_switch",
        "response.real_actions_enabled",
        "retention.events_days",
        "retention.audit_logs_days",
        "ui.polling_interval_seconds",
    } <= keys


def test_kill_switch_can_be_toggled_and_is_audited(client, make_user, login, csrf_token):
    make_user("admin", UserRole.ADMIN)
    assert login("admin").status_code == 200

    response = client.patch(
        "/api/v1/settings",
        json={"response.kill_switch": True},
        headers={"X-CSRF-Token": csrf_token()},
    )
    assert response.status_code == 200, response.get_json()
    assert settings_service.kill_switch_active() is True

    entry = db.session.execute(
        select(AuditLog).where(AuditLog.action == "settings.updated")
    ).scalar_one()
    assert entry.details_json["changed"] == [
        {"key": "response.kill_switch", "old": False, "new": True}
    ]
    assert entry.outcome.value == "success"

    unchanged = client.patch(
        "/api/v1/settings",
        json={"response.kill_switch": True},
        headers={"X-CSRF-Token": csrf_token()},
    )
    assert unchanged.status_code == 200
    assert unchanged.get_json()["changed"] == []


def test_wrong_types_unknown_keys_and_non_editable_keys_are_rejected(
    client, make_user, login, csrf_token
):
    make_user("admin", UserRole.ADMIN)
    assert login("admin").status_code == 200

    wrong_type = client.patch(
        "/api/v1/settings",
        json={"response.kill_switch": "true"},
        headers={"X-CSRF-Token": csrf_token()},
    )
    assert wrong_type.status_code == 422
    assert wrong_type.get_json()["error"]["details"][0]["field"] == "response.kill_switch"

    unknown = client.patch(
        "/api/v1/settings",
        json={"response.unknown": True},
        headers={"X-CSRF-Token": csrf_token()},
    )
    assert unknown.status_code == 422

    row = settings_service.get_setting("demo.label_required")
    row.is_editable = False
    db.session.commit()
    locked = client.patch(
        "/api/v1/settings",
        json={"demo.label_required": False},
        headers={"X-CSRF-Token": csrf_token()},
    )
    assert locked.status_code == 422
    assert locked.get_json()["error"]["details"][0]["field"] == "demo.label_required"


def test_settings_patch_requires_csrf(client, make_user, login):
    make_user("admin", UserRole.ADMIN)
    assert login("admin").status_code == 200
    response = client.patch("/api/v1/settings", json={"response.kill_switch": True})
    assert response.status_code == 403
    assert response.get_json()["error"]["code"] == "CSRF_ERROR"


def test_settings_page_is_read_only_for_non_admins(client, make_user, login):
    make_user("admin", UserRole.ADMIN)
    make_user("ana", UserRole.ANALYST)
    assert login("ana").status_code == 200
    page = client.get("/settings")
    assert page.status_code == 200
    assert b"Read-only view" in page.data

    assert login("admin").status_code == 200
    admin_page = client.get("/settings")
    assert admin_page.status_code == 200
    assert b"Read-only view" not in admin_page.data
