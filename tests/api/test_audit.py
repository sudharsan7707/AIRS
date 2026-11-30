"""Audit API, filters, and append-only enforcement (`docs/18` ADR-025)."""

from __future__ import annotations

from app.domain.enums import UserRole
from app.extensions import db
from app.models.audit import AuditLog
from sqlalchemy import select


def test_audit_access_is_analyst_and_admin_only(client, make_user, login):
    make_user("admin", UserRole.ADMIN)
    make_user("ana", UserRole.ANALYST)
    make_user("view", UserRole.VIEWER)

    assert login("view").status_code == 200
    assert client.get("/api/v1/audit-logs").status_code == 403
    assert client.get("/audit-logs").status_code == 403

    assert login("ana").status_code == 200
    assert client.get("/api/v1/audit-logs").status_code == 200
    assert client.get("/audit-logs").status_code == 200


def test_sensitive_actions_are_audited_and_filterable(client, make_user, login, csrf_token):
    admin = make_user("admin", UserRole.ADMIN)
    assert login("admin").status_code == 200
    run = client.post(
        "/api/v1/simulator/run",
        json={"scenario": "auth_bruteforce", "count": 12, "seed": 42},
        headers={"X-CSRF-Token": csrf_token()},
    )
    assert run.status_code == 202

    client.patch(
        "/api/v1/settings",
        json={"response.kill_switch": True},
        headers={"X-CSRF-Token": csrf_token()},
    )
    incident_id = client.get("/api/v1/incidents").get_json()["data"][0]["id"]
    client.patch(
        f"/api/v1/incidents/{incident_id}",
        json={"status": "investigating"},
        headers={"X-CSRF-Token": csrf_token()},
    )

    listing = client.get("/api/v1/audit-logs").get_json()
    assert listing["pagination"]["total"] >= 2
    actions = {row["action"] for row in listing["data"]}
    assert {"incident.updated", "settings.updated"} <= actions

    incident_rows = client.get("/api/v1/audit-logs?entity_type=incident&outcome=success").get_json()
    assert incident_rows["pagination"]["total"] >= 1
    update_rows = [row for row in incident_rows["data"] if row["action"] == "incident.updated"]
    assert len(update_rows) == 1
    assert update_rows[0]["entity_id"] == incident_id
    assert update_rows[0]["request_id"]
    assert update_rows[0]["actor"]["id"] == admin.id

    assert client.get(f"/api/v1/audit-logs?actor_user_id={admin.id}").status_code == 200
    assert client.get("/api/v1/audit-logs?outcome=nope").status_code == 422
    assert client.get("/api/v1/audit-logs?bogus=1").status_code == 422


def test_audit_rows_are_append_only(app):
    with app.app_context():
        entry = AuditLog(
            actor_user_id=None,
            action="test.action",
            entity_type="system",
            outcome="success",
            details_json={},
        )
        db.session.add(entry)
        db.session.commit()

        entry.action = "test.changed"
        try:
            db.session.commit()
        except RuntimeError as exc:
            assert "append-only" in str(exc)
        else:  # pragma: no cover - the guard must always fire
            raise AssertionError("audit row update was not rejected")
        db.session.rollback()

        stored = db.session.execute(select(AuditLog)).scalar_one()
        db.session.delete(stored)
        try:
            db.session.commit()
        except RuntimeError as exc:
            assert "append-only" in str(exc)
        else:  # pragma: no cover
            raise AssertionError("audit row delete was not rejected")
        db.session.rollback()
        assert db.session.execute(select(AuditLog)).scalar_one().id == stored.id
