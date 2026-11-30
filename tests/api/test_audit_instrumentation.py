"""M5 audit instrumentation for auth, simulator, incidents, and sources.

Every test asserts the durable `audit_logs` row, not the process log, and none
of them expects a credential or raw event payload in `details_json`.
"""

from __future__ import annotations

import json

from app.domain.enums import UserRole
from app.extensions import db
from app.models.audit import AuditLog
from app.models.source import DataSource
from sqlalchemy import select

WRONG_PASSWORD = "definitely-not-the-password"


def rows_for(action: str) -> list[AuditLog]:
    return list(
        db.session.execute(select(AuditLog).where(AuditLog.action == action)).scalars().all()
    )


def run_scenario(client, csrf_token, *, seed: int, count: int = 12):
    return client.post(
        "/api/v1/simulator/run",
        json={"scenario": "auth_bruteforce", "count": count, "seed": seed},
        headers={"X-CSRF-Token": csrf_token()},
    )


def test_successful_login_is_audited_without_credentials(client, make_user, login):
    user = make_user("audit-admin", UserRole.ADMIN)
    assert login("audit-admin").status_code == 200

    entries = rows_for("auth.login")
    assert len(entries) == 1
    entry = entries[0]
    assert entry.actor_user_id == user.id
    assert entry.entity_type == "user"
    assert entry.entity_id == user.id
    assert entry.outcome.value == "success"
    assert entry.details_json["username"] == "audit-admin"
    assert "password" not in json.dumps(entry.details_json).lower()


def test_failed_logins_are_audited_without_credentials(client, make_user, login, csrf_token):
    known = make_user("audit-known", UserRole.ANALYST)
    client.get("/api/v1/auth/csrf")

    wrong = client.post(
        "/api/v1/auth/login",
        json={"username": "audit-known", "password": WRONG_PASSWORD},
        headers={"X-CSRF-Token": csrf_token()},
    )
    unknown = client.post(
        "/api/v1/auth/login",
        json={"username": "audit-nobody", "password": WRONG_PASSWORD},
        headers={"X-CSRF-Token": csrf_token()},
    )
    assert wrong.status_code == 401
    assert unknown.status_code == 401

    entries = rows_for("auth.login_failed")
    assert len(entries) == 2
    by_username = {entry.details_json["username"]: entry for entry in entries}
    assert by_username["audit-known"].entity_id == known.id
    assert by_username["audit-known"].outcome.value == "failure"
    assert by_username["audit-known"].details_json["reason"] == "invalid_credentials"
    assert by_username["audit-nobody"].entity_id is None
    assert by_username["audit-nobody"].details_json["reason"] == "unknown_user"

    for entry in entries:
        serialised = json.dumps(entry.details_json).lower()
        assert WRONG_PASSWORD not in serialised
        assert "password" not in serialised
        assert "session" not in serialised
    assert client.get("/api/v1/auth/me").status_code == 401


def test_logout_is_audited(client, make_user, login, csrf_token):
    user = make_user("audit-logout", UserRole.ADMIN)
    assert login("audit-logout").status_code == 200
    assert (
        client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf_token()}).status_code
        == 204
    )

    entries = rows_for("auth.logout")
    assert len(entries) == 1
    assert entries[0].actor_user_id == user.id
    assert entries[0].entity_id == user.id
    assert client.get("/api/v1/audit-logs").status_code == 401


def test_simulator_run_is_audited_as_synthetic(client, make_user, login, csrf_token):
    user = make_user("audit-sim", UserRole.ADMIN)
    assert login("audit-sim").status_code == 200
    response = run_scenario(client, csrf_token, seed=17)
    assert response.status_code == 202
    run_id = response.get_json()["run_id"]

    entries = rows_for("simulator.run")
    assert len(entries) == 1
    entry = entries[0]
    assert entry.actor_user_id == user.id
    assert entry.entity_type == "simulator"
    assert entry.details_json["run_id"] == run_id
    assert entry.details_json["scenario"] == "auth_bruteforce"
    assert entry.details_json["seed"] == 17
    assert entry.details_json["events_created"] == 12
    assert entry.details_json["synthetic"] is True
    assert entry.details_json["detections_created"] == 1


def test_incident_creation_correlation_and_closure_are_audited(
    client, make_user, login, csrf_token
):
    make_user("audit-incidents", UserRole.ADMIN)
    assert login("audit-incidents").status_code == 200

    first = run_scenario(client, csrf_token, seed=31)
    assert first.status_code == 202
    assert first.get_json()["detections_created"] == 1

    created = rows_for("incident.created")
    assert len(created) == 1
    created_entry = created[0]
    assert created_entry.entity_type == "incident"
    assert created_entry.details_json["rule_key"] == "repeated_auth_failures"
    assert created_entry.details_json["events_added"] >= 10
    assert created_entry.details_json["synthetic"] is True
    assert created_entry.details_json["event_ids"]
    incident_id = created_entry.entity_id

    second = run_scenario(client, csrf_token, seed=32)
    assert second.status_code == 202

    correlated = rows_for("incident.correlated")
    assert correlated, "additional evidence must record incident.correlated"
    assert all(entry.entity_id == incident_id for entry in correlated)
    assert any(entry.details_json["events_added"] >= 1 for entry in correlated)
    repeated = [entry for entry in correlated if entry.details_json.get("deduplicated") is True]
    assert repeated, "events suppressed by rule dedupe must still be audited"

    patch = client.patch(
        f"/api/v1/incidents/{incident_id}",
        json={"status": "investigating"},
        headers={"X-CSRF-Token": csrf_token()},
    )
    assert patch.status_code == 200
    assert (
        client.patch(
            f"/api/v1/incidents/{incident_id}",
            json={"status": "resolved", "reason": "Validated the simulated remediation."},
            headers={"X-CSRF-Token": csrf_token()},
        ).status_code
        == 200
    )

    closed = rows_for("incident.closed")
    assert len(closed) == 1
    assert closed[0].entity_id == incident_id
    assert closed[0].outcome.value == "success"
    assert closed[0].details_json["closure_reason"] == "Validated the simulated remediation."
    assert closed[0].details_json["previous_status"] == "investigating"

    timeline = client.get(f"/api/v1/incidents/{incident_id}/timeline").get_json()["data"]
    actions = {entry["action"] for entry in timeline if entry["type"] == "audit"}
    assert {"incident.created", "incident.correlated", "incident.closed"} <= actions


def test_source_lifecycle_is_audited_without_tokens(client, make_user, login, csrf_token):
    make_user("audit-sources", UserRole.ADMIN)
    assert login("audit-sources").status_code == 200

    created = client.post(
        "/api/v1/sources",
        json={"name": "audit-collector", "source_type": "file_log", "mode": "demo"},
        headers={"X-CSRF-Token": csrf_token()},
    )
    assert created.status_code == 201
    payload = created.get_json()
    source_id = payload["source"]["id"]
    first_token = payload["token"]

    assert (
        client.patch(
            f"/api/v1/sources/{source_id}",
            json={"status": "disabled"},
            headers={"X-CSRF-Token": csrf_token()},
        ).status_code
        == 200
    )
    rotated = client.post(
        f"/api/v1/sources/{source_id}/token/rotate",
        headers={"X-CSRF-Token": csrf_token()},
    )
    assert rotated.status_code == 200
    second_token = rotated.get_json()["token"]
    assert (
        client.delete(
            f"/api/v1/sources/{source_id}/token",
            headers={"X-CSRF-Token": csrf_token()},
        ).status_code
        == 204
    )

    expected = {
        "source.created",
        "source.updated",
        "source.token_rotated",
        "source.token_revoked",
    }
    entries = [
        entry
        for entry in rows_for("source.created")
        + rows_for("source.updated")
        + rows_for("source.token_rotated")
        + rows_for("source.token_revoked")
    ]
    assert {entry.action for entry in entries} == expected
    assert all(entry.entity_type == "data_source" for entry in entries)
    assert all(entry.entity_id == source_id for entry in entries)

    updated = rows_for("source.updated")[0]
    assert updated.details_json["changed"]["status"] == {
        "previous": "active",
        "current": "disabled",
    }
    # Scalar fields are recorded; configuration contents are not.
    assert "configuration_json" not in updated.details_json

    for entry in entries:
        serialised = json.dumps(entry.details_json)
        assert first_token not in serialised
        assert second_token not in serialised
        assert "token_hash" not in serialised
        assert "password" not in serialised.lower()

    source = db.session.get(DataSource, source_id)
    assert source is not None
    assert source.token_hash is None


def test_viewer_cannot_read_audit_or_perform_restricted_mutations(
    client, make_user, login, csrf_token
):
    make_user("audit-viewer", UserRole.VIEWER)
    assert login("audit-viewer").status_code == 200

    assert client.get("/api/v1/audit-logs").status_code == 403
    assert client.get("/audit-logs").status_code == 403
    assert client.get("/api/v1/settings").status_code == 403
    assert (
        client.post(
            "/api/v1/sources",
            json={"name": "viewer-source", "source_type": "file_log", "mode": "demo"},
            headers={"X-CSRF-Token": csrf_token()},
        ).status_code
        == 403
    )
    assert run_scenario(client, csrf_token, seed=1, count=5).status_code == 403
    # The viewer's own sign-in is still audited; analysts/admins may read it.
    assert len(rows_for("auth.login")) == 1
