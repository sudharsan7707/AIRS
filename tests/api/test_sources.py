"""Source registration and collector-token lifecycle (`docs/06` §6, ADR-016)."""

from __future__ import annotations

from app.core.security import hash_source_token
from app.domain.enums import UserRole
from app.extensions import db
from app.models.source import DataSource
from sqlalchemy import select


def create_source(client, csrf_token, **overrides):
    body = {"name": "lab-collector", "source_type": "file_log", "mode": "demo"}
    body.update(overrides)
    return client.post(
        "/api/v1/sources",
        json=body,
        headers={"X-CSRF-Token": csrf_token()},
    )


def test_admin_can_register_a_source_and_sees_the_token_once(
    app, client, make_user, login, csrf_token
):
    make_user("root", UserRole.ADMIN)
    assert login("root").status_code == 200

    response = create_source(client, csrf_token)

    assert response.status_code == 201
    payload = response.get_json()
    token = payload["token"]
    assert token.startswith("airs_src_")
    assert payload["source"]["token_prefix"] == token[:12]
    assert payload["source"]["has_token"] is True

    source = db.session.execute(select(DataSource)).scalar_one()
    assert source.token_hash == hash_source_token(token, app.config["SECRET_KEY"])
    assert source.token_hash != token

    listing = client.get("/api/v1/sources").get_json()["data"][0]
    assert "token" not in listing
    assert "token_hash" not in listing
    assert listing["token_prefix"] == token[:12]


def test_non_admin_cannot_register_a_source(client, make_user, login, csrf_token):
    make_user("ana", UserRole.ANALYST)
    assert login("ana").status_code == 200

    response = create_source(client, csrf_token)

    assert response.status_code == 403
    assert response.get_json()["error"]["code"] == "FORBIDDEN"


def test_duplicate_source_name_is_a_conflict(client, make_user, login, csrf_token):
    make_user("root", UserRole.ADMIN)
    assert login("root").status_code == 200

    assert create_source(client, csrf_token).status_code == 201
    second = create_source(client, csrf_token)

    assert second.status_code == 409
    assert second.get_json()["error"]["code"] == "CONFLICT"


def test_unknown_source_type_is_rejected(client, make_user, login, csrf_token):
    make_user("root", UserRole.ADMIN)
    assert login("root").status_code == 200

    response = create_source(client, csrf_token, source_type="mainframe")

    assert response.status_code == 422
    assert any(
        detail["field"] == "source_type" for detail in response.get_json()["error"]["details"]
    )


def test_rotation_replaces_the_token_immediately(client, make_user, login, csrf_token):
    make_user("root", UserRole.ADMIN)
    assert login("root").status_code == 200

    created = create_source(client, csrf_token).get_json()
    old_token = created["token"]
    source_id = created["source"]["id"]

    rotated = client.post(
        f"/api/v1/sources/{source_id}/token/rotate",
        headers={"X-CSRF-Token": csrf_token()},
    )
    assert rotated.status_code == 200
    new_token = rotated.get_json()["token"]
    assert new_token != old_token

    old_attempt = client.post(
        "/api/v1/events/ingest",
        json={"event_type": "authentication.failure", "occurred_at": "2026-11-14T10:00:00Z"},
        headers={"Authorization": f"Bearer {old_token}"},
    )
    assert old_attempt.status_code == 401

    new_attempt = client.post(
        "/api/v1/events/ingest",
        json={"event_type": "authentication.failure", "occurred_at": "2026-11-14T10:00:00Z"},
        headers={"Authorization": f"Bearer {new_token}"},
    )
    assert new_attempt.status_code == 201


def test_revocation_stops_ingestion_and_retains_the_source(client, make_user, login, csrf_token):
    make_user("root", UserRole.ADMIN)
    assert login("root").status_code == 200

    created = create_source(client, csrf_token).get_json()
    token = created["token"]
    source_id = created["source"]["id"]

    revoked = client.delete(
        f"/api/v1/sources/{source_id}/token",
        headers={"X-CSRF-Token": csrf_token()},
    )
    assert revoked.status_code == 204

    attempt = client.post(
        "/api/v1/events/ingest",
        json={"event_type": "authentication.failure", "occurred_at": "2026-11-14T10:00:00Z"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert attempt.status_code == 401
    assert db.session.get(DataSource, source_id) is not None

    listing = client.get("/api/v1/sources").get_json()["data"][0]
    assert listing["has_token"] is False
    assert listing["token_revoked_at"] is not None


def test_disabling_a_source_blocks_ingestion_immediately(client, make_user, login, csrf_token):
    make_user("root", UserRole.ADMIN)
    assert login("root").status_code == 200

    created = create_source(client, csrf_token).get_json()
    token = created["token"]
    source_id = created["source"]["id"]

    updated = client.patch(
        f"/api/v1/sources/{source_id}",
        json={"status": "disabled"},
        headers={"X-CSRF-Token": csrf_token()},
    )
    assert updated.status_code == 200
    assert updated.get_json()["source"]["status"] == "disabled"

    attempt = client.post(
        "/api/v1/events/ingest",
        json={"event_type": "authentication.failure", "occurred_at": "2026-11-14T10:00:00Z"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert attempt.status_code == 403
    assert attempt.get_json()["error"]["code"] == "SOURCE_DISABLED"


def test_patch_rejects_fields_that_are_not_editable(client, make_user, login, csrf_token):
    make_user("root", UserRole.ADMIN)
    assert login("root").status_code == 200
    source_id = create_source(client, csrf_token).get_json()["source"]["id"]

    response = client.patch(
        f"/api/v1/sources/{source_id}",
        json={"token_hash": "abc"},
        headers={"X-CSRF-Token": csrf_token()},
    )

    assert response.status_code == 422
    assert any(
        detail["field"] == "token_hash" for detail in response.get_json()["error"]["details"]
    )


def test_missing_source_returns_404(client, make_user, login, csrf_token):
    make_user("root", UserRole.ADMIN)
    assert login("root").status_code == 200

    response = client.post(
        "/api/v1/sources/999/token/rotate",
        headers={"X-CSRF-Token": csrf_token()},
    )

    assert response.status_code == 404


def test_viewers_can_read_the_source_list(client, make_user, login):
    make_user("view", UserRole.VIEWER)
    assert login("view").status_code == 200

    response = client.get("/api/v1/sources")

    assert response.status_code == 200
    assert response.get_json() == {"data": []}


def test_source_creation_requires_csrf(client, make_user, login):
    make_user("root", UserRole.ADMIN)
    assert login("root").status_code == 200

    response = client.post(
        "/api/v1/sources",
        json={"name": "no-csrf", "source_type": "file_log", "mode": "demo"},
    )

    assert response.status_code == 403
    assert response.get_json()["error"]["code"] == "CSRF_ERROR"
