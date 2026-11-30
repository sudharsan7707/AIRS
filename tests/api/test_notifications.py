"""In-app notifications (`docs/06` §10, `docs/18` ADR-022)."""

from __future__ import annotations

from app.domain.enums import UserRole
from app.models.notification import Notification
from sqlalchemy import select


def test_incident_creation_notifies_each_active_user(client, make_user, login, csrf_token):
    make_user("admin", UserRole.ADMIN)
    make_user("ana", UserRole.ANALYST)
    make_user("view", UserRole.VIEWER)
    assert login("admin").status_code == 200
    response = client.post(
        "/api/v1/simulator/run",
        json={"scenario": "auth_bruteforce", "count": 12, "seed": 42},
        headers={"X-CSRF-Token": csrf_token()},
    )
    assert response.status_code == 202

    from app.extensions import db

    stored = list(db.session.execute(select(Notification)).scalars())
    assert len(stored) == 3
    assert {row.kind.value for row in stored} == {"incident_created"}
    assert all(row.entity_type == "incident" for row in stored)
    assert all(row.title.startswith("New high incident") for row in stored)


def test_unread_count_mark_read_and_owner_isolation(client, make_user, login, csrf_token):
    admin = make_user("admin", UserRole.ADMIN)
    other = make_user("second", UserRole.ADMIN)
    assert login("admin").status_code == 200
    client.post(
        "/api/v1/simulator/run",
        json={"scenario": "auth_bruteforce", "count": 12, "seed": 42},
        headers={"X-CSRF-Token": csrf_token()},
    )

    listing = client.get("/api/v1/notifications").get_json()
    assert listing["unread_count"] == 1
    assert len(listing["data"]) == 1
    notification_id = listing["data"][0]["id"]

    read = client.post(
        f"/api/v1/notifications/{notification_id}/read",
        headers={"X-CSRF-Token": csrf_token()},
    )
    assert read.status_code == 200
    assert read.get_json()["unread_count"] == 0
    assert read.get_json()["notification"]["read_at"] is not None

    # Another user's id is a 404, not a 403, so existence is not leaked.
    assert login("second").status_code == 200
    foreign = client.post(
        f"/api/v1/notifications/{notification_id}/read",
        headers={"X-CSRF-Token": csrf_token()},
    )
    assert foreign.status_code == 404

    # The admin's own read state survives the second sign-in.
    from app.extensions import db

    row = db.session.get(Notification, notification_id)
    assert row.user_id == admin.id
    assert other.id != admin.id


def test_read_all_and_filters(client, make_user, login, csrf_token):
    make_user("admin", UserRole.ADMIN)
    assert login("admin").status_code == 200
    client.post(
        "/api/v1/simulator/run",
        json={"scenario": "auth_bruteforce", "count": 12, "seed": 42},
        headers={"X-CSRF-Token": csrf_token()},
    )

    unread = client.get("/api/v1/notifications?unread_only=true").get_json()
    assert unread["unread_count"] == 1
    assert len(unread["data"]) == 1

    marked = client.post("/api/v1/notifications/read-all", headers={"X-CSRF-Token": csrf_token()})
    assert marked.status_code == 200
    assert marked.get_json()["updated"] == 1
    assert client.get("/api/v1/notifications?unread_only=true").get_json()["data"] == []

    assert client.get("/api/v1/notifications?limit=0").status_code == 422
    assert client.get("/api/v1/notifications?limit=500").status_code == 422
    assert client.get("/api/v1/notifications?bogus=1").status_code == 422
    assert client.get("/api/v1/notifications?unread_only=maybe").status_code == 422
    assert client.get("/api/v1/notifications/1/read").status_code == 422
