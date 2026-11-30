"""Authenticated realtime namespace (`docs/06` §13.1, `docs/09` §2.2, ADR-040).

Every case drives the real Socket.IO namespace with the Flask test client's
cookies, so the handshake exercises the same session validation as HTTP.
Connection tracking, revalidation, topic authorization, owner-only notification
delivery and the read-only surface are asserted directly.
"""

from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from urllib.parse import quote

import pytest
from app.domain.enums import NotificationKind, UserRole
from app.extensions import db
from app.models.incident import Incident
from app.models.notification import Notification
from app.models.user import User
from app.realtime import events as realtime_events
from app.realtime import socket as realtime_socket
from app.realtime.publisher import PENDING_KEY, NullPublisher, get_publisher, publish
from app.realtime.registry import Connection, ConnectionRegistry
from app.realtime.socket import (
    MAX_MESSAGES_PER_WINDOW,
    RATE_LIMITED_CODE,
    REFUSAL_AUTH,
    REFUSAL_LIMIT,
    REFUSAL_ORIGIN,
    connection_registry,
    revalidate_connections,
)
from socketio.exceptions import ConnectionRefusedError
from sqlalchemy import select
from sqlalchemy.exc import OperationalError

NAMESPACE = "/realtime"
TEST_PASSWORD = "correct horse battery staple"


def create_user(app, username: str, role: UserRole = UserRole.ADMIN, is_active: bool = True) -> int:
    """Persist a user and return its id (the instance would outlive its session)."""
    with app.app_context():
        user = User(username=username, role=role, is_active=is_active)
        user.set_password(TEST_PASSWORD)
        db.session.add(user)
        db.session.commit()
        return user.id


def sign_in(app, username: str):
    """Sign in through the real endpoint and return the Flask test client."""
    client = app.test_client()
    token = client.get("/api/v1/auth/csrf").get_json()["csrf_token"]
    response = client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": TEST_PASSWORD},
        headers={"X-CSRF-Token": token},
    )
    assert response.status_code == 200
    return client


def connect(app, flask_client=None, **kwargs):
    """Open the realtime namespace with (or without) a signed-in cookie."""
    return app.extensions["airs_socketio"].test_client(
        app, namespace=NAMESPACE, flask_test_client=flask_client, **kwargs
    )


def received(sio_client):
    """Return the client's received frames on the realtime namespace."""
    return [frame for frame in sio_client.get_received(NAMESPACE)]


def changes(sio_client):
    """Return only change frames."""
    return [frame for frame in received(sio_client) if frame["name"] == "change"]


# --- authentication ---------------------------------------------------------


def test_anonymous_connection_is_refused(realtime_app):
    sio = connect(realtime_app)

    assert sio.is_connected(NAMESPACE) is False
    assert len(connection_registry(realtime_app)) == 0


def test_valid_session_is_accepted(realtime_app):
    create_user(realtime_app, "rt-admin")
    flask_client = sign_in(realtime_app, "rt-admin")

    sio = connect(realtime_app, flask_client)

    assert sio.is_connected(NAMESPACE) is True
    assert len(connection_registry(realtime_app)) == 1


def test_expired_session_is_refused(realtime_app):
    create_user(realtime_app, "rt-admin")
    flask_client = sign_in(realtime_app, "rt-admin")
    with flask_client.session_transaction() as session:
        session["issued_at"] = (datetime.now(UTC) - timedelta(days=8)).timestamp()

    sio = connect(realtime_app, flask_client)

    assert sio.is_connected(NAMESPACE) is False


def test_inactive_user_is_refused(realtime_app):
    user_id = create_user(realtime_app, "rt-inactive")
    flask_client = sign_in(realtime_app, "rt-inactive")
    with realtime_app.app_context():
        row = db.session.get(User, user_id)
        row.is_active = False
        db.session.commit()

    assert connect(realtime_app, flask_client).is_connected(NAMESPACE) is False


def test_stale_session_epoch_is_invalidated_on_revalidation(realtime_app):
    user_id = create_user(realtime_app, "rt-epoch")
    flask_client = sign_in(realtime_app, "rt-epoch")
    sio = connect(realtime_app, flask_client)
    assert sio.is_connected(NAMESPACE) is True

    with realtime_app.app_context():
        row = db.session.get(User, user_id)
        row.session_epoch = int(row.session_epoch or 0) + 1
        db.session.commit()

    removed = revalidate_connections(realtime_app)

    assert len(removed) == 1
    assert len(connection_registry(realtime_app)) == 0
    assert sio.is_connected(NAMESPACE) is False


def test_revalidation_fails_closed_when_the_database_errors(realtime_app, monkeypatch):
    create_user(realtime_app, "rt-db-error")
    flask_client = sign_in(realtime_app, "rt-db-error")
    sio = connect(realtime_app, flask_client)
    assert sio.is_connected(NAMESPACE) is True

    class BrokenSession:
        def get(self, *_args, **_kwargs):
            raise OperationalError("SELECT 1", {}, Exception("database unavailable"))

        def rollback(self):
            return None

    # A connection whose session cannot be re-derived is not proven valid, so
    # revalidation must drop it instead of keeping it alive (L2).
    monkeypatch.setattr(realtime_socket, "db", SimpleNamespace(session=BrokenSession()))

    removed = revalidate_connections(realtime_app)

    assert len(removed) == 1
    assert len(connection_registry(realtime_app)) == 0
    assert sio.is_connected(NAMESPACE) is False


def test_refusals_carry_a_machine_readable_code():
    for reason, code in (
        ("origin", REFUSAL_ORIGIN),
        ("session", REFUSAL_AUTH),
        ("connection_limit", REFUSAL_LIMIT),
    ):
        with pytest.raises(ConnectionRefusedError) as caught:
            realtime_socket._refuse_connection(reason)

        assert caught.value.error_args["data"] == {"code": code}


def test_logout_disconnects_the_session(realtime_app):
    create_user(realtime_app, "rt-logout")
    flask_client = sign_in(realtime_app, "rt-logout")
    sio = connect(realtime_app, flask_client)
    assert sio.is_connected(NAMESPACE) is True

    token = flask_client.get("/api/v1/auth/csrf").get_json()["csrf_token"]
    response = flask_client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": token})

    assert response.status_code == 204
    assert len(connection_registry(realtime_app)) == 0
    assert sio.is_connected(NAMESPACE) is False


def test_password_change_disconnects_existing_connections(realtime_app):
    create_user(realtime_app, "rt-password")
    flask_client = sign_in(realtime_app, "rt-password")
    sio = connect(realtime_app, flask_client)
    assert sio.is_connected(NAMESPACE) is True

    token = flask_client.get("/api/v1/auth/csrf").get_json()["csrf_token"]
    response = flask_client.post(
        "/api/v1/auth/change-password",
        json={"current_password": TEST_PASSWORD, "new_password": "a much longer passphrase"},
        headers={"X-CSRF-Token": token},
    )

    assert response.status_code == 204
    assert len(connection_registry(realtime_app)) == 0
    assert sio.is_connected(NAMESPACE) is False


def test_old_session_cookie_cannot_reconnect_after_a_password_change(realtime_app):
    """The one controlled reconnect the client may attempt is refused.

    A password change advances the epoch and re-issues the *current* browser's
    cookie; the pre-change value — what any other tab would present on its
    single reconnect attempt — no longer authenticates.
    """
    create_user(realtime_app, "rt-reconnect")
    flask_client = sign_in(realtime_app, "rt-reconnect")
    stale_cookie = flask_client.get_cookie("airs_session")
    assert stale_cookie is not None

    token = flask_client.get("/api/v1/auth/csrf").get_json()["csrf_token"]
    response = flask_client.post(
        "/api/v1/auth/change-password",
        json={"current_password": TEST_PASSWORD, "new_password": "a much longer passphrase"},
        headers={"X-CSRF-Token": token},
    )
    assert response.status_code == 204

    stale_client = realtime_app.test_client()
    stale_client.set_cookie("airs_session", stale_cookie.value)

    assert connect(realtime_app, stale_client).is_connected(NAMESPACE) is False
    assert len(connection_registry(realtime_app)) == 0


def test_namespace_messages_are_rate_limited_per_connection(realtime_app):
    create_user(realtime_app, "rt-throttle")
    sio = connect(realtime_app, sign_in(realtime_app, "rt-throttle"))

    for _ in range(MAX_MESSAGES_PER_WINDOW + 1):
        sio.emit("subscribe", {"topics": ["incident.created"]}, namespace=NAMESPACE)

    codes = [frame["args"][0]["code"] for frame in received(sio) if frame["name"] == "error"]
    assert codes == [RATE_LIMITED_CODE]


def test_message_budget_is_a_fixed_window():
    registry = ConnectionRegistry()
    registry.register(
        Connection(sid="budget", user_id=1, session_id="s", session_epoch=0, issued_at=0.0)
    )

    assert registry.allow_message("budget", limit=2, window=10, now=100.0) is True
    assert registry.allow_message("budget", limit=2, window=10, now=100.5) is True
    assert registry.allow_message("budget", limit=2, window=10, now=100.9) is False
    # A new window resets the budget.
    assert registry.allow_message("budget", limit=2, window=10, now=110.2) is True
    # An unknown connection is never allowed a frame.
    assert registry.allow_message("missing", limit=2, window=10, now=100.0) is False


def test_source_status_frame_and_feed_share_one_timestamp(realtime_app):
    """Overlapping socket and polling updates use the persisted timestamp."""
    create_user(realtime_app, "rt-source-sync")
    flask_client = sign_in(realtime_app, "rt-source-sync")
    token = flask_client.get("/api/v1/auth/csrf").get_json()["csrf_token"]
    created = flask_client.post(
        "/api/v1/sources",
        json={"name": "sync-source", "source_type": "simulator", "mode": "demo"},
        headers={"X-CSRF-Token": token},
    )
    assert created.status_code == 201
    source_id = created.get_json()["source"]["id"]

    sio = connect(realtime_app, flask_client)
    sio.emit("subscribe", {"topics": ["source.status"]}, namespace=NAMESPACE)

    token = flask_client.get("/api/v1/auth/csrf").get_json()["csrf_token"]
    updated = flask_client.patch(
        f"/api/v1/sources/{source_id}",
        json={"status": "disabled"},
        headers={"X-CSRF-Token": token},
    )
    assert updated.status_code == 200

    frames = [
        frame["args"][0] for frame in changes(sio) if frame["args"][0].get("entity_id") == source_id
    ]
    assert len(frames) == 1

    since = (datetime.now(UTC) - timedelta(minutes=1)).isoformat().replace("+00:00", "Z")
    feed = flask_client.get(f"/api/v1/stream/changes?since={quote(since, safe='')}")
    assert feed.status_code == 200
    record = next(
        item
        for item in feed.get_json()["data"]
        if item["topic"] == "source.status"
        and item["entity_id"] == source_id
        and item["occurred_at"] == frames[0]["occurred_at"]
    )

    # Same timestamp means the documented deduplication key is identical, so a
    # browser that sees both transports delivers the change once.
    assert (
        record["topic"],
        record["entity_type"],
        record["entity_id"],
        record["occurred_at"],
    ) == (
        frames[0]["topic"],
        frames[0]["entity_type"],
        frames[0]["entity_id"],
        frames[0]["occurred_at"],
    )


def test_at_most_five_connections_per_user(realtime_app):
    create_user(realtime_app, "rt-five")
    flask_client = sign_in(realtime_app, "rt-five")

    clients = [connect(realtime_app, flask_client) for _ in range(6)]

    assert all(client.is_connected(NAMESPACE) for client in clients[:5])
    assert clients[5].is_connected(NAMESPACE) is False
    assert len(connection_registry(realtime_app)) == 5


def test_foreign_origin_is_refused(realtime_app):
    create_user(realtime_app, "rt-origin")
    flask_client = sign_in(realtime_app, "rt-origin")

    sio = connect(realtime_app, flask_client, headers={"Origin": "http://evil.example"})

    assert sio.is_connected(NAMESPACE) is False
    assert len(connection_registry(realtime_app)) == 0


def test_same_origin_is_accepted(realtime_app):
    create_user(realtime_app, "rt-same-origin")
    flask_client = sign_in(realtime_app, "rt-same-origin")

    sio = connect(realtime_app, flask_client, headers={"Origin": "http://localhost"})

    assert sio.is_connected(NAMESPACE) is True


# --- topic authorization ----------------------------------------------------


def test_authorized_subscription_is_accepted(realtime_app):
    create_user(realtime_app, "rt-sub")
    flask_client = sign_in(realtime_app, "rt-sub")
    sio = connect(realtime_app, flask_client)

    sio.emit("subscribe", {"topics": ["incident.created", "response.updated"]}, namespace=NAMESPACE)

    assert connection_registry(realtime_app).all()[0].topics == {
        "incident.created",
        "response.updated",
    }


def test_unknown_topic_is_refused(realtime_app):
    create_user(realtime_app, "rt-unknown")
    flask_client = sign_in(realtime_app, "rt-unknown")
    sio = connect(realtime_app, flask_client)

    sio.emit("subscribe", {"topics": ["incident.deleted"]}, namespace=NAMESPACE)

    assert connection_registry(realtime_app).all()[0].topics == set()
    assert any(frame["name"] == "error" for frame in received(sio))


def test_unauthorized_subscription_is_refused(realtime_app, monkeypatch):
    create_user(realtime_app, "rt-viewer", role=UserRole.VIEWER)
    flask_client = sign_in(realtime_app, "rt-viewer")
    sio = connect(realtime_app, flask_client)

    # A capability the viewer does not hold, as an administrator-only topic
    # would be (`docs/14` acceptance criteria).
    monkeypatch.setitem(realtime_events.TOPIC_PERMISSIONS, "source.status", "settings.edit")
    sio.emit("subscribe", {"topics": ["source.status"]}, namespace=NAMESPACE)

    assert connection_registry(realtime_app).all()[0].topics == set()
    assert any(frame["name"] == "error" for frame in received(sio))


def test_notification_is_delivered_only_to_its_owner(realtime_app):
    owner_id = create_user(realtime_app, "rt-owner")
    create_user(realtime_app, "rt-other")
    owner_client = connect(realtime_app, sign_in(realtime_app, "rt-owner"))
    other_client = connect(realtime_app, sign_in(realtime_app, "rt-other"))
    owner_client.emit("subscribe", {"topics": ["notification.created"]}, namespace=NAMESPACE)
    other_client.emit("subscribe", {"topics": ["notification.created"]}, namespace=NAMESPACE)

    with realtime_app.app_context():
        from app.services import notifications as notifications_service

        notifications_service.notify(
            [owner_id],
            kind=NotificationKind.SYSTEM,
            title="Owner only",
            message="Only the owning user may receive this.",
        )
        db.session.commit()

    owner_frames = changes(owner_client)
    assert len(owner_frames) == 1
    assert owner_frames[0]["args"][0]["topic"] == "notification.created"
    assert changes(other_client) == []


def test_frames_carry_no_sensitive_fields(realtime_app):
    create_user(realtime_app, "rt-payload")
    sio = connect(realtime_app, sign_in(realtime_app, "rt-payload"))
    sio.emit("subscribe", {"topics": ["notification.created"]}, namespace=NAMESPACE)

    with realtime_app.app_context():
        from app.services import notifications as notifications_service

        notifications_service.notify(
            [1],
            kind=NotificationKind.SYSTEM,
            title="Bounded",
            message="No raw payload.",
        )
        db.session.commit()

    frame = changes(sio)[0]["args"][0]
    assert set(frame) <= set(realtime_events.ALLOWED_PAYLOAD_FIELDS)
    for forbidden in ("title", "message", "raw_payload", "attributes", "host_name", "token"):
        assert forbidden not in frame


def test_namespace_is_read_only(realtime_app):
    create_user(realtime_app, "rt-readonly", role=UserRole.ADMIN)
    sio = connect(realtime_app, sign_in(realtime_app, "rt-readonly"))

    sio.emit("incident.update", {"id": 1, "status": "resolved"}, namespace=NAMESPACE)

    errors = [frame for frame in received(sio) if frame["name"] == "error"]
    assert errors and errors[0]["args"][0]["code"] == "REALTIME_READ_ONLY"
    with realtime_app.app_context():
        assert db.session.execute(select(Incident)).scalars().all() == []


# --- publisher and transaction behaviour ------------------------------------


def test_null_publisher_emits_nothing(app):
    with app.app_context():
        publisher = get_publisher()
        assert isinstance(publisher, NullPublisher)
        assert publisher.enabled is False
        publish(realtime_events.INCIDENT_CREATED, entity_type="incident", entity_id=1)
        assert db.session.info.get(PENDING_KEY) is None
        db.session.commit()
        assert isinstance(get_publisher(), NullPublisher)


def test_event_is_not_emitted_before_the_commit(realtime_app):
    create_user(realtime_app, "rt-commit")
    sio = connect(realtime_app, sign_in(realtime_app, "rt-commit"))
    sio.emit("subscribe", {"topics": ["notification.created"]}, namespace=NAMESPACE)

    with realtime_app.app_context():
        from app.services import notifications as notifications_service

        notifications_service.notify(
            [1], kind=NotificationKind.SYSTEM, title="Pending", message="Not committed yet."
        )
        assert sio.is_connected(NAMESPACE) is True
        # Nothing has reached the client while the transaction is open.
        assert changes(sio) == []
        db.session.commit()

    assert len(changes(sio)) == 1


def test_rollback_emits_no_event(realtime_app):
    create_user(realtime_app, "rt-rollback")
    sio = connect(realtime_app, sign_in(realtime_app, "rt-rollback"))
    sio.emit("subscribe", {"topics": ["notification.created"]}, namespace=NAMESPACE)

    with realtime_app.app_context():
        from app.services import notifications as notifications_service

        notifications_service.notify(
            [1], kind=NotificationKind.SYSTEM, title="Rolled back", message="Never durable."
        )
        db.session.rollback()

    assert changes(sio) == []


def test_publisher_failure_does_not_undo_a_committed_operation(realtime_app, monkeypatch):
    create_user(realtime_app, "rt-failure")
    flask_client = sign_in(realtime_app, "rt-failure")

    publisher = get_publisher()
    with realtime_app.app_context():
        assert publisher.enabled is True

        def _explode(_change):
            raise RuntimeError("transport down")

        monkeypatch.setattr(publisher, "emit", _explode)
        from app.services import notifications as notifications_service

        notifications_service.notify(
            [1], kind=NotificationKind.SYSTEM, title="Durable", message="Commit survives."
        )
        db.session.commit()
        rows = db.session.execute(select(Notification)).scalars().all()

    assert len(rows) == 1
    # The request still succeeds: only the notification channel failed.
    assert flask_client.get("/api/v1/notifications").status_code == 200


def test_socket_publisher_emits_only_allowlisted_events(realtime_app):
    publisher = get_publisher()
    assert publisher.enabled is True

    with pytest.raises(ValueError):
        realtime_events.ChangeEvent(topic="incident.deleted", entity_type="incident", entity_id=1)


# --- registry ---------------------------------------------------------------


def test_connection_limit_is_five_per_user():
    registry = ConnectionRegistry()

    for index in range(5):
        assert registry.register(
            Connection(
                sid=f"s{index}",
                user_id=7,
                session_id="session",
                session_epoch=0,
                issued_at=time.time(),
            )
        )
    assert (
        registry.register(
            Connection(
                sid="s6", user_id=7, session_id="session", session_epoch=0, issued_at=time.time()
            )
        )
        is False
    )
    assert registry.count_for_user(7) == 5


def test_realtime_health_reports_the_attached_transport(realtime_app):
    body = realtime_app.test_client().get("/api/v1/health").get_json()

    assert body["components"]["realtime"]["status"] == "ok"
    assert body["components"]["realtime"]["transport"] == "socket"
    assert body["components"]["realtime"]["websockets_enabled"] is True


def test_disabled_realtime_reports_polling_only(client):
    components = client.get("/api/v1/health").get_json()["components"]

    assert components["realtime"]["status"] == "disabled"
    assert components["realtime"]["transport"] == "polling"
    assert components["realtime"]["websockets_enabled"] is False
