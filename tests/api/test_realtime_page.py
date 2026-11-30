"""Connection indicator and client transport wiring (`docs/06` §13.3).

The indicator is server-rendered in a truthful initial state and then owned by
`realtime.js`. These tests assert the rendered states, the vendored client being
loaded only when the transport is enabled, and the structural rules that
polling stops while a socket is live and resumes on disconnect.
"""

from __future__ import annotations

from pathlib import Path

from app.domain.enums import UserRole

ROOT = Path(__file__).resolve().parents[2]
REALTIME_JS = ROOT / "app" / "static" / "js" / "realtime.js"

TEST_PASSWORD = "correct horse battery staple"


def sign_in(app, username: str):
    """Create an administrator and sign in, returning the Flask test client."""
    from app.extensions import db
    from app.models.user import User

    with app.app_context():
        user = User(username=username, role=UserRole.ADMIN, is_active=True)
        user.set_password(TEST_PASSWORD)
        db.session.add(user)
        db.session.commit()

    client = app.test_client()
    token = client.get("/api/v1/auth/csrf").get_json()["csrf_token"]
    response = client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": TEST_PASSWORD},
        headers={"X-CSRF-Token": token},
    )
    assert response.status_code == 200
    return client


def test_indicator_starts_at_polling_when_realtime_is_disabled(app):
    client = sign_in(app, "indicator-poll")
    html = client.get("/").get_data(as_text=True)

    assert 'data-state="polling"' in html
    assert '<span class="connection__label">Polling</span>' in html
    assert "socket.io.min.js" not in html


def test_indicator_starts_disconnected_when_realtime_is_enabled(realtime_app):
    client = sign_in(realtime_app, "indicator-live")
    html = client.get("/").get_data(as_text=True)

    assert 'data-state="disconnected"' in html
    assert '<span class="connection__label">Disconnected</span>' in html
    assert "vendor/socketio/socket.io.min.js" in html


def test_every_signed_in_page_loads_the_shared_transport(app):
    client = sign_in(app, "indicator-shared")

    for page in ("/", "/incidents", "/analytics", "/settings"):
        html = client.get(page).get_data(as_text=True)
        assert "js/realtime_data.js" in html, page
        assert "js/realtime.js" in html, page
        assert 'id="realtime-config"' in html, page


def test_client_stops_polling_while_live_and_resumes_on_disconnect():
    source = REALTIME_JS.read_text(encoding="utf-8")

    connect_block = source.split('socket.on("connect"')[1].split('socket.on("change"')[0]
    disconnect_block = source.split('socket.on("disconnect"')[1].split('socket.on("connect_error"')[
        0
    ]

    assert "stopPolling()" in connect_block
    assert 'setState("live")' in connect_block
    assert "startPolling()" in disconnect_block
    assert 'setState("polling")' in disconnect_block
    assert 'setState("disconnected")' in source
    assert "document.hidden" in source
    assert "Retry-After" not in source  # the API client already exposes retryAfter
    assert "retryAfterSeconds" in source


def test_client_makes_one_controlled_reconnect_after_a_server_disconnect():
    source = REALTIME_JS.read_text(encoding="utf-8")
    disconnect_block = source.split('socket.on("disconnect"')[1].split('socket.on("connect_error"')[
        0
    ]
    connect_error_block = source.split('socket.on("connect_error"')[1].split("/* Public surface")[0]

    # A server-closed namespace gets one attempt; the allowance is re-armed
    # only after a connection has stayed live, so an immediately-closed
    # handshake can never produce a retry loop.
    connect_block = source.split('socket.on("connect"')[1].split('socket.on("change"')[0]
    assert 'socket.on("disconnect", function (reason)' in source
    assert "shouldReconnectAfterServerDisconnect(reason, state.serverRetry)" in disconnect_block
    assert "state.serverRetry = true" in disconnect_block
    assert "SERVER_RETRY_DELAY" in disconnect_block
    assert "armServerRetry()" in connect_block
    assert "SERVER_STABLE_DELAY" in source
    # An authentication failure still stops both transports.
    assert "authFailure();" in connect_error_block
    assert "shouldRetrySocket" in connect_error_block


def test_client_never_starts_a_socket_when_disabled():
    source = REALTIME_JS.read_text(encoding="utf-8")

    assert 'config.getAttribute("data-realtime-enabled") === "true"' in source
    assert "AIRS.realtime" in source
