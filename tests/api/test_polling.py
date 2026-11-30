"""Polling interval delivery and clamping (`docs/06` §2.3, ADR-041).

The interval is read from `system_settings`, clamped to 5-60 seconds by the
server and again in the browser, and delivered through `GET /api/v1/auth/me`
because that response is already fetched once per page.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest
from app.domain.enums import UserRole
from app.extensions import db
from app.models.setting import SystemSetting
from app.services import settings as settings_service

ROOT = Path(__file__).resolve().parents[2]
REALTIME_DATA_JS = ROOT / "app" / "static" / "js" / "realtime_data.js"
NODE = shutil.which("node")


@pytest.fixture()
def admin_client(client, make_user, login):
    """Sign in an administrator."""
    make_user("poll-admin", UserRole.ADMIN)
    assert login("poll-admin").status_code == 200
    return client


def me(client) -> dict:
    """Return the authenticated `/auth/me` body."""
    response = client.get("/api/v1/auth/me")
    assert response.status_code == 200
    return response.get_json()


def patch(app, client, csrf_token, value):
    """PATCH the polling interval setting."""
    return client.patch(
        "/api/v1/settings",
        json={"ui.polling_interval_seconds": value},
        headers={"X-CSRF-Token": csrf_token()},
    )


def test_auth_me_delivers_the_polling_interval(admin_client):
    body = me(admin_client)

    assert body["settings"]["polling_interval_seconds"] == 10


def test_auth_me_is_not_cacheable(admin_client):
    # The response is per-user and carries capabilities, so a cache must not
    # retain it (`docs/06` §2.3).
    response = admin_client.get("/api/v1/auth/me")

    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "private, no-store"


@pytest.mark.parametrize("value", [4, 61, 0, 3600])
def test_out_of_range_interval_is_refused(app, admin_client, csrf_token, value):
    response = patch(app, admin_client, csrf_token, value)

    assert response.status_code == 422
    assert response.get_json()["error"]["code"] == "VALIDATION_ERROR"


@pytest.mark.parametrize("value", [5, 60, 17])
def test_interval_inside_the_range_is_accepted_and_delivered(app, admin_client, csrf_token, value):
    response = patch(app, admin_client, csrf_token, value)

    assert response.status_code == 200
    assert me(admin_client)["settings"]["polling_interval_seconds"] == value


@pytest.mark.parametrize(("stored", "effective"), [(2, 5), (300, 60), (45, 45)])
def test_delivered_value_is_clamped_even_if_storage_is_out_of_range(
    app, admin_client, stored, effective
):
    with app.app_context():
        row = db.session.get(SystemSetting, "ui.polling_interval_seconds")
        row.value_json = stored
        db.session.commit()

    assert me(admin_client)["settings"]["polling_interval_seconds"] == effective


def test_clamp_helper_is_bounded():
    assert settings_service.clamp_polling_interval(1) == 5
    assert settings_service.clamp_polling_interval(5) == 5
    assert settings_service.clamp_polling_interval(60) == 60
    assert settings_service.clamp_polling_interval(600) == 60
    assert settings_service.clamp_polling_interval("10") == 10
    assert settings_service.clamp_polling_interval(None) == 10


NODE_HARNESS = """
const fs = require("fs");
const vm = require("vm");
const context = {};
context.window = context;
vm.createContext(context);
vm.runInContext(fs.readFileSync(process.argv[2], "utf8"), context);
const factory = new Function("api", "return (" + process.argv[3] + ")(api);");
process.stdout.write(JSON.stringify(factory(context.AIRS.realtimeData)));
"""


def run_client(expression: str, tmp_path: Path):
    """Evaluate an expression against the real `realtime_data.js`."""
    script = tmp_path / "realtime.js"
    script.write_text(NODE_HARNESS, encoding="utf-8")
    completed = subprocess.run(
        [NODE, str(script), str(REALTIME_DATA_JS), expression],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    return json.loads(completed.stdout)


needs_node = pytest.mark.skipif(NODE is None, reason="Node.js is required for the client helpers.")


@needs_node
def test_client_clamps_the_interval_to_the_same_range(tmp_path):
    result = run_client(
        "(api) => [api.clampInterval(1), api.clampInterval(4), api.clampInterval(5),"
        " api.clampInterval(60), api.clampInterval(61), api.clampInterval(600),"
        " api.clampInterval(undefined), api.clampInterval('25')]",
        tmp_path,
    )

    assert result == [5, 5, 5, 60, 60, 60, 10, 25]


@needs_node
def test_client_backoff_bounds_and_retry_after(tmp_path):
    result = run_client(
        "(api) => ["
        " api.nextDelay({interval: 10, attempts: 1}),"
        " api.nextDelay({interval: 10, attempts: 2}),"
        " api.nextDelay({interval: 30, attempts: 4}),"
        " api.nextDelay({interval: 10, attempts: 1, retryAfter: 42}),"
        " api.nextDelay({interval: 10, attempts: 1, retryAfter: 1})]",
        tmp_path,
    )

    # 20s, then the 40s cap, then min(30 x 4, 60) = 60s; Retry-After wins.
    assert result == [20000, 40000, 60000, 42000, 5000]


@needs_node
def test_client_drains_full_pages_and_polls_only_in_fallback(tmp_path):
    result = run_client(
        "(api) => ({"
        " drainFull: api.shouldDrain(200, 200),"
        " drainPartial: api.shouldDrain(12, 200),"
        " pollLive: api.shouldPoll('live'),"
        " pollPolling: api.shouldPoll('polling'),"
        " pollDisconnected: api.shouldPoll('disconnected'),"
        " limitCap: api.clampLimit(9999)"
        "})",
        tmp_path,
    )

    assert result["drainFull"] is True
    assert result["drainPartial"] is False
    assert result["pollLive"] is False
    assert result["pollPolling"] is True
    assert result["pollDisconnected"] is True
    assert result["limitCap"] == 200


@needs_node
def test_client_stops_retrying_after_an_auth_refusal(tmp_path):
    result = run_client(
        "(api) => ({"
        " auth: api.shouldRetrySocket('REALTIME_AUTH_REQUIRED'),"
        " limit: api.shouldRetrySocket('REALTIME_CONNECTION_LIMIT'),"
        " origin: api.shouldRetrySocket('REALTIME_ORIGIN_REFUSED'),"
        " missing: api.shouldRetrySocket(undefined),"
        " pollAuth: api.shouldPoll('disconnected-auth')"
        "})",
        tmp_path,
    )

    assert result == {
        "auth": False,
        "limit": True,
        "origin": True,
        "missing": True,
        "pollAuth": False,
    }


@needs_node
def test_client_recovers_once_from_a_server_disconnect(tmp_path):
    result = run_client(
        "(api) => ({"
        " serverFirst: api.shouldReconnectAfterServerDisconnect('io server disconnect', false),"
        " serverAgain: api.shouldReconnectAfterServerDisconnect('io server disconnect', true),"
        " transport: api.shouldReconnectAfterServerDisconnect('transport close', false),"
        " client: api.shouldReconnectAfterServerDisconnect('io client disconnect', false),"
        " missing: api.shouldReconnectAfterServerDisconnect(undefined, false),"
        " delay: api.SERVER_RETRY_DELAY,"
        " stable: api.SERVER_STABLE_DELAY"
        "})",
        tmp_path,
    )

    # Exactly one controlled attempt per server-initiated namespace disconnect;
    # a transport failure keeps Socket.IO's own reconnect and the polling
    # fallback instead.
    assert result == {
        "serverFirst": True,
        "serverAgain": False,
        "transport": False,
        "client": False,
        "missing": False,
        "delay": 2000,
        "stable": 5000,
    }


@needs_node
def test_client_deduplicates_on_the_documented_key(tmp_path):
    result = run_client(
        "(api) => {"
        " var d = api.createDeduplicator(10);"
        " var change = {topic: 'incident.created', entity_type: 'incident', entity_id: 4,"
        " occurred_at: '2026-11-24T12:00:00Z'};"
        " return {first: d.add(change), second: d.add(change),"
        " distinct: d.add(Object.assign({}, change, {entity_id: 5})), size: d.size()};"
        "}",
        tmp_path,
    )

    assert result == {"first": True, "second": False, "distinct": True, "size": 2}
