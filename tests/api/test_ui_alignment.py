"""M6 UI alignment pass (`docs/13` §1, §2, §4, §8).

These tests cover the behaviours added in the alignment pass: the monitoring
page's subscription to the shared transport, the Overview panels that read
persisted aggregates, the approval confirmation's policy information, the
admin-only demo controls, the public health disclosure, and the effective
real-execution indicator.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest
from app.domain.enums import ResponseStatus, UserRole
from app.extensions import db

ROOT = Path(__file__).resolve().parents[2]
JS = ROOT / "app" / "static" / "js"
REALTIME_DATA_JS = JS / "realtime_data.js"
NODE = shutil.which("node")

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


def source(name: str) -> str:
    """Return one application script's source text."""
    return (JS / name).read_text(encoding="utf-8")


def run_realtime_data(expression: str, tmp_path: Path):
    """Evaluate an expression against the pure realtime helper module."""
    if NODE is None:
        pytest.skip("node is not installed")
    script = tmp_path / "harness.js"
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


def test_should_refresh_events_matches_detection_changes(tmp_path):
    result = run_realtime_data(
        "(api) => ({"
        "created: api.shouldRefreshEvents({topic: 'incident.created'}),"
        "updated: api.shouldRefreshEvents({topic: 'incident.updated'}),"
        "notification: api.shouldRefreshEvents({topic: 'notification.created'}),"
        "source: api.shouldRefreshEvents({topic: 'source.status'}),"
        "missing: api.shouldRefreshEvents(null)"
        "})",
        tmp_path,
    )

    assert result == {
        "created": True,
        "updated": True,
        "notification": False,
        "source": False,
        "missing": False,
    }


def test_monitoring_page_subscribes_to_the_shared_transport(client, make_user, login):
    make_user("view", UserRole.VIEWER)
    assert login("view").status_code == 200

    body = client.get("/monitoring").get_data(as_text=True)
    script = source("monitoring.js")

    assert "Milestone 6" not in body
    assert "shared transport" in body
    assert "AIRS.realtime.onChange" in script
    assert "shouldRefreshEvents" in script
    # No timer of its own: polling is the shared transport's fallback.
    assert "setInterval" not in script
    # Bursts are coalesced and an in-flight request is never overlapped.
    assert "REFRESH_DEBOUNCE_MS" in script
    assert "silent: true" in script
    assert "pending" in script


def test_overview_panels_read_persisted_aggregates(client, make_user, login):
    make_user("view", UserRole.VIEWER)
    assert login("view").status_code == 200

    body = client.get("/").get_data(as_text=True)
    script = source("dashboard.js")

    assert 'id="response-actions"' in body
    assert "Response actions by status" in body
    assert "All time" in body
    assert 'AIRS.request("/api/v1/dashboard/source-health")' in script
    assert "payload.response_actions" in script
    assert "No response actions have been proposed yet." in script
    assert "health_reason" in script
    assert 'AIRS.request("/api/v1/sources")' not in script


def test_summary_returns_every_persisted_action_status(client, make_user, login):
    make_user("view", UserRole.VIEWER)
    assert login("view").status_code == 200

    body = client.get("/api/v1/dashboard/summary").get_json()

    assert body["response_actions_available"] is True
    assert set(body["response_actions"]) == {status.value for status in ResponseStatus}
    assert all(value == 0 for value in body["response_actions"].values())


def test_approval_dialog_shows_policy_and_expected_effect():
    script = source("responses.js")

    assert "ACTION_EFFECTS" in script
    assert '"Policy: "' in script
    assert "rationale.policy_key" in script
    assert "action.policy_version" in script
    assert '"Expected effect: "' in script
    assert "Dry run — approving records a simulated result" in script
    assert "Approval required — this action does not run until you confirm" in script


def test_demo_controls_are_admin_only(client, make_user, login):
    make_user("root", UserRole.ADMIN)
    assert login("root").status_code == 200

    body = client.get("/settings").get_data(as_text=True)

    assert 'id="simulator-form"' in body
    assert 'id="sim-scenario"' in body
    assert 'id="demo-reset-form"' in body
    assert 'id="demo-reset-confirm"' in body
    assert "RESET_DEMO_DATA" in body
    assert "tag tag--synthetic" in body

    script = source("settings.js")
    assert '"/api/v1/simulator/run"' in script
    assert '"/api/v1/simulator/reset"' in script
    assert "confirmInput.value.trim() !== RESET_CONFIRMATION" in script


def test_demo_controls_are_absent_for_read_only_roles(client, make_user, login):
    make_user("val", UserRole.VIEWER)
    assert login("val").status_code == 200

    body = client.get("/settings").get_data(as_text=True)

    assert 'id="simulator-form"' not in body
    assert 'id="demo-reset-form"' not in body
    assert "RESET_DEMO_DATA" not in body


def test_public_health_report_does_not_expose_connection_counts(client):
    realtime = client.get("/api/v1/health").get_json()["components"]["realtime"]

    assert "connections" not in realtime
    assert set(realtime) <= {"status", "transport", "websockets_enabled", "detail"}


def test_real_execution_status_requires_both_switches(app, client, make_user, login):
    make_user("root", UserRole.ADMIN)
    assert login("root").status_code == 200

    def status() -> str:
        body = client.get("/settings").get_data(as_text=True)
        marker = 'id="real-execution-status">'
        start = body.index(marker) + len(marker)
        return body[start : body.index("<", start)]

    # Defaults: environment refuses real execution and the database switch is off.
    assert status() == "Disabled"

    # Environment allows it, the database half still refuses.
    app.config["DRY_RUN"] = False
    app.config["REAL_RESPONSE_ENABLED"] = True
    assert status() == "Disabled"

    # Both halves allow it.
    with app.app_context():
        from app.services import settings as settings_service

        settings_service.update_setting(settings_service.REAL_ACTIONS_KEY, True)
        db.session.commit()
    assert status() == "Enabled"

    # The kill switch blocks execution even when both switches are on.
    with app.app_context():
        from app.services import settings as settings_service

        settings_service.update_setting(settings_service.KILL_SWITCH_KEY, True)
        db.session.commit()
    assert status() == "Disabled"

    # Turning the environment flag back on refuses again.
    app.config["DRY_RUN"] = True
    assert status() == "Disabled"
