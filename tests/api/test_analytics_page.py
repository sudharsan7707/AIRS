"""Analytics page and chart mapping (`docs/13` §5, `docs/14` Milestone 6 Stage 4).

The page itself is a static shell driven by `app/static/js/analytics.js`; the
API payloads are translated by the pure `app/static/js/analytics_data.js`. Those
tests assert the shell, the vendored asset and the mapping contract, and the
mapping is exercised with Node when it is available so the chart values and
accessible table values are checked against the real payload shape.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from app.domain.enums import UserRole

ROOT = Path(__file__).resolve().parents[2]
STATIC = ROOT / "app" / "static"
VENDOR = STATIC / "vendor" / "chartjs"
ANALYTICS_JS = STATIC / "js" / "analytics.js"
ANALYTICS_DATA_JS = STATIC / "js" / "analytics_data.js"
NODE = shutil.which("node")

PANEL_KEYS = ("trends", "rule-frequency", "false-positives", "response-outcomes")
ENDPOINTS = {
    "/api/v1/dashboard/trends",
    "/api/v1/analytics/rule-frequency",
    "/api/v1/analytics/false-positives",
    "/api/v1/analytics/response-outcomes",
}

TREND_PAYLOAD = {
    "range": "24h",
    "bucket": "hour",
    "points": [
        {"bucket_start": "2026-11-24T10:00:00Z", "events": 4, "incidents": 1},
        {"bucket_start": "2026-11-24T11:00:00Z", "events": 0, "incidents": 2},
    ],
}

RULE_PAYLOAD = {
    "range": "24h",
    "since": "2026-11-23T12:00:00Z",
    "total": 5,
    "results": [
        {
            "rule_id": 1,
            "rule_key": "auth_failures",
            "name": "Repeated authentication failures",
            "rule_version": 1,
            "count": 3,
        },
        {
            "rule_id": 1,
            "rule_key": "auth_failures",
            "name": "Repeated authentication failures",
            "rule_version": 2,
            "count": 2,
        },
    ],
}

FALSE_POSITIVE_PAYLOAD = {
    "range": "7d",
    "since": "2026-11-17T00:00:00Z",
    "total": 3,
    "by_bucket": [
        {"bucket_start": "2026-11-23T00:00:00Z", "count": 2},
        {"bucket_start": "2026-11-24T00:00:00Z", "count": 1},
    ],
    "by_rule": [
        {"rule_key": "port_scan", "count": 2},
        {"rule_key": "unknown", "count": 1},
    ],
}

OUTCOME_PAYLOAD = {
    "range": "24h",
    "since": "2026-11-23T12:00:00Z",
    "total": 4,
    "by_status": {
        "proposed": 0,
        "pending_approval": 1,
        "approved": 0,
        "rejected": 1,
        "queued": 0,
        "running": 0,
        "succeeded": 2,
        "failed": 0,
        "cancelled": 0,
    },
    "by_action_type": {"containment.simulate": 3, "denylist.add_ip": 1},
}


# --- page shell -------------------------------------------------------------


def test_analytics_page_requires_login(client):
    response = client.get("/analytics")

    assert response.status_code == 302
    assert "/login" in response.headers["Location"]


def test_viewer_can_open_the_analytics_page(client, make_user, login):
    make_user("view", UserRole.VIEWER)
    assert login("view").status_code == 200

    response = client.get("/analytics")
    body = response.get_data(as_text=True)

    assert response.status_code == 200
    assert 'id="analytics-root"' in body
    assert 'id="analytics-range"' in body
    for key in PANEL_KEYS:
        assert f'id="panel-{key}"' in body
        assert f'id="{key}-body"' in body


def test_analytics_page_offers_the_documented_ranges(client, make_user, login):
    make_user("view", UserRole.VIEWER)
    assert login("view").status_code == 200

    body = client.get("/analytics").get_data(as_text=True)

    for value in ("1h", "24h", "7d", "30d"):
        assert f'<option value="{value}"' in body


def test_analytics_page_loads_chartjs_only_from_local_static(client, make_user, login):
    make_user("view", UserRole.VIEWER)
    assert login("view").status_code == 200

    body = client.get("/analytics").get_data(as_text=True)
    sources = re.findall(r'<script src="([^"]+)"', body)

    assert "/static/vendor/chartjs/chart.umd.min.js" in sources
    assert sources and all(source.startswith("/static/") for source in sources)
    assert "cdn" not in body.lower()
    assert "https://" not in body


def test_analytics_page_has_labelled_canvases_and_data_tables(client, make_user, login):
    make_user("view", UserRole.VIEWER)
    assert login("view").status_code == 200

    body = client.get("/analytics").get_data(as_text=True)
    canvases = re.findall(
        r'<canvas id="([a-z-]+)-canvas"[^>]*role="img"[^>]*aria-label="([^"]+)"',
        body,
        re.DOTALL,
    )

    assert {name for name, _ in canvases} == set(PANEL_KEYS)
    assert all(label.strip() for _, label in canvases)

    for key in PANEL_KEYS:
        assert f'id="{key}-data"' in body
        assert "<summary>Data table</summary>" in body
        assert f'id="{key}-table"' in body
        assert f'id="{key}-error"' in body
        assert f'id="{key}-empty"' in body


def test_analytics_page_reports_a_chart_library_failure(client, make_user, login):
    make_user("view", UserRole.VIEWER)
    assert login("view").status_code == 200

    body = client.get("/analytics").get_data(as_text=True)
    banner = re.search(r'<div[^>]*id="chart-unavailable"[^>]*>', body)

    assert banner is not None
    assert "hidden" in banner.group(0)
    assert "data tables" in body


# --- vendored asset ---------------------------------------------------------


def test_vendored_chartjs_is_the_pinned_distribution():
    version = (VENDOR / "VERSION").read_text(encoding="utf-8")
    script = (VENDOR / "chart.umd.min.js").read_text(encoding="utf-8", errors="replace")
    licence = (VENDOR / "LICENSE.md").read_text(encoding="utf-8")

    assert version.startswith("Chart.js 4.6.2")
    assert "3f288f4f26882c26b58931fb586a9b4f30370b5de38d69dc005b0bd05b08e113" in version
    assert "Chart.js v4.6.2" in script.splitlines()[1]
    assert "Released under the MIT License" in script[:400]
    assert len(script) > 100_000
    assert "The MIT License (MIT)" in licence
    assert "Chart.js Contributors" in licence


def test_vendored_chartjs_and_its_licence_are_served(client):
    script = client.get("/static/vendor/chartjs/chart.umd.min.js")
    licence = client.get("/static/vendor/chartjs/LICENSE.md")

    assert script.status_code == 200
    assert "Chart.js v4.6.2" in script.get_data(as_text=True)[:400]
    assert script.mimetype in {"text/javascript", "application/javascript"}
    assert licence.status_code == 200
    assert "MIT License" in licence.get_data(as_text=True)


# --- frontend contract ------------------------------------------------------


def test_analytics_scripts_consume_only_the_existing_endpoints():
    source = ANALYTICS_JS.read_text(encoding="utf-8")
    used = set(re.findall(r'"(/api/v1/[a-z/-]+)', source))

    assert used == ENDPOINTS
    assert "&bucket=" in source
    assert "?range=" in source


def test_analytics_scripts_range_and_bucket_pairs_stay_inside_the_cap():
    source = ANALYTICS_DATA_JS.read_text(encoding="utf-8")

    assert '"1h": { label: "Last hour", bucket: "hour"' in source
    assert '"24h": { label: "Last 24 hours", bucket: "hour"' in source
    assert '"7d": { label: "Last 7 days", bucket: "day"' in source
    assert '"30d": { label: "Last 30 days", bucket: "day"' in source


def test_analytics_scripts_do_not_fabricate_values():
    source = ANALYTICS_JS.read_text(encoding="utf-8")
    mapping = ANALYTICS_DATA_JS.read_text(encoding="utf-8")

    assert "Math.random" not in source + mapping
    assert re.search(r"data:\s*\[\s*[-\d]", source) is None
    assert "setInterval" not in source
    assert "sample" not in (source + mapping).lower()


def test_analytics_scripts_clean_up_charts_and_ignore_stale_responses():
    source = ANALYTICS_JS.read_text(encoding="utf-8")

    assert "destroy()" in source
    assert "delete charts[key]" in source
    assert source.count("token !== generation") == 8
    assert source.count("catch (error)") == 4
    assert source.count('rangeSelect.addEventListener("change"') == 1


# --- payload to chart and table mapping -------------------------------------

NODE_HARNESS = """
const fs = require("fs");
const vm = require("vm");
const context = {};
context.window = context;
vm.createContext(context);
vm.runInContext(fs.readFileSync(process.argv[2], "utf8"), context);
const payload = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));
const expression = process.argv[4];
const factory = new Function("api", "payload", "return (" + expression + ")(api, payload);");
process.stdout.write(JSON.stringify(factory(context.AIRS.analytics, payload)));
"""


def run_mapping(expression: str, payload: dict, tmp_path: Path) -> dict:
    script = tmp_path / "mapping.js"
    script.write_text(NODE_HARNESS, encoding="utf-8")
    data = tmp_path / "payload.json"
    data.write_text(json.dumps(payload), encoding="utf-8")
    completed = subprocess.run(
        [NODE, str(script), str(ANALYTICS_DATA_JS), str(data), expression],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    return json.loads(completed.stdout)


needs_node = pytest.mark.skipif(
    NODE is None, reason="Node.js is required to exercise the client mapping."
)


@needs_node
def test_trend_mapping_keeps_payload_values_and_buckets(tmp_path):
    model = run_mapping(
        '(api, payload) => api.trendModel(payload, "Last 24 hours")',
        TREND_PAYLOAD,
        tmp_path,
    )

    assert model["events"] == [4, 0]
    assert model["incidents"] == [1, 2]
    assert model["totals"] == {"events": 4, "incidents": 3}
    assert model["bucket"] == "hour"
    assert len(model["labels"]) == 2
    assert model["empty"] is False
    assert model["ariaLabel"].startswith("Line chart.")
    assert "data table" in model["ariaLabel"]
    assert model["rows"][0]["bucket_start"] == "2026-11-24T10:00:00Z"


@needs_node
def test_trend_mapping_treats_an_all_zero_series_as_empty(tmp_path):
    payload = {
        "range": "24h",
        "bucket": "hour",
        "points": [
            {"bucket_start": "2026-11-24T10:00:00Z", "events": 0, "incidents": 0},
            {"bucket_start": "2026-11-24T11:00:00Z", "events": 0, "incidents": 0},
        ],
    }

    model = run_mapping(
        '(api, payload) => api.trendModel(payload, "Last 24 hours")', payload, tmp_path
    )

    assert model["events"] == [0, 0]
    assert model["empty"] is True


@needs_node
def test_rule_frequency_mapping_keeps_rule_versions(tmp_path):
    model = run_mapping(
        '(api, payload) => api.ruleFrequencyModel(payload, "Last 24 hours")',
        RULE_PAYLOAD,
        tmp_path,
    )

    assert model["labels"] == [
        "Repeated authentication failures · v1",
        "Repeated authentication failures · v2",
    ]
    assert model["counts"] == [3, 2]
    assert model["total"] == 5
    assert model["empty"] is False
    assert model["rows"][1]["rule_key"] == "auth_failures"


@needs_node
def test_rule_frequency_mapping_is_empty_without_results(tmp_path):
    model = run_mapping(
        '(api, payload) => api.ruleFrequencyModel(payload, "Last hour")',
        {"range": "1h", "since": "2026-11-24T11:00:00Z", "total": 0, "results": []},
        tmp_path,
    )

    assert model["rows"] == []
    assert model["counts"] == []
    assert model["empty"] is True


@needs_node
def test_false_positive_mapping_keeps_buckets_and_rule_context(tmp_path):
    model = run_mapping(
        '(api, payload) => api.falsePositivesModel(payload, "Last 7 days")',
        FALSE_POSITIVE_PAYLOAD,
        tmp_path,
    )

    assert model["counts"] == [2, 1]
    assert model["total"] == 3
    assert model["byRule"] == [
        {"rule_key": "port_scan", "count": 2},
        {"rule_key": "unknown", "count": 1},
    ]
    assert model["empty"] is False
    assert "not independently verified" in model["ariaLabel"]


@needs_node
def test_false_positive_mapping_is_empty_at_zero_total(tmp_path):
    model = run_mapping(
        '(api, payload) => api.falsePositivesModel(payload, "Last 24 hours")',
        {
            "range": "24h",
            "since": "2026-11-23T12:00:00Z",
            "total": 0,
            "by_bucket": [{"bucket_start": "2026-11-24T00:00:00Z", "count": 0}],
            "by_rule": [],
        },
        tmp_path,
    )

    assert model["empty"] is True
    assert model["counts"] == [0]


@needs_node
def test_response_outcome_mapping_uses_the_returned_statuses(tmp_path):
    model = run_mapping(
        '(api, payload) => api.responseOutcomeModel(payload, "Last 24 hours")',
        OUTCOME_PAYLOAD,
        tmp_path,
    )

    assert model["labels"] == [
        "proposed",
        "pending approval",
        "approved",
        "rejected",
        "queued",
        "running",
        "succeeded",
        "failed",
        "cancelled",
    ]
    assert model["counts"] == [0, 1, 0, 1, 0, 0, 2, 0, 0]
    assert model["total"] == 4
    assert model["actionRows"][0] == {"action_type": "containment.simulate", "count": 3}
    assert model["empty"] is False
    assert "dry-run" in model["ariaLabel"]


@needs_node
def test_response_outcome_mapping_is_empty_without_actions(tmp_path):
    model = run_mapping(
        '(api, payload) => api.responseOutcomeModel(payload, "Last hour")',
        {
            "range": "1h",
            "since": "2026-11-24T11:00:00Z",
            "total": 0,
            "by_status": {"proposed": 0, "succeeded": 0},
            "by_action_type": {},
        },
        tmp_path,
    )

    assert model["empty"] is True
    assert model["actionRows"] == []


@needs_node
def test_range_meta_matches_the_documented_bucket_pairs(tmp_path):
    model = run_mapping(
        """
        (api) => ({
          one: api.rangeMeta("1h"),
          day: api.rangeMeta("24h"),
          week: api.rangeMeta("7d"),
          month: api.rangeMeta("30d"),
          unknown: api.rangeMeta("90d"),
          known: api.isKnownRange("30d"),
          unknownKnown: api.isKnownRange("90d")
        })
        """,
        {},
        tmp_path,
    )

    assert model["one"]["bucket"] == "hour"
    assert model["day"]["bucket"] == "hour"
    assert model["week"]["bucket"] == "day"
    assert model["month"]["bucket"] == "day"
    assert model["month"]["label"] == "Last 30 days"
    assert model["unknown"]["bucket"] == "hour"
    assert model["known"] is True
    assert model["unknownKnown"] is False
