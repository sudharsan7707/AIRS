"""Dashboard summary and incident/detection page tests (`docs/06` §4.1, `docs/13`)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from app.domain.enums import UserRole


def iso(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat().replace("+00:00", "Z")


def push_failures(ingest, make_event, token: str, count: int) -> None:
    # Relative to now: `incidents_in_range` is scoped by the event-derived
    # `last_seen_at`, so a fixed calendar date would silently age out of the
    # range and make this test time-dependent (`docs/06` §4.1).
    start = datetime.now(UTC) - timedelta(hours=1)
    for index in range(count):
        response = ingest(
            token,
            make_event(occurred_at=iso(start + timedelta(seconds=index))),
        )
        assert response.status_code == 201


def test_summary_requires_authentication(client):
    assert client.get("/api/v1/dashboard/summary").status_code == 401


def test_summary_reports_real_counts(client, make_user, login, make_source, ingest, make_event):
    make_user("view", UserRole.VIEWER)
    assert login("view").status_code == 200
    _source, token = make_source("collector")

    empty = client.get("/api/v1/dashboard/summary").get_json()
    assert empty["incidents_in_range"] == 0
    assert empty["open_incidents"] == 0
    assert empty["events_ingested"] == 0
    assert empty["detections_in_range"] == 0
    assert empty["mode"] == "demo"
    assert empty["range"] == "24h"

    push_failures(ingest, make_event, token, 10)

    body = client.get("/api/v1/dashboard/summary?range=7d").get_json()
    assert body["range"] == "7d"
    assert body["incidents_in_range"] == 1
    assert body["open_incidents"] == 1
    assert body["events_ingested"] == 10
    assert body["detections_in_range"] == 1
    assert body["open_by_severity"]["high"] == 1
    assert body["open_by_severity"]["critical"] == 0
    assert body["response_actions_available"] is True
    assert body["response_actions"]["proposed"] == 0
    assert body["kill_switch"] is False


def test_summary_rejects_bad_ranges_and_unknown_parameters(client, make_user, login):
    make_user("view", UserRole.VIEWER)
    assert login("view").status_code == 200

    assert client.get("/api/v1/dashboard/summary?range=2h").status_code == 422
    assert client.get("/api/v1/dashboard/summary?range=24h&bucket=day").status_code == 422


def test_incidents_page_renders_the_real_queue_controls(client, make_user, login):
    make_user("ana", UserRole.ANALYST)
    assert login("ana").status_code == 200

    body = client.get("/incidents").get_data(as_text=True)

    assert 'id="incident-filters"' in body
    assert 'id="incidents-body"' in body
    assert "false_positive" in body
    assert "All severities" in body
    assert "js/incidents.js" in body
    # The update flag moved from an inline script to a data attribute so the
    # page renders under `script-src 'self'` (`docs/18` ADR-043).
    assert 'data-can-update="true"' in body


def test_incidents_page_is_read_only_for_viewers(client, make_user, login):
    make_user("view", UserRole.VIEWER)
    assert login("view").status_code == 200

    body = client.get("/incidents").get_data(as_text=True)

    assert 'data-can-update="false"' in body


def test_events_ingested_is_an_all_time_total_across_ranges(
    client, make_user, login, make_source, ingest, make_event
):
    make_user("view", UserRole.VIEWER)
    assert login("view").status_code == 200
    _source, token = make_source("collector")
    push_failures(ingest, make_event, token, 10)

    totals = {
        client.get(f"/api/v1/dashboard/summary?range={range_value}").get_json()["events_ingested"]
        for range_value in ("1h", "24h", "7d", "30d")
    }

    # ADR-046: the field does not follow the range and is never recomputed.
    assert totals == {10}


def test_events_ingested_counts_events_outside_the_range(
    client, make_user, login, make_source, ingest, make_event
):
    make_user("view", UserRole.VIEWER)
    assert login("view").status_code == 200
    _source, token = make_source("collector")
    old = datetime.now(UTC) - timedelta(days=45)
    response = ingest(token, make_event(event_type="network.connection", occurred_at=iso(old)))
    assert response.status_code == 201

    body = client.get("/api/v1/dashboard/summary").get_json()

    assert body["events_ingested"] == 1
    assert body["detections_in_range"] == 0


def test_open_incidents_is_not_range_scoped(
    client, make_user, login, make_source, ingest, make_event
):
    make_user("view", UserRole.VIEWER)
    assert login("view").status_code == 200
    _source, token = make_source("collector")
    push_failures(ingest, make_event, token, 10)

    counts = {
        client.get(f"/api/v1/dashboard/summary?range={range_value}").get_json()["open_incidents"]
        for range_value in ("1h", "24h", "7d", "30d")
    }

    assert counts == {1}


def test_trends_require_authentication(client):
    assert client.get("/api/v1/dashboard/trends").status_code == 401


def test_trends_returns_hourly_buckets_in_order(
    client, make_user, login, make_source, ingest, make_event
):
    make_user("view", UserRole.VIEWER)
    assert login("view").status_code == 200
    _source, token = make_source("collector")
    hour = (datetime.now(UTC) - timedelta(hours=2)).replace(minute=0, second=0, microsecond=0)
    for index in range(10):
        response = ingest(
            token,
            make_event(occurred_at=iso(hour + timedelta(minutes=5, seconds=index))),
        )
        assert response.status_code == 201

    body = client.get("/api/v1/dashboard/trends?range=24h&bucket=hour").get_json()

    assert body["range"] == "24h"
    assert body["bucket"] == "hour"
    points = body["points"]
    assert 24 <= len(points) <= 25
    starts = [
        datetime.fromisoformat(point["bucket_start"].replace("Z", "+00:00")) for point in points
    ]
    assert starts == sorted(starts)
    assert sum(point["events"] for point in points) == 10
    assert sum(point["incidents"] for point in points) == 1
    target = next(point for point in points if point["bucket_start"] == iso(hour))
    assert target["events"] == 10
    assert target["incidents"] == 1


def test_trends_day_buckets_are_utc_midnights(client, make_user, login):
    make_user("view", UserRole.VIEWER)
    assert login("view").status_code == 200

    body = client.get("/api/v1/dashboard/trends?range=7d&bucket=day").get_json()

    assert body["bucket"] == "day"
    assert 7 <= len(body["points"]) <= 8
    assert all(point["bucket_start"].endswith("T00:00:00Z") for point in body["points"])


def test_trends_empty_range_returns_zeroed_buckets(client, make_user, login):
    make_user("view", UserRole.VIEWER)
    assert login("view").status_code == 200

    body = client.get("/api/v1/dashboard/trends").get_json()

    assert body["points"]
    assert all(point["events"] == 0 and point["incidents"] == 0 for point in body["points"])


def test_trends_reject_invalid_parameters(client, make_user, login):
    make_user("view", UserRole.VIEWER)
    assert login("view").status_code == 200

    assert client.get("/api/v1/dashboard/trends?range=2h").status_code == 422
    assert client.get("/api/v1/dashboard/trends?bucket=week").status_code == 422
    assert client.get("/api/v1/dashboard/trends?severity=high").status_code == 422


def test_trends_refuse_a_series_over_the_point_limit(client, make_user, login):
    make_user("view", UserRole.VIEWER)
    assert login("view").status_code == 200

    response = client.get("/api/v1/dashboard/trends?range=30d&bucket=hour")

    assert response.status_code == 422
    body = response.get_json()
    assert body["error"]["code"] == "VALIDATION_ERROR"
    assert body["error"]["details"][0]["field"] == "bucket"


def test_trends_long_range_stays_within_the_point_limit(client, make_user, login):
    make_user("view", UserRole.VIEWER)
    assert login("view").status_code == 200

    body = client.get("/api/v1/dashboard/trends?range=30d&bucket=day").get_json()

    assert 30 <= len(body["points"]) <= 31
    assert len(body["points"]) <= 200


def test_overview_page_renders_kpis_and_real_panels(client, make_user, login):
    make_user("view", UserRole.VIEWER)
    assert login("view").status_code == 200

    body = client.get("/").get_data(as_text=True)

    assert 'data-kpi="incidents_in_range"' in body
    assert 'data-kpi="detections_in_range"' in body
    assert 'id="recent-incidents"' in body
    assert 'id="source-health"' in body
    assert "/api/v1/dashboard/summary" in body
    assert "Loading…" in body
    assert "No data" not in body
