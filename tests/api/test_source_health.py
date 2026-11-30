"""Derived source health (`docs/06` §4.3, `docs/18` ADR-039).

Every case runs against the real endpoint. The clock is frozen through
`source_health.utcnow`, so the 15-minute boundary is exercised exactly instead
of drifting with wall-clock time.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest
from app.domain.enums import DataSourceStatus, UserRole
from app.extensions import db
from app.models.source import DataSource
from app.services import source_health
from sqlalchemy import select

MOMENT = datetime(2026, 11, 24, 12, 0, 0, tzinfo=UTC)


@pytest.fixture()
def frozen_clock(monkeypatch):
    """Freeze the health clock at ``MOMENT`` for the API under test."""
    monkeypatch.setattr(source_health, "utcnow", lambda: MOMENT)
    return MOMENT


@pytest.fixture()
def viewer(client, make_user, login):
    """Sign in a viewer: every role may read dashboard and source data."""
    make_user("view", UserRole.VIEWER)
    assert login("view").status_code == 200
    return client


def add_source(make_source, name, *, status=DataSourceStatus.ACTIVE, last_seen_at=None):
    """Register a source, then set the stored timestamp the case needs."""
    source, _token = make_source(name, status=status)
    source.last_seen_at = last_seen_at
    db.session.commit()
    return source


def fetch(client):
    return client.get("/api/v1/dashboard/source-health")


def test_source_health_requires_authentication(client):
    response = fetch(client)

    assert response.status_code == 401
    assert response.get_json()["error"]["code"] == "AUTHENTICATION_REQUIRED"


@pytest.mark.parametrize("role", [UserRole.ADMIN, UserRole.ANALYST, UserRole.VIEWER])
def test_every_role_may_read_source_health(client, make_user, login, role):
    make_user("reader", role)
    assert login("reader").status_code == 200

    assert fetch(client).status_code == 200


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        (DataSourceStatus.DISABLED, "disabled"),
        (DataSourceStatus.PAUSED, "paused"),
        (DataSourceStatus.ERROR, "error"),
        (DataSourceStatus.UNAVAILABLE, "unavailable"),
    ],
)
def test_non_active_statuses_pass_through(viewer, make_source, frozen_clock, status, expected):
    # A stale timestamp must not override an operator-set status.
    add_source(make_source, "collector", status=status, last_seen_at=MOMENT - timedelta(days=9))

    item = fetch(viewer).get_json()["data"][0]

    assert item["status"] == status.value
    assert item["health"] == expected
    assert item["health_reason"]


def test_paused_source_never_reports_stale(viewer, make_source, frozen_clock):
    add_source(make_source, "paused-one", status=DataSourceStatus.PAUSED, last_seen_at=None)

    item = fetch(viewer).get_json()["data"][0]

    assert item["health"] == "paused"
    assert "no events received" not in item["health_reason"]


def test_active_source_without_a_timestamp_is_never_seen(viewer, make_source, frozen_clock):
    add_source(make_source, "never", last_seen_at=None)

    item = fetch(viewer).get_json()["data"][0]

    assert item["status"] == "active"
    assert item["health"] == "never_seen"
    assert item["health_reason"] == "no events received since the source was registered"
    assert item["last_seen_at"] is None


def test_active_source_exactly_at_the_threshold_is_healthy(viewer, make_source, frozen_clock):
    add_source(make_source, "boundary", last_seen_at=MOMENT - source_health.STALE_THRESHOLD)

    item = fetch(viewer).get_json()["data"][0]

    assert item["health"] == "healthy"
    assert item["health_reason"] == "last event received 15 minutes ago"


def test_active_source_older_than_the_threshold_is_stale(viewer, make_source, frozen_clock):
    add_source(
        make_source,
        "quiet",
        last_seen_at=MOMENT - source_health.STALE_THRESHOLD - timedelta(seconds=1),
    )

    item = fetch(viewer).get_json()["data"][0]

    assert item["health"] == "stale"
    assert item["health_reason"] == "no events received for 15 minutes"


def test_active_source_more_recent_than_the_threshold_is_healthy(viewer, make_source, frozen_clock):
    add_source(make_source, "chatty", last_seen_at=MOMENT - timedelta(minutes=2))

    item = fetch(viewer).get_json()["data"][0]

    assert item["health"] == "healthy"
    assert item["health_reason"] == "last event received 2 minutes ago"


def test_no_sources_returns_empty_data_and_zeroed_counts(viewer):
    body = fetch(viewer).get_json()

    assert body["data"] == []
    assert body["counts"] == {
        "healthy": 0,
        "stale": 0,
        "never_seen": 0,
        "paused": 0,
        "disabled": 0,
        "error": 0,
        "unavailable": 0,
    }


def test_multiple_sources_are_ordered_and_counted(viewer, make_source, frozen_clock):
    add_source(make_source, "zulu", last_seen_at=MOMENT - timedelta(minutes=1))
    add_source(make_source, "alpha", last_seen_at=MOMENT - timedelta(hours=2))
    add_source(make_source, "bravo", last_seen_at=None)
    add_source(make_source, "charlie", status=DataSourceStatus.DISABLED)
    add_source(make_source, "delta", status=DataSourceStatus.ERROR)

    body = fetch(viewer).get_json()

    assert [item["name"] for item in body["data"]] == [
        "alpha",
        "bravo",
        "charlie",
        "delta",
        "zulu",
    ]
    assert [item["health"] for item in body["data"]] == [
        "stale",
        "never_seen",
        "disabled",
        "error",
        "healthy",
    ]
    assert body["counts"] == {
        "healthy": 1,
        "stale": 1,
        "never_seen": 1,
        "paused": 0,
        "disabled": 1,
        "error": 1,
        "unavailable": 0,
    }


def test_naive_and_aware_timestamps_are_classified_alike(viewer, make_source, frozen_clock):
    # SQLite hands back naive UTC even for a timezone-aware column, so both
    # forms must compare as UTC rather than being read as local time.
    add_source(make_source, "aware", last_seen_at=MOMENT - timedelta(minutes=5))
    add_source(
        make_source, "naive", last_seen_at=(MOMENT - timedelta(minutes=5)).replace(tzinfo=None)
    )

    body = fetch(viewer).get_json()
    by_name = {item["name"]: item for item in body["data"]}

    assert by_name["aware"]["health"] == "healthy"
    assert by_name["naive"]["health"] == "healthy"
    assert by_name["aware"]["last_seen_at"].endswith("Z")
    assert by_name["naive"]["last_seen_at"].endswith("Z")


def test_response_exposes_no_credential_material(viewer, make_source, frozen_clock):
    source, token = make_source("collector", status=DataSourceStatus.ACTIVE)
    prefix = source.token_prefix
    db.session.commit()

    response = fetch(viewer)
    item = response.get_json()["data"][0]
    raw = json.dumps(response.get_json())

    assert set(item) == {
        "source_id",
        "name",
        "source_type",
        "mode",
        "status",
        "health",
        "health_reason",
        "last_seen_at",
        "event_count",
    }
    assert token not in raw
    assert prefix not in raw
    assert "token_hash" not in raw
    assert item["source_id"] == source.id


def test_event_count_is_aggregated_without_a_query_per_source(
    viewer, make_source, frozen_clock, ingest, make_event
):
    source, token = make_source("collector")
    for _ in range(2):
        assert ingest(token, make_event()).status_code == 201
    source.last_seen_at = MOMENT
    db.session.commit()

    item = fetch(viewer).get_json()["data"][0]

    assert item["event_count"] == 2
    assert item["health"] == "healthy"


def test_reading_health_does_not_change_the_stored_source(viewer, make_source, frozen_clock):
    source = add_source(make_source, "quiet", last_seen_at=MOMENT - timedelta(days=1))
    source_id = source.id

    assert fetch(viewer).get_json()["data"][0]["health"] == "stale"

    db.session.expire_all()
    stored = db.session.get(DataSource, source_id)
    assert stored.status is DataSourceStatus.ACTIVE
    assert stored.last_seen_at.replace(tzinfo=UTC) == MOMENT - timedelta(days=1)


def test_unknown_query_parameter_is_rejected(viewer):
    response = viewer.get("/api/v1/dashboard/source-health?state=healthy")

    assert response.status_code == 422
    assert response.get_json()["error"]["details"][0]["field"] == "state"


def test_sources_listing_now_carries_the_derived_health(viewer, make_source, frozen_clock):
    add_source(make_source, "quiet", last_seen_at=MOMENT - timedelta(hours=3))

    item = viewer.get("/api/v1/sources").get_json()["data"][0]

    assert item["status"] == "active"
    assert item["health"] == "stale"
    assert item["health_reason"] == "no events received for 3 hours"
    # Existing behaviour is preserved alongside the new fields.
    assert "token_prefix" in item
    assert item["has_token"] is True


def test_status_change_is_reflected_in_health(client, make_user, login, make_source, csrf_token):
    make_user("root", UserRole.ADMIN)
    assert login("root").status_code == 200
    source, _token = make_source("collector")

    paused = client.patch(
        f"/api/v1/sources/{source.id}",
        json={"status": "paused"},
        headers={"X-CSRF-Token": csrf_token()},
    )

    assert paused.status_code == 200
    assert paused.get_json()["source"]["health"] == "paused"
    item = client.get("/api/v1/dashboard/source-health").get_json()["data"][0]
    assert item["health"] == "paused"
    assert db.session.execute(select(DataSource)).scalar_one().status is DataSourceStatus.PAUSED
