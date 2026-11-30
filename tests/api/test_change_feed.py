"""Polling fallback contract (`docs/06` §13.2, `docs/18` ADR-023/ADR-048).

The feed is a read model over rows that already exist, so these tests assert
the cursor, ordering, duplicate-timestamp safety, bounds, role filtering and
minimal payload against the real endpoint and a temporary database.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from app.domain.enums import (
    IncidentCategory,
    IncidentStatus,
    NotificationKind,
    PolicyDecision,
    ResponseActionMode,
    ResponseActionType,
    ResponseStatus,
    Severity,
    UserRole,
)
from app.extensions import db
from app.models.incident import Incident
from app.models.response import ResponseAction
from app.services import notifications as notifications_service
from sqlalchemy import select

MOMENT = datetime(2026, 11, 24, 12, 0, 0, tzinfo=UTC)
EARLIER = MOMENT - timedelta(minutes=1)


def add_incident(
    app,
    *,
    moment: datetime = MOMENT,
    severity: Severity = Severity.HIGH,
    status: IncidentStatus = IncidentStatus.OPEN,
) -> int:
    """Insert one incident with an explicit, deterministic timestamp."""
    with app.app_context():
        row = Incident(
            incident_key=f"rule:{uuid.uuid4().hex[:16]}",
            title="Feed incident",
            category=IncidentCategory.OTHER,
            severity=severity,
            status=status,
            confidence=0.5,
            summary="Feed fixture.",
            first_seen_at=moment,
            last_seen_at=moment,
            created_at=moment,
            updated_at=moment,
        )
        db.session.add(row)
        db.session.commit()
        return row.id


def add_response(app, incident_id: int, *, moment: datetime = MOMENT) -> int:
    """Insert one response action with an explicit timestamp."""
    with app.app_context():
        row = ResponseAction(
            incident_id=incident_id,
            action_type=ResponseActionType.ALERT_CREATE,
            mode=ResponseActionMode.DRY_RUN,
            policy_decision=PolicyDecision.DRY_RUN,
            status=ResponseStatus.QUEUED,
            parameters_json={"title": "Feed", "message": "Feed fixture"},
            requested_by=None,
            created_at=moment,
            updated_at=moment,
        )
        db.session.add(row)
        db.session.commit()
        return row.id


@pytest.fixture()
def viewer(client, make_user, login):
    """Sign in a viewer; the change feed is available to every role."""
    make_user("feed-viewer", UserRole.VIEWER)
    assert login("feed-viewer").status_code == 200
    return client


def feed(client, **params):
    """Call the change feed with the given query parameters."""
    query = "&".join(f"{key}={value}" for key, value in params.items())
    return client.get(f"/api/v1/stream/changes?{query}" if query else "/api/v1/stream/changes")


def since(moment: datetime) -> str:
    """Render a cursor the way a client echoes the previous `now`."""
    return moment.isoformat().replace("+00:00", "Z")


def test_change_feed_requires_authentication(client):
    assert client.get("/api/v1/stream/changes").status_code == 401


def test_response_is_not_cacheable(viewer):
    # The feed is per-session and per-role, so no shared cache may retain it.
    response = feed(viewer)

    assert response.headers["Cache-Control"] == "private, no-store"


def test_initial_request_only_establishes_a_cursor(viewer):
    response = feed(viewer)

    assert response.status_code == 200
    body = response.get_json()
    assert body["data"] == []
    assert body["now"].endswith("Z")


@pytest.mark.parametrize(
    "params",
    [
        {"since": "not-a-date"},
        {"since": "2026-11-24T12:00:00Z~0~incident"},
        {"since": "2026-11-24T12:00:00Z~x~incident~1"},
        {"since": "2026-11-24T12:00:00Z~0~~1"},
        {"since": "2026-11-24T12:00:00Z~0~incident~0"},
        {"since": "2026-11-24T12:00:00Z~0~incident~1~2"},
        # Rank and entity type must be the documented pair; a mixed cursor
        # cannot address any record this feed produces.
        {"since": "2026-11-24T12:00:00Z~0~data_source~1"},
        {"since": "2026-11-24T12:00:00Z~0~notification~1"},
        {"since": "2026-11-24T12:00:00Z~1~incident_created~1"},
        {"since": "2026-11-24T12:00:00Z~2~incident~1"},
        {"since": "2026-11-24T12:00:00Z~3~response_action~1"},
        {"since": "2026-11-24T12:00:00Z~4~data_source~1"},
        {"since": "2026-11-24T12:00:00Z~9~incident~1"},
        {"since": "2026-11-24T12:00:00Z~-1~incident~1"},
        {"limit": "0"},
        {"limit": "201"},
        {"limit": "many"},
        {"range": "24h"},
    ],
)
def test_invalid_cursor_and_limit_are_rejected(viewer, params):
    response = feed(viewer, **params)

    assert response.status_code == 422
    assert response.get_json()["error"]["code"] == "VALIDATION_ERROR"


def test_incident_creation_appears_in_the_feed(app, viewer):
    incident_id = add_incident(app)

    body = feed(viewer, since=since(EARLIER)).get_json()

    topics = {(item["topic"], item["entity_type"], item["entity_id"]) for item in body["data"]}
    assert ("incident.created", "incident", incident_id) in topics


def test_cursor_excludes_rows_at_or_before_it(app, viewer):
    add_incident(app, moment=MOMENT)

    body = feed(viewer, since=since(MOMENT)).get_json()

    assert body["data"] == []


def test_response_and_source_changes_are_included(app, viewer, make_source):
    incident_id = add_incident(app)
    response_id = add_response(app, incident_id)
    source, _token = make_source("feed-source")

    body = feed(viewer, since=since(EARLIER)).get_json()
    found = {(item["topic"], item["entity_type"], item["entity_id"]) for item in body["data"]}

    assert ("response.updated", "response_action", response_id) in found
    assert ("source.status", "data_source", source.id) in found


def test_ordering_is_deterministic_for_duplicate_timestamps(app, viewer):
    first = add_incident(app)
    second = add_incident(app)

    body = feed(viewer, since=since(EARLIER)).get_json()

    ids = [item["entity_id"] for item in body["data"] if item["entity_type"] == "incident"]
    assert ids == [first, second]
    timestamps = [item["occurred_at"] for item in body["data"]]
    assert timestamps == sorted(timestamps)


def test_identical_timestamps_resume_across_pages(app, viewer):
    ids = [add_incident(app) for _ in range(5)]

    delivered: list[int] = []
    page = feed(viewer, since=since(EARLIER), limit=2).get_json()
    while page["data"]:
        assert len(page["data"]) <= 2
        delivered.extend(item["entity_id"] for item in page["data"])
        page = feed(viewer, since=page["now"], limit=2).get_json()

    # The composite cursor stops inside one timestamp group and resumes after
    # the last delivered record, so nothing is skipped and nothing repeats.
    assert delivered == ids
    assert len(set(delivered)) == len(ids)


def test_three_hundred_identical_timestamps_are_delivered_exactly_once(app, viewer):
    ids = {add_incident(app) for _ in range(300)}

    delivered: list[int] = []
    cursor = since(EARLIER)
    pages = 0
    while True:
        page = feed(viewer, since=cursor, limit=100).get_json()
        pages += 1
        assert pages <= 10
        assert len(page["data"]) <= 100
        if not page["data"]:
            break
        delivered.extend(item["entity_id"] for item in page["data"])
        cursor = page["now"]

    assert len(delivered) == 300
    assert len(set(delivered)) == 300
    assert set(delivered) == ids
    assert pages == 4


@pytest.mark.parametrize(
    "rank_and_type",
    [
        (0, "incident"),
        (1, "incident"),
        (2, "response_action"),
        (3, "data_source"),
        (4, "notification"),
    ],
)
def test_every_documented_cursor_combination_is_accepted(viewer, rank_and_type):
    rank, entity_type = rank_and_type
    cursor = f"2026-11-24T12:00:00Z~{rank}~{entity_type}~1"

    response = feed(viewer, since=cursor)

    assert response.status_code == 200
    assert response.get_json()["data"] == []


def test_a_composite_cursor_addresses_one_record(app, viewer):
    ids = [add_incident(app) for _ in range(2)]

    page = feed(viewer, since=since(EARLIER), limit=1).get_json()

    assert [item["entity_id"] for item in page["data"]] == [ids[0]]
    assert "~" in page["now"]
    resumed = feed(viewer, since=page["now"], limit=1).get_json()["data"]
    assert [item["entity_id"] for item in resumed] == [ids[1]]


def test_results_are_bounded_when_timestamps_differ(app, viewer):
    ids = [add_incident(app, moment=MOMENT + timedelta(microseconds=offset)) for offset in range(5)]

    body = feed(viewer, since=since(EARLIER), limit=2).get_json()

    assert 0 < len(body["data"]) <= 2
    delivered = [item["entity_id"] for item in body["data"]]
    page = body
    for _ in range(5):
        page = feed(viewer, since=page["now"], limit=2).get_json()
        delivered.extend(item["entity_id"] for item in page["data"])
    assert set(ids) <= set(delivered)


def test_notifications_are_scoped_to_the_caller(app, client, make_user, login):
    owner = make_user("feed-owner", UserRole.ANALYST)
    make_user("feed-other", UserRole.ANALYST)
    with app.app_context():
        notifications_service.notify(
            [owner.id], kind=NotificationKind.SYSTEM, title="For the owner", message="Owner only."
        )
        db.session.commit()

    assert login("feed-owner").status_code == 200
    body = feed(client, since=since(EARLIER)).get_json()
    notifications = [item for item in body["data"] if item["topic"] == "notification.created"]
    assert len(notifications) == 1

    assert login("feed-other").status_code == 200
    other = feed(client, since=since(EARLIER)).get_json()
    assert [item for item in other["data"] if item["topic"] == "notification.created"] == []


def test_records_carry_no_raw_payload_or_secrets(app, viewer, make_source, ingest, make_event):
    _source, token = make_source("feed-secret-source")
    assert ingest(token, make_event(attributes={"password": "hunter2"})).status_code == 201
    add_incident(app)

    body = feed(viewer, since=since(EARLIER)).get_json()

    assert body["data"]
    for item in body["data"]:
        assert set(item) <= {
            "topic",
            "entity_type",
            "entity_id",
            "severity",
            "status",
            "occurred_at",
        }
        assert token not in str(item)


def test_rolled_back_changes_are_absent(app, viewer):
    with app.app_context():
        row = Incident(
            incident_key="rule:rolled-back",
            title="Never committed",
            category=IncidentCategory.OTHER,
            severity=Severity.LOW,
            status=IncidentStatus.OPEN,
            confidence=0.1,
            summary="Rolled back.",
            first_seen_at=MOMENT,
            last_seen_at=MOMENT,
            created_at=MOMENT,
            updated_at=MOMENT,
        )
        db.session.add(row)
        db.session.flush()
        db.session.rollback()

    body = feed(viewer, since=since(EARLIER)).get_json()

    assert body["data"] == []
    with app.app_context():
        assert db.session.execute(select(Incident)).scalars().all() == []


def test_feed_does_not_mutate_incidents(app, viewer):
    incident_id = add_incident(app)
    before = feed(viewer, since=since(EARLIER)).get_json()
    after = feed(viewer, since=since(EARLIER)).get_json()

    assert before["data"] == after["data"]
    with app.app_context():
        row = db.session.get(Incident, incident_id)
        assert row.status is IncidentStatus.OPEN
