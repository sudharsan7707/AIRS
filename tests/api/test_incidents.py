"""Incident correlation, lifecycle, and API (`docs/06` §7, `docs/07` §7)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from app.domain.enums import IncidentStatus, UserRole
from app.extensions import db
from app.models.detection import Detection
from app.models.event import SecurityEvent
from app.models.incident import Incident
from sqlalchemy import select, update


def iso(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat().replace("+00:00", "Z")


def push_failures(
    ingest,
    make_event,
    token: str,
    count: int,
    *,
    start: datetime,
    username: str = "lab-user",
    source_ip: str = "192.0.2.25",
) -> None:
    for index in range(count):
        response = ingest(
            token,
            make_event(
                occurred_at=iso(start + timedelta(seconds=index)),
                username=username,
                source_ip=source_ip,
                external_event_id=f"auth-{username}-{int(start.timestamp())}-{index}",
            ),
        )
        assert response.status_code == 201, response.get_json()


def push_scan(ingest, make_event, token: str) -> None:
    start = datetime(2026, 11, 14, 15, 0, tzinfo=UTC)
    for index in range(15):
        response = ingest(
            token,
            make_event(
                event_type="network.scan_probe",
                occurred_at=iso(start + timedelta(seconds=index)),
                username=None,
                source_ip="192.0.2.77",
                destination_ip="192.0.2.10",
                attributes={"destination_port": 20 + index},
            ),
        )
        assert response.status_code == 201


def age_detections(hours: int = 2) -> None:
    """Move existing detections back so the dedupe window no longer applies."""
    moment = datetime.now(UTC) - timedelta(hours=hours)
    db.session.execute(update(Detection).values(created_at=moment))
    db.session.commit()


def incidents() -> list[Incident]:
    return list(db.session.execute(select(Incident).order_by(Incident.id)).scalars())


def first_incident(client) -> dict:
    response = client.get("/api/v1/incidents")
    assert response.status_code == 200
    items = response.get_json()["data"]
    assert items
    return items[0]


def test_a_burst_creates_one_incident_with_explanation_and_evidence(
    client, make_user, login, make_source, ingest, make_event
):
    make_user("view", UserRole.VIEWER)
    assert login("view").status_code == 200
    _source, token = make_source("collector")
    push_failures(ingest, make_event, token, 10, start=datetime(2026, 11, 14, 10, 0, tzinfo=UTC))

    item = first_incident(client)
    assert item["title"].startswith("Repeated authentication failures for lab-user")
    assert item["category"] == "credential_attack"
    assert item["severity"] == "high"
    assert item["status"] == "open"
    assert 0.0 <= item["confidence"] <= 1.0
    assert item["event_count"] == 10
    assert item["detection_count"] == 1
    assert item["first_seen_at"] is not None and item["last_seen_at"] is not None

    detail = client.get(f"/api/v1/incidents/{item['id']}").get_json()["incident"]
    assert "repeated_auth_failures" in detail["summary"]
    assert detail["incident_key"].startswith("repeated_auth_failures:")
    assert len(detail["detections"]) == 1
    detection = detail["detections"][0]
    assert detection["rule"]["rule_key"] == "repeated_auth_failures"
    assert detection["evidence"]["threshold_summary"]["configured_threshold"] == 10
    assert len(detail["events"]) == 10
    assert all("raw_payload_json" not in event for event in detail["events"])

    timeline = client.get(f"/api/v1/incidents/{item['id']}/timeline").get_json()["data"]
    assert any(entry["type"] == "event" for entry in timeline)
    assert any(entry["type"] == "detection" for entry in timeline)
    assert any(
        entry["type"] == "incident" and entry["lifecycle"] == "created" for entry in timeline
    )


def test_repeat_activity_merges_into_the_open_incident(
    client, make_user, login, make_source, ingest, make_event
):
    make_user("view", UserRole.VIEWER)
    assert login("view").status_code == 200
    _source, token = make_source("collector")
    push_failures(ingest, make_event, token, 10, start=datetime(2026, 11, 14, 10, 0, tzinfo=UTC))
    age_detections()
    push_failures(ingest, make_event, token, 5, start=datetime(2026, 11, 14, 10, 1, tzinfo=UTC))

    stored = incidents()
    assert len(stored) == 1
    item = first_incident(client)
    assert item["event_count"] == 15
    assert item["detection_count"] == 2


def test_activity_outside_the_correlation_window_creates_a_new_incident(
    client, make_user, login, make_source, ingest, make_event
):
    make_user("view", UserRole.VIEWER)
    assert login("view").status_code == 200
    _source, token = make_source("collector")
    push_failures(ingest, make_event, token, 10, start=datetime(2026, 11, 14, 10, 0, tzinfo=UTC))
    age_detections()
    # A burst outside the window must reach the threshold on its own.
    push_failures(ingest, make_event, token, 10, start=datetime(2026, 11, 14, 12, 30, tzinfo=UTC))

    stored = incidents()
    assert len(stored) == 2
    assert stored[0].incident_key == stored[1].incident_key
    assert stored[1].status is IncidentStatus.OPEN


def test_a_closed_incident_is_never_reopened(
    client, make_user, login, csrf_token, make_source, ingest, make_event
):
    make_user("ana", UserRole.ANALYST)
    assert login("ana").status_code == 200
    _source, token = make_source("collector")
    push_failures(ingest, make_event, token, 10, start=datetime(2026, 11, 14, 10, 0, tzinfo=UTC))
    incident = incidents()[0]

    first = client.patch(
        f"/api/v1/incidents/{incident.id}",
        json={"status": "investigating"},
        headers={"X-CSRF-Token": csrf_token()},
    )
    assert first.status_code == 200
    closed = client.patch(
        f"/api/v1/incidents/{incident.id}",
        json={"status": "resolved", "reason": "Benign test account, confirmed with the owner."},
        headers={"X-CSRF-Token": csrf_token()},
    )
    assert closed.status_code == 200
    assert closed.get_json()["incident"]["closure_reason"].startswith("Benign test account")

    age_detections()
    push_failures(ingest, make_event, token, 10, start=datetime(2026, 11, 14, 11, 0, tzinfo=UTC))

    stored = incidents()
    assert len(stored) == 2
    assert stored[0].status is IncidentStatus.RESOLVED
    assert stored[1].status is IncidentStatus.OPEN
    assert "Follows earlier incident" in stored[1].summary


def test_invalid_transition_returns_conflict_with_current_status(
    client, make_user, login, csrf_token, make_source, ingest, make_event
):
    make_user("ana", UserRole.ANALYST)
    assert login("ana").status_code == 200
    _source, token = make_source("collector")
    push_failures(ingest, make_event, token, 10, start=datetime(2026, 11, 14, 10, 0, tzinfo=UTC))
    incident = incidents()[0]

    response = client.patch(
        f"/api/v1/incidents/{incident.id}",
        json={"status": "resolved", "reason": "Closing without investigating."},
        headers={"X-CSRF-Token": csrf_token()},
    )

    assert response.status_code == 409
    error = response.get_json()["error"]
    assert error["code"] == "CONFLICT"
    assert error["details"][0] == {
        "field": "status",
        "current": "open",
        "requested": "resolved",
    }


def test_closing_requires_a_reason_of_documented_length(
    client, make_user, login, csrf_token, make_source, ingest, make_event
):
    make_user("ana", UserRole.ANALYST)
    assert login("ana").status_code == 200
    _source, token = make_source("collector")
    push_failures(ingest, make_event, token, 10, start=datetime(2026, 11, 14, 10, 0, tzinfo=UTC))
    incident = incidents()[0]
    assert (
        client.patch(
            f"/api/v1/incidents/{incident.id}",
            json={"status": "investigating"},
            headers={"X-CSRF-Token": csrf_token()},
        ).status_code
        == 200
    )

    missing = client.patch(
        f"/api/v1/incidents/{incident.id}",
        json={"status": "resolved"},
        headers={"X-CSRF-Token": csrf_token()},
    )
    assert missing.status_code == 422
    assert missing.get_json()["error"]["details"][0]["field"] == "reason"

    too_short = client.patch(
        f"/api/v1/incidents/{incident.id}",
        json={"status": "resolved", "reason": "ok"},
        headers={"X-CSRF-Token": csrf_token()},
    )
    assert too_short.status_code == 422

    closed = client.patch(
        f"/api/v1/incidents/{incident.id}",
        json={"status": "resolved", "reason": "Confirmed benign after review."},
        headers={"X-CSRF-Token": csrf_token()},
    )
    assert closed.status_code == 200
    body = closed.get_json()["incident"]
    assert body["status"] == "resolved"
    assert body["closed_at"] is not None
    assert body["closure_reason"] == "Confirmed benign after review."

    reopen = client.patch(
        f"/api/v1/incidents/{incident.id}",
        json={"status": "investigating"},
        headers={"X-CSRF-Token": csrf_token()},
    )
    assert reopen.status_code == 409


def test_false_positive_requires_a_reason_and_is_recorded(
    client, make_user, login, csrf_token, make_source, ingest, make_event
):
    make_user("ana", UserRole.ANALYST)
    assert login("ana").status_code == 200
    _source, token = make_source("collector")
    push_failures(ingest, make_event, token, 10, start=datetime(2026, 11, 14, 10, 0, tzinfo=UTC))
    incident = incidents()[0]
    client.patch(
        f"/api/v1/incidents/{incident.id}",
        json={"status": "investigating"},
        headers={"X-CSRF-Token": csrf_token()},
    )

    response = client.patch(
        f"/api/v1/incidents/{incident.id}",
        json={"status": "false_positive", "reason": "Penetration test authorised by IT."},
        headers={"X-CSRF-Token": csrf_token()},
    )

    assert response.status_code == 200
    assert response.get_json()["incident"]["closure_reason"] == "Penetration test authorised by IT."
    db.session.expire_all()
    assert incidents()[0].status is IncidentStatus.FALSE_POSITIVE


def test_viewer_cannot_update_an_incident(
    client, make_user, login, csrf_token, make_source, ingest, make_event
):
    make_user("ana", UserRole.ANALYST)
    make_user("view", UserRole.VIEWER)
    assert login("ana").status_code == 200
    _source, token = make_source("collector")
    push_failures(ingest, make_event, token, 10, start=datetime(2026, 11, 14, 10, 0, tzinfo=UTC))
    incident = incidents()[0]

    assert login("view").status_code == 200
    token_value = csrf_token()
    response = client.patch(
        f"/api/v1/incidents/{incident.id}",
        json={"status": "investigating"},
        headers={"X-CSRF-Token": token_value},
    )

    assert response.status_code == 403
    assert response.get_json()["error"]["code"] == "FORBIDDEN"


def test_update_requires_csrf(client, make_user, login, make_source, ingest, make_event):
    make_user("ana", UserRole.ANALYST)
    assert login("ana").status_code == 200
    _source, token = make_source("collector")
    push_failures(ingest, make_event, token, 10, start=datetime(2026, 11, 14, 10, 0, tzinfo=UTC))
    incident = incidents()[0]

    response = client.patch(f"/api/v1/incidents/{incident.id}", json={"status": "investigating"})

    assert response.status_code == 403
    assert response.get_json()["error"]["code"] == "CSRF_ERROR"


def test_unknown_fields_and_invalid_assignments_are_rejected(
    client, make_user, login, csrf_token, make_source, ingest, make_event
):
    analyst = make_user("ana", UserRole.ANALYST)
    make_user("second", UserRole.VIEWER)
    assert login("ana").status_code == 200
    _source, token = make_source("collector")
    push_failures(ingest, make_event, token, 10, start=datetime(2026, 11, 14, 10, 0, tzinfo=UTC))
    incident = incidents()[0]

    unknown = client.patch(
        f"/api/v1/incidents/{incident.id}",
        json={"priority": "urgent"},
        headers={"X-CSRF-Token": csrf_token()},
    )
    assert unknown.status_code == 422
    assert unknown.get_json()["error"]["details"][0]["field"] == "priority"

    bad_assignee = client.patch(
        f"/api/v1/incidents/{incident.id}",
        json={"assigned_to": 9999},
        headers={"X-CSRF-Token": csrf_token()},
    )
    assert bad_assignee.status_code == 422
    assert bad_assignee.get_json()["error"]["details"][0]["field"] == "assigned_to"

    assigned = client.patch(
        f"/api/v1/incidents/{incident.id}",
        json={"assigned_to": analyst.id, "summary": "Triaged by the on-call analyst."},
        headers={"X-CSRF-Token": csrf_token()},
    )
    assert assigned.status_code == 200
    body = assigned.get_json()["incident"]
    assert body["assigned_to"]["id"] == analyst.id
    assert body["summary"] == "Triaged by the on-call analyst."


def test_invalid_status_filter_and_unknown_parameter_are_rejected(client, make_user, login):
    make_user("view", UserRole.VIEWER)
    assert login("view").status_code == 200

    assert client.get("/api/v1/incidents?status=nope").status_code == 422
    assert client.get("/api/v1/incidents?sort=title").status_code == 422
    assert client.get("/api/v1/incidents?bogus=1").status_code == 422
    assert client.get("/api/v1/incidents?per_page=500").status_code == 422


def test_incidents_can_be_filtered_and_paginated(
    client, make_user, login, make_source, ingest, make_event
):
    make_user("view", UserRole.VIEWER)
    assert login("view").status_code == 200
    _source, token = make_source("collector")
    push_failures(ingest, make_event, token, 10, start=datetime(2026, 11, 14, 10, 0, tzinfo=UTC))
    push_scan(ingest, make_event, token)

    all_items = client.get("/api/v1/incidents").get_json()
    assert all_items["pagination"]["total"] == 2

    high = client.get("/api/v1/incidents?severity=high").get_json()
    assert high["pagination"]["total"] == 2

    recon = client.get("/api/v1/incidents?category=reconnaissance").get_json()
    assert recon["pagination"]["total"] == 1

    search = client.get("/api/v1/incidents?q=port").get_json()
    assert search["pagination"]["total"] == 1

    page = client.get("/api/v1/incidents?per_page=1&page=2").get_json()
    assert page["pagination"] == {"page": 2, "per_page": 1, "total": 2, "pages": 2}


def test_duplicate_event_never_produces_a_second_detection(
    client, make_user, login, make_source, ingest, make_event
):
    make_user("view", UserRole.VIEWER)
    assert login("view").status_code == 200
    _source, token = make_source("collector")
    payload = make_event(
        event_type="process.start",
        occurred_at=iso(datetime(2026, 11, 14, 16, 0, tzinfo=UTC)),
        process_name="powershell.exe",
        source_ip=None,
        external_event_id="suspicious-1",
        attributes={"parent_process": "winword.exe", "signer": "unsigned"},
    )
    first = ingest(token, payload)
    second = ingest(token, payload)

    assert first.status_code == 201
    assert first.get_json()["detections_created"] == 1
    assert second.status_code == 200
    assert second.get_json()["detections_created"] == 0
    assert len(incidents()) == 1
    assert first_incident(client)["detection_count"] == 1


def test_detection_list_and_detail_expose_evidence_to_viewers(
    client, make_user, login, make_source, ingest, make_event
):
    make_user("view", UserRole.VIEWER)
    assert login("view").status_code == 200
    _source, token = make_source("collector")
    push_failures(ingest, make_event, token, 10, start=datetime(2026, 11, 14, 10, 0, tzinfo=UTC))

    listing = client.get("/api/v1/detections").get_json()
    assert listing["pagination"]["total"] == 1
    item = listing["data"][0]
    assert item["rule"]["rule_key"] == "repeated_auth_failures"
    assert item["severity"] == "high"
    assert "matched_fields" in item["evidence"]

    detail = client.get(f"/api/v1/detections/{item['id']}").get_json()
    assert len(detail["detection"]["event_ids"]) == 10
    assert len(detail["events"]) == 10
    assert all("raw_payload_json" not in event for event in detail["events"])

    assert client.get("/api/v1/detections?event_id=1").status_code == 200
    assert client.get("/api/v1/detections?rule_id=1").status_code == 200
    assert client.get("/api/v1/detections/9999").status_code == 404
    assert client.get("/api/v1/incidents/9999").status_code == 404
    assert client.get("/api/v1/incidents/9999/timeline").status_code == 404


def test_detection_engine_survives_events_with_unexpected_attribute_types(
    client, make_user, login, make_source, ingest, make_event
):
    make_user("view", UserRole.VIEWER)
    assert login("view").status_code == 200
    _source, token = make_source("collector")
    start = datetime(2026, 11, 14, 17, 0, tzinfo=UTC)
    for index in range(20):
        response = ingest(
            token,
            make_event(
                event_type="network.scan_probe",
                occurred_at=iso(start + timedelta(seconds=index)),
                username=None,
                source_ip="192.0.2.90",
                attributes={"destination_port": {"nested": index}} if index < 5 else {},
            ),
        )
        assert response.status_code == 201

    assert incidents() == []
    stored = db.session.execute(select(SecurityEvent)).scalars()
    assert len(list(stored)) == 20
