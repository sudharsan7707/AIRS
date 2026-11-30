"""Event ingestion API (`docs/06` §5.1-§5.3, `docs/10` §2).

Covers the documented cases: valid and invalid ingestion, source
authentication, duplicate/idempotency handling, payload limits, sanitization,
role-based field visibility, and query validation.
"""

from __future__ import annotations

import json

from app.domain.enums import DataSourceStatus, UserRole
from app.extensions import db
from app.models.event import SecurityEvent
from sqlalchemy import select


def event_payload(**overrides):
    base = {
        "event_type": "authentication.failure",
        "occurred_at": "2026-11-14T10:00:00Z",
        "external_event_id": "evt-0001",
        "host_name": "LAB-WIN-01",
        "source_ip": "192.0.2.25",
        "destination_ip": "192.0.2.10",
        "username": "lab-user",
        "process_name": "powershell.exe",
        "severity_hint": "medium",
        "attributes": {"failure_count_window": 12, "window_seconds": 60},
        "is_synthetic": True,
    }
    base.update(overrides)
    return base


def ingest(client, token, body, *, headers=None):
    return client.post(
        "/api/v1/events/ingest",
        json=body,
        headers={"Authorization": f"Bearer {token}", **(headers or {})},
    )


def stored_events() -> list[SecurityEvent]:
    return list(db.session.execute(select(SecurityEvent).order_by(SecurityEvent.id)).scalars())


def test_valid_event_is_persisted_with_its_provenance(client, make_source):
    source, token = make_source("collector-a")

    response = ingest(client, token, event_payload())

    assert response.status_code == 201
    body = response.get_json()
    assert body["status"] == "accepted"
    assert body["detections_created"] == 0
    assert isinstance(body["event_id"], int)

    events = stored_events()
    assert len(events) == 1
    event = events[0]
    assert event.id == body["event_id"]
    assert event.source_id == source.id
    assert event.event_type.value == "authentication.failure"
    assert event.external_event_id == "evt-0001"
    assert event.is_synthetic is True
    assert event.raw_payload_truncated is False
    assert event.normalized_payload_json["attributes"]["window_seconds"] == 60

    db.session.refresh(source)
    assert source.last_seen_at is not None


def test_unknown_event_type_is_rejected_with_the_field(client, make_source):
    _source, token = make_source()

    response = ingest(client, token, event_payload(event_type="authentication.failureish"))

    assert response.status_code == 422
    error = response.get_json()["error"]
    assert error["code"] == "VALIDATION_ERROR"
    assert any(detail["field"] == "event_type" for detail in error["details"])
    assert stored_events() == []


def test_missing_occurred_at_is_rejected(client, make_source):
    _source, token = make_source()
    body = event_payload()
    body.pop("occurred_at")

    response = ingest(client, token, body)

    assert response.status_code == 422
    assert any(
        detail["field"] == "occurred_at" for detail in response.get_json()["error"]["details"]
    )


def test_timestamp_without_offset_is_rejected(client, make_source):
    _source, token = make_source()

    response = ingest(client, token, event_payload(occurred_at="2026-11-14T10:00:00"))

    assert response.status_code == 422
    assert any(
        detail["field"] == "occurred_at" for detail in response.get_json()["error"]["details"]
    )


def test_invalid_ip_is_rejected(client, make_source):
    _source, token = make_source()

    response = ingest(client, token, event_payload(source_ip="999.1.1.1"))

    assert response.status_code == 422
    assert any(detail["field"] == "source_ip" for detail in response.get_json()["error"]["details"])


def test_unknown_field_is_rejected(client, make_source):
    _source, token = make_source()

    response = ingest(client, token, event_payload(destination_port=443))

    assert response.status_code == 422
    assert any(
        detail["field"] == "destination_port" for detail in response.get_json()["error"]["details"]
    )


def test_ip_is_canonicalised(client, make_source):
    _source, token = make_source()

    response = ingest(
        client,
        token,
        event_payload(source_ip="2001:0db8:0000:0000:0000:0000:0000:0001"),
    )

    assert response.status_code == 201
    assert stored_events()[0].source_ip == "2001:db8::1"


def test_credential_fields_are_redacted_in_storage(client, make_source):
    _source, token = make_source()

    response = ingest(
        client,
        token,
        event_payload(
            attributes={"password": "hunter2", "authorization": "Bearer abc", "port": 22}
        ),
    )

    assert response.status_code == 201
    attributes = stored_events()[0].normalized_payload_json["attributes"]
    assert attributes["password"] == "[redacted]"
    assert attributes["authorization"] == "[redacted]"
    assert attributes["port"] == 22
    raw = json.dumps(stored_events()[0].raw_payload_json)
    assert "hunter2" not in raw


def test_control_characters_are_stripped(client, make_source):
    _source, token = make_source()

    response = ingest(client, token, event_payload(host_name="LAB\x00WIN\x07-01"))

    assert response.status_code == 201
    assert stored_events()[0].host_name == "LABWIN-01"


def test_too_many_attributes_are_rejected(client, make_source):
    _source, token = make_source()
    attributes = {f"key_{index}": index for index in range(33)}

    response = ingest(client, token, event_payload(attributes=attributes))

    assert response.status_code == 422
    assert any(
        detail["field"] == "attributes" for detail in response.get_json()["error"]["details"]
    )


def test_deeply_nested_attributes_are_rejected(client, make_source):
    _source, token = make_source()
    nested = {"a": {"b": {"c": {"d": {"e": 1}}}}}

    response = ingest(client, token, event_payload(attributes=nested))

    assert response.status_code == 422


def test_repeated_external_id_is_reported_as_a_duplicate(client, make_source):
    _source, token = make_source()

    first = ingest(client, token, event_payload())
    second = ingest(client, token, event_payload())

    assert first.status_code == 201
    assert second.status_code == 200
    assert second.get_json()["status"] == "duplicate"
    assert second.get_json()["event_id"] == first.get_json()["event_id"]
    assert len(stored_events()) == 1


def test_events_without_external_id_are_always_stored(client, make_source):
    _source, token = make_source()
    body = event_payload()
    body.pop("external_event_id")

    assert ingest(client, token, body).status_code == 201
    assert ingest(client, token, body).status_code == 201
    assert len(stored_events()) == 2


def test_event_over_the_documented_size_is_rejected_with_422(client, make_source):
    _source, token = make_source()

    response = ingest(client, token, event_payload(attributes={"blob": "x" * 70_000}))

    assert response.status_code == 422
    assert any(detail["field"] == "body" for detail in response.get_json()["error"]["details"])
    assert stored_events() == []


def test_request_body_over_the_global_limit_returns_413(client, make_source):
    _source, token = make_source()

    response = client.post(
        "/api/v1/events/ingest",
        data=json.dumps(event_payload(attributes={"blob": "x" * 300_000})).encode(),
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
    )

    assert response.status_code == 413
    assert response.get_json()["error"]["code"] == "PAYLOAD_TOO_LARGE"


def test_ingestion_requires_authentication(client):
    response = client.post("/api/v1/events/ingest", json=event_payload())

    assert response.status_code == 401
    assert response.get_json()["error"]["code"] == "AUTHENTICATION_REQUIRED"


def test_unknown_token_is_refused(client):
    response = ingest(client, "airs_src_not-a-real-token", event_payload())

    assert response.status_code == 401
    assert response.get_json()["error"]["code"] == "INVALID_CREDENTIALS"


def test_revoked_token_is_refused(client, make_source):
    _source, token = make_source(revoked=True)

    response = ingest(client, token, event_payload())

    assert response.status_code == 401
    assert stored_events() == []


def test_disabled_source_is_refused_with_the_documented_code(client, make_source):
    _source, token = make_source(status=DataSourceStatus.DISABLED)

    response = ingest(client, token, event_payload())

    assert response.status_code == 403
    assert response.get_json()["error"]["code"] == "SOURCE_DISABLED"


def test_non_json_body_is_refused(client, make_source):
    _source, token = make_source()

    response = client.post(
        "/api/v1/events/ingest",
        data="event_type=authentication.failure",
        headers={"Authorization": f"Bearer {token}", "Content-Type": "text/plain"},
    )

    assert response.status_code == 415
    assert response.get_json()["error"]["code"] == "UNSUPPORTED_MEDIA_TYPE"


def test_session_ingestion_requires_csrf(client, make_user, login, make_source):
    make_source("session-source")
    make_user("ana", UserRole.ANALYST)
    assert login("ana").status_code == 200

    response = client.post(
        "/api/v1/events/ingest",
        json=event_payload(source="session-source"),
    )

    assert response.status_code == 403
    assert response.get_json()["error"]["code"] == "CSRF_ERROR"
    assert stored_events() == []


def test_session_ingestion_works_with_csrf(client, make_user, login, make_source, csrf_token):
    make_source("session-source")
    make_user("ana", UserRole.ANALYST)
    assert login("ana").status_code == 200

    response = client.post(
        "/api/v1/events/ingest",
        json=event_payload(source="session-source"),
        headers={"X-CSRF-Token": csrf_token()},
    )

    assert response.status_code == 201
    assert len(stored_events()) == 1


def test_session_ingestion_requires_a_known_source(client, make_user, login, csrf_token):
    make_user("ana", UserRole.ANALYST)
    assert login("ana").status_code == 200

    response = client.post(
        "/api/v1/events/ingest",
        json=event_payload(source="does-not-exist"),
        headers={"X-CSRF-Token": csrf_token()},
    )

    assert response.status_code == 422
    assert any(detail["field"] == "source" for detail in response.get_json()["error"]["details"])


def test_event_list_requires_a_session(client):
    response = client.get("/api/v1/events")

    assert response.status_code == 401


def test_event_list_filters_by_type_and_paginates(client, make_user, login, make_source):
    _source, token = make_source()
    for index in range(3):
        ingest(
            client,
            token,
            event_payload(external_event_id=f"evt-{index}", event_type="authentication.failure"),
        )
    ingest(client, token, event_payload(external_event_id="evt-9", event_type="process.start"))

    make_user("view", UserRole.VIEWER)
    assert login("view").status_code == 200

    filtered = client.get("/api/v1/events?event_type=process.start").get_json()
    assert filtered["pagination"]["total"] == 1
    assert filtered["data"][0]["event_type"] == "process.start"

    page = client.get("/api/v1/events?per_page=2&page=1").get_json()
    assert page["pagination"] == {"page": 1, "per_page": 2, "total": 4, "pages": 2}
    assert len(page["data"]) == 2


def test_event_list_rejects_unknown_parameters(client, make_user, login):
    make_user("view", UserRole.VIEWER)
    assert login("view").status_code == 200

    assert client.get("/api/v1/events?limit=5").status_code == 422
    assert client.get("/api/v1/events?per_page=101").status_code == 422
    assert client.get("/api/v1/events?sort=host_name").status_code == 422
    assert client.get("/api/v1/events?event_type=nope").status_code == 422
    assert client.get("/api/v1/events?is_synthetic=maybe").status_code == 422


def test_viewers_do_not_receive_attributes(client, make_user, login, make_source):
    _source, token = make_source()
    ingest(client, token, event_payload())

    make_user("view", UserRole.VIEWER)
    assert login("view").status_code == 200

    item = client.get("/api/v1/events").get_json()["data"][0]
    assert "attributes" not in item
    assert item["host_name"] == "LAB-WIN-01"


def test_analysts_receive_sanitized_attributes(client, make_user, login, make_source):
    _source, token = make_source()
    ingest(client, token, event_payload())

    make_user("ana", UserRole.ANALYST)
    assert login("ana").status_code == 200

    item = client.get("/api/v1/events").get_json()["data"][0]
    assert item["attributes"]["failure_count_window"] == 12


def test_analyst_detail_hides_the_raw_payload_but_flags_it(client, make_user, login, make_source):
    _source, token = make_source()
    event_id = ingest(client, token, event_payload()).get_json()["event_id"]

    make_user("ana", UserRole.ANALYST)
    assert login("ana").status_code == 200

    analyst_view = client.get(f"/api/v1/events/{event_id}").get_json()["event"]
    assert "raw_payload_json" not in analyst_view
    assert analyst_view["raw_payload_available"] is True
    assert "attributes" in analyst_view


def test_admin_detail_includes_the_raw_payload(client, make_user, login, make_source):
    _source, token = make_source()
    event_id = ingest(client, token, event_payload()).get_json()["event_id"]

    make_user("root", UserRole.ADMIN)
    assert login("root").status_code == 200

    admin_view = client.get(f"/api/v1/events/{event_id}").get_json()["event"]
    assert admin_view["raw_payload_json"]["event_type"] == "authentication.failure"


def test_missing_event_returns_404(client, make_user, login):
    make_user("view", UserRole.VIEWER)
    assert login("view").status_code == 200

    response = client.get("/api/v1/events/999")

    assert response.status_code == 404
    assert response.get_json()["error"]["code"] == "NOT_FOUND"
