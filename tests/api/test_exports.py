"""Export endpoints (`docs/06` §11, `docs/09` §4.1, `docs/18` ADR-021).

Every test goes through the real endpoints: a download that bypassed
authorization, the cap or the CSV protection would be a security regression,
not a cosmetic one. Incidents and audit rows are inserted directly where no
API can create a historical row; events go through ingestion so their stored
shape is the one a collector produces.
"""

from __future__ import annotations

import csv
import io
import json
from datetime import UTC, datetime, timedelta

import pytest
from app.domain.enums import IncidentCategory, IncidentStatus, Severity, UserRole
from app.extensions import db
from app.models.audit import AuditLog
from app.models.incident import Incident
from app.models.user import User
from app.services import audit as audit_service
from app.services import exports as exports_service
from sqlalchemy import insert, select


def iso(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat().replace("+00:00", "Z")


def make_incident(
    *,
    title: str = "Test incident",
    summary: str = "test incident summary",
    severity: Severity = Severity.HIGH,
    status: IncidentStatus = IncidentStatus.OPEN,
    last_seen_at: datetime | None = None,
    assigned_to: int | None = None,
    incident_key: str = "repeated_auth_failures:abc123",
    closure_reason: str | None = None,
) -> Incident:
    """Insert one incident with the fields its model requires."""
    moment = last_seen_at or datetime.now(UTC)
    incident = Incident(
        incident_key=incident_key,
        title=title,
        category=IncidentCategory.CREDENTIAL_ATTACK,
        severity=severity,
        status=status,
        confidence=0.9,
        summary=summary,
        first_seen_at=moment - timedelta(minutes=5),
        last_seen_at=moment,
        assigned_to=assigned_to,
        closed_at=moment if status is IncidentStatus.RESOLVED else None,
        closure_reason=closure_reason,
    )
    db.session.add(incident)
    db.session.commit()
    return incident


def read_csv(response) -> list[list[str]]:
    """Parse a CSV response body into rows."""
    return list(csv.reader(io.StringIO(response.get_data(as_text=True))))


def header_index(header: list[str], column: str) -> int:
    return header.index(column)


@pytest.fixture()
def signed_in(client, make_user, login):
    """Sign in a role; returns the client."""

    def _as(username: str, role: UserRole):
        make_user(username, role)
        response = login(username)
        assert response.status_code == 200
        return client

    return _as


@pytest.fixture()
def collector(make_source, ingest, make_event):
    """Create a source and return a callable that ingests one event."""

    def _ingest(**overrides):
        source, token = make_source(f"collector-{datetime.now(UTC).timestamp()}")
        response = ingest(token, make_event(**overrides))
        assert response.status_code == 201, response.get_json()
        return source, response.get_json()["event_id"]

    return _ingest


EXPORT_PATHS = (
    "/api/v1/exports/incidents",
    "/api/v1/exports/events",
    "/api/v1/exports/audit-logs",
)


# --- authentication and permissions -----------------------------------------


@pytest.mark.parametrize("path", EXPORT_PATHS)
def test_exports_require_authentication(client, path):
    response = client.get(path)

    assert response.status_code == 401
    assert response.get_json()["error"]["code"] == "AUTHENTICATION_REQUIRED"


@pytest.mark.parametrize("path", EXPORT_PATHS)
def test_viewers_are_forbidden_from_every_export(client, signed_in, path):
    signed_in("view", UserRole.VIEWER)

    response = client.get(path)

    assert response.status_code == 403
    assert response.get_json()["error"]["code"] == "FORBIDDEN"


def test_analysts_export_incidents_and_events_but_not_audit_logs(client, signed_in):
    signed_in("ana", UserRole.ANALYST)

    assert client.get("/api/v1/exports/incidents").status_code == 200
    assert client.get("/api/v1/exports/events").status_code == 200

    denied = client.get("/api/v1/exports/audit-logs")
    assert denied.status_code == 403
    assert denied.get_json()["error"]["code"] == "FORBIDDEN"


def test_admins_export_audit_logs(client, signed_in):
    signed_in("root", UserRole.ADMIN)

    response = client.get("/api/v1/exports/audit-logs")

    assert response.status_code == 200
    assert response.headers["Content-Type"].startswith("text/csv")


# --- formats ----------------------------------------------------------------


def test_default_format_is_csv(client, signed_in):
    signed_in("ana", UserRole.ANALYST)
    make_incident()

    response = client.get("/api/v1/exports/incidents")

    assert response.status_code == 200
    assert response.headers["Content-Type"] == "text/csv; charset=utf-8"
    disposition = response.headers["Content-Disposition"]
    assert disposition.startswith('attachment; filename="airs-incidents-')
    assert disposition.endswith('.csv"')


def test_explicit_csv_and_json_formats(client, signed_in, collector):
    signed_in("ana", UserRole.ANALYST)
    collector()

    csv_response = client.get("/api/v1/exports/events?format=csv")
    json_response = client.get("/api/v1/exports/events?format=json")

    assert csv_response.headers["Content-Type"] == "text/csv; charset=utf-8"
    assert csv_response.headers["Content-Disposition"].endswith('.csv"')

    assert json_response.status_code == 200
    assert json_response.headers["Content-Type"] == "application/json; charset=utf-8"
    assert json_response.headers["Content-Disposition"].startswith(
        'attachment; filename="airs-events-'
    )
    assert json_response.headers["Content-Disposition"].endswith('.json"')
    assert isinstance(json_response.get_json(), list)


@pytest.mark.parametrize("path", EXPORT_PATHS)
def test_unsupported_format_is_a_validation_error(client, signed_in, path):
    signed_in("root", UserRole.ADMIN)

    response = client.get(f"{path}?format=xlsx")

    assert response.status_code == 422
    body = response.get_json()["error"]
    assert body["code"] == "VALIDATION_ERROR"
    assert body["details"][0]["field"] == "format"


def test_unknown_export_parameter_is_rejected(client, signed_in):
    signed_in("ana", UserRole.ANALYST)

    response = client.get("/api/v1/exports/incidents?per_page=5")

    assert response.status_code == 422
    assert response.get_json()["error"]["details"][0]["field"] == "per_page"


def test_no_export_is_cached(client, signed_in):
    signed_in("ana", UserRole.ANALYST)

    assert client.get("/api/v1/exports/incidents").headers["Cache-Control"] == "no-store"


# --- data and filters -------------------------------------------------------


def test_incident_csv_header_and_rows(client, signed_in):
    signed_in("ana", UserRole.ANALYST)
    incident = make_incident(title="Failed logins from LAB-WIN-01")

    rows = read_csv(client.get("/api/v1/exports/incidents"))

    assert rows[0] == list(exports_service.INCIDENT_COLUMNS)
    assert len(rows) == 2
    record = dict(zip(rows[0], rows[1], strict=True))
    assert record["id"] == str(incident.id)
    assert record["title"] == incident.title
    assert record["severity"] == "high"
    assert record["status"] == "open"
    assert record["category"] == "credential_attack"
    assert record["first_seen_at"].endswith("Z")


def test_incident_json_uses_the_same_columns_and_values(client, signed_in):
    signed_in("ana", UserRole.ANALYST)
    make_incident(title="JSON incident", severity=Severity.LOW)

    body = client.get("/api/v1/exports/incidents?format=json").get_json()

    assert len(body) == 1
    assert list(body[0]) == list(exports_service.INCIDENT_COLUMNS)
    assert body[0]["title"] == "JSON incident"
    assert body[0]["severity"] == "low"
    assert body[0]["confidence"] == pytest.approx(0.9)
    assert body[0]["assigned_to"] is None
    assert body[0]["closed_at"] is None


def test_incident_filters_apply_to_both_formats(client, signed_in):
    signed_in("ana", UserRole.ANALYST)
    make_incident(title="Brute force burst", severity=Severity.HIGH)
    make_incident(title="Odd outbound traffic", severity=Severity.LOW)

    for export_format in ("csv", "json"):
        response = client.get(f"/api/v1/exports/incidents?format={export_format}&severity=low")
        if export_format == "csv":
            rows = read_csv(response)
            assert len(rows) == 2
            assert rows[1][header_index(rows[0], "title")] == "Odd outbound traffic"
        else:
            body = response.get_json()
            assert [row["title"] for row in body] == ["Odd outbound traffic"]


def test_incident_search_filter_uses_the_existing_title_and_summary_match(client, signed_in):
    signed_in("ana", UserRole.ANALYST)
    make_incident(title="Port scan from 192.0.2.7")
    make_incident(title="Unrelated", summary="port scan follow-up")

    body = client.get("/api/v1/exports/incidents?format=json&q=port%20scan").get_json()

    assert len(body) == 2


def test_incident_date_filter_uses_last_seen_at(client, signed_in):
    signed_in("ana", UserRole.ANALYST)
    now = datetime.now(UTC)
    make_incident(title="Old", last_seen_at=now - timedelta(days=10))
    make_incident(title="Recent", last_seen_at=now)

    response = client.get(
        "/api/v1/exports/incidents",
        query_string={"format": "json", "from": iso(now - timedelta(days=2))},
    )

    assert [row["title"] for row in response.get_json()] == ["Recent"]


def test_event_date_filter_uses_occurred_at(client, signed_in, collector):
    signed_in("ana", UserRole.ANALYST)
    collector(occurred_at="2026-11-01T10:00:00Z")
    collector(occurred_at="2026-11-20T10:00:00Z")

    response = client.get(
        "/api/v1/exports/events",
        query_string={"format": "json", "from": "2026-11-15T00:00:00Z"},
    )

    body = response.get_json()
    assert len(body) == 1
    assert body[0]["occurred_at"].startswith("2026-11-20")


def test_event_filters_and_ordering_are_deterministic(client, signed_in, collector):
    signed_in("ana", UserRole.ANALYST)
    first_source, first_id = collector(occurred_at="2026-11-10T10:00:00Z")
    collector(occurred_at="2026-11-11T10:00:00Z")

    filtered = client.get(
        "/api/v1/exports/events",
        query_string={"format": "json", "source_id": first_source.id},
    ).get_json()
    assert [row["id"] for row in filtered] == [first_id]

    default_order = client.get("/api/v1/exports/events?format=json").get_json()
    # `-received_at` is the collection default, so the newest ingest comes first.
    assert [row["id"] for row in default_order] == sorted(
        (row["id"] for row in default_order), reverse=True
    )


def test_repeated_exports_are_byte_identical(client, signed_in):
    signed_in("ana", UserRole.ANALYST)
    moment = datetime.now(UTC)
    make_incident(title="same time A", last_seen_at=moment)
    make_incident(title="same time B", last_seen_at=moment)

    first = client.get("/api/v1/exports/incidents").get_data()
    second = client.get("/api/v1/exports/incidents").get_data()

    assert first == second


def test_empty_exports_keep_their_shape(client, signed_in):
    signed_in("ana", UserRole.ANALYST)

    csv_rows = read_csv(client.get("/api/v1/exports/events"))
    assert csv_rows == [list(exports_service.EVENT_COLUMNS)]

    assert client.get("/api/v1/exports/events?format=json").get_json() == []


def test_incident_export_omits_the_closure_reason(client, signed_in):
    signed_in("ana", UserRole.ANALYST)
    make_incident(
        title="Closed incident",
        status=IncidentStatus.RESOLVED,
        closure_reason="analyst confirmed benign activity",
    )

    text = client.get("/api/v1/exports/incidents").get_data(as_text=True)

    assert "closure_reason" not in text
    assert "analyst confirmed benign activity" not in text


def test_event_export_excludes_attributes_and_raw_payloads(
    client, signed_in, make_source, ingest, make_event
):
    signed_in("ana", UserRole.ANALYST)
    _source, token = make_source()
    response = ingest(
        token,
        make_event(attributes={"matched_secret": "hunter2-attribute"}),
    )
    assert response.status_code == 201

    text = client.get("/api/v1/exports/events").get_data(as_text=True)

    assert "hunter2-attribute" not in text
    assert "raw_payload" not in text
    assert "attributes" not in text


def test_exports_never_include_credential_material(client, signed_in, make_user):
    make_user("other", UserRole.ANALYST)
    signed_in("root", UserRole.ADMIN)
    admin = db.session.execute(select(User).where(User.username == "root")).scalar_one()

    text = client.get("/api/v1/exports/audit-logs").get_data(as_text=True)

    assert admin.password_hash not in text
    assert "argon2" not in text
    assert "session_id" not in text
    assert "csrf" not in text.lower()


def test_audit_export_respects_admin_visibility_and_filters(client, signed_in):
    signed_in("root", UserRole.ADMIN)
    admin = db.session.execute(select(User).where(User.username == "root")).scalar_one()
    audit_service.record(
        "settings.updated",
        entity_type="setting",
        entity_id=7,
        details={"key": "detection.window_minutes"},
        actor_user_id=admin.id,
    )
    audit_service.record("demo.reset", entity_type="system", actor_user_id=admin.id)
    db.session.commit()

    body = client.get(
        "/api/v1/exports/audit-logs",
        query_string={"format": "json", "action": "settings.updated"},
    ).get_json()

    assert len(body) == 1
    row = body[0]
    assert row["action"] == "settings.updated"
    assert row["actor_user_id"] == admin.id
    assert row["actor_username"] == "root"
    assert row["outcome"] == "success"
    assert row["details"] == {"key": "detection.window_minutes"}
    assert list(row) == list(exports_service.AUDIT_COLUMNS)


def test_audit_export_honours_the_date_filter(client, signed_in):
    signed_in("root", UserRole.ADMIN)
    audit_service.record("demo.reset", entity_type="system")
    db.session.commit()

    future = iso(datetime.now(UTC) + timedelta(hours=1))
    assert client.get(f"/api/v1/exports/audit-logs?format=json&from={future}").get_json() == []


# --- row cap ----------------------------------------------------------------


def test_documented_row_cap_is_fifty_thousand():
    assert exports_service.MAX_EXPORT_ROWS == 50_000


def test_export_at_the_cap_succeeds(client, signed_in, monkeypatch):
    signed_in("ana", UserRole.ANALYST)
    monkeypatch.setattr(exports_service, "MAX_EXPORT_ROWS", 2)
    make_incident(title="one")
    make_incident(title="two")

    response = client.get("/api/v1/exports/incidents?format=json")

    assert response.status_code == 200
    assert len(response.get_json()) == 2


def test_export_over_the_cap_is_refused_without_truncation(client, signed_in, monkeypatch):
    signed_in("ana", UserRole.ANALYST)
    monkeypatch.setattr(exports_service, "MAX_EXPORT_ROWS", 2)
    for title in ("one", "two", "three"):
        make_incident(title=title)

    response = client.get("/api/v1/exports/incidents")

    assert response.status_code == 422
    error = response.get_json()["error"]
    assert error["code"] == "VALIDATION_ERROR"
    assert error["details"][0]["field"] == "rows"
    assert "50,000" not in error["details"][0]["reason"]  # the monkeypatched cap is reported
    assert "3 rows" in error["details"][0]["reason"]
    assert response.headers["Content-Type"] != "text/csv; charset=utf-8"


def test_refused_export_writes_no_success_audit_entry(client, signed_in, monkeypatch):
    signed_in("ana", UserRole.ANALYST)
    monkeypatch.setattr(exports_service, "MAX_EXPORT_ROWS", 1)
    make_incident()
    make_incident()

    assert client.get("/api/v1/exports/incidents").status_code == 422

    generated = db.session.execute(
        select(AuditLog).where(AuditLog.action == "export.generated")
    ).scalars()
    assert list(generated) == []


# --- CSV formula injection --------------------------------------------------


@pytest.mark.parametrize("prefix", ["=", "+", "-", "@", "\t", "\r"])
def test_csv_cells_starting_with_a_formula_prefix_are_neutralised(client, signed_in, prefix):
    signed_in("ana", UserRole.ANALYST)
    make_incident(title=f"{prefix}SUM(A1:A2)")

    rows = read_csv(client.get("/api/v1/exports/incidents"))
    value = rows[1][header_index(rows[0], "title")]

    assert value == f"'{prefix}SUM(A1:A2)"
    assert value.startswith("'")


def test_ordinary_text_is_not_altered(client, signed_in):
    signed_in("ana", UserRole.ANALYST)
    make_incident(title="Repeated authentication failures")

    rows = read_csv(client.get("/api/v1/exports/incidents"))

    assert rows[1][header_index(rows[0], "title")] == "Repeated authentication failures"


def test_numeric_columns_stay_numeric(client, signed_in):
    signed_in("ana", UserRole.ANALYST)
    make_incident()

    rows = read_csv(client.get("/api/v1/exports/incidents"))
    record = dict(zip(rows[0], rows[1], strict=True))

    # A float is written as a value, so no apostrophe and no quoting is added.
    assert record["confidence"] == "0.9"
    assert not record["confidence"].startswith("'")


def test_empty_and_null_values_stay_empty(client, signed_in):
    signed_in("ana", UserRole.ANALYST)
    make_incident()

    rows = read_csv(client.get("/api/v1/exports/incidents"))
    record = dict(zip(rows[0], rows[1], strict=True))

    assert record["assigned_to"] == ""
    assert record["closed_at"] == ""


def test_unicode_text_round_trips(client, signed_in):
    signed_in("ana", UserRole.ANALYST)
    make_incident(title="Ünïcödé — naïve café")

    response = client.get("/api/v1/exports/incidents")
    rows = read_csv(response)

    assert rows[1][header_index(rows[0], "title")] == "Ünïcödé — naïve café"
    assert "charset=utf-8" in response.headers["Content-Type"]
    assert "Ünïcödé" in response.get_data(as_text=True)


def test_commas_quotes_and_newlines_are_escaped_by_the_csv_writer(client, signed_in):
    signed_in("ana", UserRole.ANALYST)
    title = 'He said "stop", then left\nsecond line'
    make_incident(title=title)

    rows = read_csv(client.get("/api/v1/exports/incidents"))

    assert rows[1][header_index(rows[0], "title")] == title
    # One header plus one record: the embedded newline did not create a row.
    assert len(rows) == 2


# --- audit logging ----------------------------------------------------------


def export_audit_details() -> list[dict]:
    rows = db.session.execute(
        select(AuditLog).where(AuditLog.action == "export.generated")
    ).scalars()
    return [row.details_json for row in rows]


def test_successful_export_writes_one_audit_entry(client, signed_in):
    signed_in("ana", UserRole.ANALYST)
    user = db.session.execute(select(User).where(User.username == "ana")).scalar_one()
    make_incident(title="first")
    make_incident(title="second")

    assert client.get("/api/v1/exports/incidents?format=csv").status_code == 200

    details = export_audit_details()
    assert len(details) == 1
    assert details[0]["export_type"] == "incidents"
    assert details[0]["format"] == "csv"
    assert details[0]["row_count"] == 2
    assert details[0]["filters"] == {}

    entry = db.session.execute(
        select(AuditLog).where(AuditLog.action == "export.generated")
    ).scalar_one()
    assert entry.actor_user_id == user.id
    assert entry.outcome.value == "success"
    assert entry.entity_type == "export"


def test_audit_entry_records_applied_filters_without_row_content(client, signed_in):
    signed_in("ana", UserRole.ANALYST)
    make_incident(title="Sensitive incident title", severity=Severity.LOW)
    make_incident(title="Other", severity=Severity.HIGH)

    client.get("/api/v1/exports/incidents?severity=low&format=json")

    details = export_audit_details()
    assert len(details) == 1
    assert details[0]["filters"] == {"severity": "low"}
    assert details[0]["row_count"] == 1

    serialised = json.dumps(details[0])
    assert "Sensitive incident title" not in serialised
    assert "test incident summary" not in serialised


def test_each_export_type_writes_its_own_audit_entry(client, signed_in, collector):
    signed_in("root", UserRole.ADMIN)
    collector()

    assert client.get("/api/v1/exports/incidents").status_code == 200
    assert client.get("/api/v1/exports/events").status_code == 200
    assert client.get("/api/v1/exports/audit-logs").status_code == 200

    details = export_audit_details()
    assert {item["export_type"] for item in details} == {"incidents", "events", "audit-logs"}
    assert len(details) == 3


# --- rate limiting ----------------------------------------------------------


def _login_limited(limited_app, username: str, role: UserRole) -> object:
    from tests.conftest import TEST_PASSWORD, create_user

    create_user(username, role=role, password=TEST_PASSWORD)
    client = limited_app.test_client()
    token = client.get("/api/v1/auth/csrf").get_json()["csrf_token"]
    response = client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": TEST_PASSWORD},
        headers={"X-CSRF-Token": token},
    )
    assert response.status_code == 200
    return client


def test_export_limit_is_five_requests_per_minute(limited_app):
    client = _login_limited(limited_app, "limit-admin", UserRole.ADMIN)

    for attempt in range(5):
        response = client.get("/api/v1/exports/incidents")
        assert response.status_code == 200, f"request {attempt + 1}: {response.get_json()}"

    blocked = client.get("/api/v1/exports/incidents")

    assert blocked.status_code == 429
    assert blocked.headers.get("Retry-After")
    assert blocked.get_json()["error"]["code"] == "RATE_LIMITED"


def test_export_limit_is_shared_by_all_three_exports(limited_app):
    client = _login_limited(limited_app, "limit-admin-2", UserRole.ADMIN)

    for path in (
        "/api/v1/exports/incidents",
        "/api/v1/exports/events",
        "/api/v1/exports/audit-logs",
        "/api/v1/exports/incidents",
        "/api/v1/exports/events",
    ):
        assert client.get(path).status_code == 200, path

    assert client.get("/api/v1/exports/audit-logs").status_code == 429


# --- row cap at its real size -----------------------------------------------


def bulk_insert_incidents(count: int) -> None:
    """Insert ``count`` matching incidents with one executemany statement."""
    moment = datetime(2026, 1, 1, tzinfo=UTC)
    db.session.execute(
        insert(Incident),
        [
            {
                "incident_key": f"cap-boundary:{index}",
                "title": f"Boundary incident {index}",
                "category": IncidentCategory.CREDENTIAL_ATTACK.value,
                "severity": Severity.LOW.value,
                "status": IncidentStatus.OPEN.value,
                "confidence": 0.5,
                "summary": "boundary row",
                "first_seen_at": moment,
                "last_seen_at": moment,
                "created_at": moment,
                "updated_at": moment,
            }
            for index in range(count)
        ],
    )
    db.session.commit()


def test_real_fifty_thousand_and_one_rows_are_refused(client, signed_in):
    """The configured cap, at its production value, refuses 50,001 real rows."""
    signed_in("ana", UserRole.ANALYST)
    bulk_insert_incidents(exports_service.MAX_EXPORT_ROWS + 1)

    response = client.get("/api/v1/exports/incidents")

    assert exports_service.MAX_EXPORT_ROWS == 50_000
    assert response.status_code == 422
    error = response.get_json()["error"]
    assert error["code"] == "VALIDATION_ERROR"
    assert error["details"][0]["field"] == "rows"
    assert "50001" in error["details"][0]["reason"]
    assert "50000" in error["details"][0]["reason"]
    assert not response.headers["Content-Type"].startswith("text/csv")
    assert "Boundary incident" not in response.get_data(as_text=True)
    assert export_audit_details() == []


# --- rate-limit headers -----------------------------------------------------


def test_rate_limit_headers_on_a_permitted_and_a_refused_export(limited_app):
    client = _login_limited(limited_app, "limit-headers", UserRole.ADMIN)
    before = datetime.now(UTC).timestamp()

    allowed = client.get("/api/v1/exports/incidents")

    assert allowed.status_code == 200
    assert allowed.headers["X-RateLimit-Limit"] == "5"
    assert allowed.headers["X-RateLimit-Remaining"] == "4"
    # Reset is the epoch second the window ends, not an HTTP date or a delta.
    allowed_reset = int(allowed.headers["X-RateLimit-Reset"])
    assert abs(allowed_reset - before) <= 120

    for _ in range(4):
        assert client.get("/api/v1/exports/incidents").status_code == 200

    blocked = client.get("/api/v1/exports/incidents")

    assert blocked.status_code == 429
    assert blocked.headers["X-RateLimit-Limit"] == "5"
    assert blocked.headers["X-RateLimit-Remaining"] == "0"
    assert int(blocked.headers["X-RateLimit-Reset"]) > 0
    assert blocked.headers["Retry-After"]
    assert blocked.get_json()["error"]["code"] == "RATE_LIMITED"


def test_an_unlimited_endpoint_carries_no_rate_limit_headers(limited_app):
    """`static` is exempt from the default limit, so it gets no rate-limit headers."""
    response = limited_app.test_client().get("/static/css/tokens.css")

    assert response.status_code == 200
    assert "X-RateLimit-Limit" not in response.headers
    assert "X-RateLimit-Remaining" not in response.headers
    assert "X-RateLimit-Reset" not in response.headers
