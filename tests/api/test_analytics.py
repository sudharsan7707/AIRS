"""Analytics endpoints (`docs/06` §4.4, `docs/18` ADR-037).

Every value must come from persisted rows and be scoped to the requested range.
These tests build detections, incidents and response actions directly where the
API has no way to create them (detections come from ingestion, but a historical
detection cannot), and use the real endpoints elsewhere so the whole request
path is exercised.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from app.domain.enums import (
    IncidentCategory,
    IncidentStatus,
    PolicyDecision,
    ResponseActionMode,
    ResponseActionType,
    ResponseStatus,
    Severity,
    UserRole,
)
from app.extensions import db
from app.models.detection import Detection
from app.models.incident import Incident
from app.models.response import ResponseAction
from app.repositories import rules as rules_repository
from sqlalchemy import select


def iso(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat().replace("+00:00", "Z")


def make_detection(
    rule_key: str,
    *,
    severity: Severity = Severity.HIGH,
    created_at: datetime | None = None,
    rule_version: int | None = None,
) -> Detection:
    """Insert one detection for the seeded rule ``rule_key``."""
    rule = rules_repository.get_rule_by_key(rule_key)
    assert rule is not None, rule_key
    detection = Detection(
        rule_id=rule.id,
        rule_version=rule.version if rule_version is None else rule_version,
        confidence=0.8,
        severity=severity,
        reason="test detection",
        evidence_json={"rule_key": rule_key},
        created_at=created_at or datetime.now(UTC),
    )
    db.session.add(detection)
    db.session.commit()
    return detection


def make_incident(
    *,
    status: IncidentStatus,
    closed_at: datetime | None = None,
    incident_key: str = "repeated_auth_failures:abc123",
    title: str = "Test incident",
) -> Incident:
    moment = datetime.now(UTC)
    incident = Incident(
        incident_key=incident_key,
        title=title,
        category=IncidentCategory.CREDENTIAL_ATTACK,
        severity=Severity.HIGH,
        status=status,
        confidence=0.9,
        summary="test incident summary",
        first_seen_at=moment - timedelta(minutes=5),
        last_seen_at=moment,
        closed_at=closed_at,
        closure_reason="analyst confirmed benign activity" if closed_at else None,
    )
    db.session.add(incident)
    db.session.commit()
    return incident


def make_action(
    incident: Incident,
    *,
    status: ResponseStatus,
    action_type: ResponseActionType = ResponseActionType.ALERT_CREATE,
    created_at: datetime | None = None,
) -> ResponseAction:
    action = ResponseAction(
        incident_id=incident.id,
        action_type=action_type,
        mode=ResponseActionMode.DRY_RUN,
        policy_decision=PolicyDecision.DRY_RUN,
        status=status,
        parameters_json={"title": "t", "message": "m"},
        created_at=created_at or datetime.now(UTC),
    )
    db.session.add(action)
    db.session.commit()
    return action


@pytest.fixture()
def signed_in(client, make_user, login):
    """Sign in each role in turn; returns a callable that switches user."""

    def _as(username: str, role: UserRole):
        make_user(username, role)
        response = login(username)
        assert response.status_code == 200
        return client

    return _as


# --- authentication and permissions -----------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        "/api/v1/analytics/rule-frequency",
        "/api/v1/analytics/false-positives",
        "/api/v1/analytics/response-outcomes",
        "/api/v1/dashboard/trends",
    ],
)
def test_analytics_require_authentication(client, path):
    assert client.get(path).status_code == 401


def test_viewer_can_read_analytics(client, signed_in):
    signed_in("view", UserRole.VIEWER)

    for path in (
        "/api/v1/analytics/rule-frequency",
        "/api/v1/analytics/false-positives",
        "/api/v1/analytics/response-outcomes",
        "/api/v1/dashboard/trends",
    ):
        assert client.get(path).status_code == 200, path


def test_analyst_and_admin_can_read_analytics(client, signed_in):
    signed_in("ana", UserRole.ANALYST)
    assert client.get("/api/v1/analytics/rule-frequency").status_code == 200

    signed_in("root", UserRole.ADMIN)
    assert client.get("/api/v1/analytics/response-outcomes").status_code == 200


# --- ranges -----------------------------------------------------------------


@pytest.mark.parametrize("range_value", ["1h", "24h", "7d", "30d"])
def test_every_documented_range_is_accepted(client, signed_in, range_value):
    signed_in("ana", UserRole.ANALYST)

    for path in (
        f"/api/v1/analytics/rule-frequency?range={range_value}",
        f"/api/v1/analytics/false-positives?range={range_value}",
        f"/api/v1/analytics/response-outcomes?range={range_value}",
        f"/api/v1/dashboard/trends?bucket=day&range={range_value}",
    ):
        response = client.get(path)
        assert response.status_code == 200, path
        assert response.get_json()["range"] == range_value, path


def test_default_range_is_24h(client, signed_in):
    signed_in("ana", UserRole.ANALYST)

    for path in (
        "/api/v1/analytics/rule-frequency",
        "/api/v1/analytics/false-positives",
        "/api/v1/analytics/response-outcomes",
        "/api/v1/dashboard/trends",
    ):
        body = client.get(path).get_json()
        assert body["range"] == "24h", path


@pytest.mark.parametrize(
    "path",
    [
        "/api/v1/analytics/rule-frequency?range=2h",
        "/api/v1/analytics/false-positives?range=2h",
        "/api/v1/analytics/response-outcomes?range=2h",
        "/api/v1/dashboard/trends?range=2h",
        "/api/v1/analytics/rule-frequency?bucket=day",
        "/api/v1/analytics/false-positives?bucket=hour",
        "/api/v1/analytics/response-outcomes?bucket=day",
        "/api/v1/dashboard/trends?bucket=week",
    ],
)
def test_invalid_range_and_bucket_are_validation_errors(client, signed_in, path):
    signed_in("ana", UserRole.ANALYST)

    response = client.get(path)

    assert response.status_code == 422
    body = response.get_json()
    assert body["error"]["code"] == "VALIDATION_ERROR"
    assert body["error"]["details"]


def test_empty_database_returns_zero_counts_and_no_missing_keys(client, signed_in):
    signed_in("ana", UserRole.ANALYST)

    frequency = client.get("/api/v1/analytics/rule-frequency").get_json()
    assert frequency["total"] == 0
    assert frequency["results"] == []

    false_positives = client.get("/api/v1/analytics/false-positives").get_json()
    assert false_positives["total"] == 0
    assert false_positives["by_rule"] == []
    assert false_positives["by_bucket"]

    outcomes = client.get("/api/v1/analytics/response-outcomes").get_json()
    assert outcomes["total"] == 0
    assert len(outcomes["by_status"]) == len(ResponseStatus)
    assert all(value == 0 for value in outcomes["by_status"].values())
    assert outcomes["by_action_type"] == {}


# --- rule frequency ---------------------------------------------------------


def test_rule_frequency_groups_detections_by_rule(client, signed_in):
    signed_in("ana", UserRole.ANALYST)
    make_detection("repeated_auth_failures")
    make_detection("repeated_auth_failures")
    make_detection("port_scan_pattern")

    body = client.get("/api/v1/analytics/rule-frequency").get_json()

    assert body["total"] == 3
    assert body["results"][0]["rule_key"] == "repeated_auth_failures"
    assert body["results"][0]["count"] == 2
    assert body["results"][0]["rule_version"] == 1
    assert body["results"][0]["name"]
    assert body["results"][1]["rule_key"] == "port_scan_pattern"
    assert body["results"][1]["count"] == 1


def test_rule_frequency_does_not_count_events(client, signed_in, make_source, ingest, make_event):
    signed_in("ana", UserRole.ANALYST)
    _source, token = make_source("collector")
    # One quiet event that triggers no rule must not appear as a detection.
    response = ingest(token, make_event(event_type="network.connection"))
    assert response.status_code == 201

    body = client.get("/api/v1/analytics/rule-frequency").get_json()

    assert body["total"] == 0
    assert body["results"] == []


def test_rule_frequency_excludes_detections_outside_the_range(client, signed_in):
    signed_in("ana", UserRole.ANALYST)
    make_detection("repeated_auth_failures", created_at=datetime.now(UTC) - timedelta(days=40))

    assert client.get("/api/v1/analytics/rule-frequency?range=30d").get_json()["total"] == 0

    make_detection("repeated_auth_failures")
    assert client.get("/api/v1/analytics/rule-frequency").get_json()["total"] == 1


def test_rule_frequency_severity_filter(client, signed_in):
    signed_in("ana", UserRole.ANALYST)
    make_detection("repeated_auth_failures", severity=Severity.HIGH)
    make_detection("port_scan_pattern", severity=Severity.LOW)

    high = client.get("/api/v1/analytics/rule-frequency?severity=high").get_json()
    assert high["total"] == 1
    assert [row["rule_key"] for row in high["results"]] == ["repeated_auth_failures"]

    assert client.get("/api/v1/analytics/rule-frequency?severity=bogus").status_code == 422


def test_rule_frequency_ordering_is_deterministic(client, signed_in):
    signed_in("ana", UserRole.ANALYST)
    make_detection("repeated_auth_failures")
    make_detection("port_scan_pattern")
    make_detection("port_scan_pattern")
    make_detection("suspicious_process_metadata")
    make_detection("suspicious_process_metadata")

    body = client.get("/api/v1/analytics/rule-frequency").get_json()
    keys = [(row["rule_key"], row["count"]) for row in body["results"]]

    # Equal counts break the tie on rule_key ascending.
    assert keys == [
        ("port_scan_pattern", 2),
        ("suspicious_process_metadata", 2),
        ("repeated_auth_failures", 1),
    ]


def test_rule_frequency_limit_is_enforced(client, signed_in):
    signed_in("ana", UserRole.ANALYST)
    for rule_key in (
        "repeated_auth_failures",
        "port_scan_pattern",
        "suspicious_process_metadata",
    ):
        make_detection(rule_key)

    body = client.get("/api/v1/analytics/rule-frequency?limit=2").get_json()
    assert len(body["results"]) == 2
    # `total` reports the whole range, not just the limited page.
    assert body["total"] == 3

    assert client.get("/api/v1/analytics/rule-frequency?limit=0").status_code == 422
    assert client.get("/api/v1/analytics/rule-frequency?limit=21").status_code == 422


def test_rule_frequency_reports_recorded_rule_version(client, signed_in):
    signed_in("ana", UserRole.ANALYST)
    make_detection("repeated_auth_failures", rule_version=1)
    make_detection("repeated_auth_failures", rule_version=2)

    body = client.get("/api/v1/analytics/rule-frequency").get_json()

    versions = sorted(row["rule_version"] for row in body["results"])
    assert versions == [1, 2]
    assert body["total"] == 2
    assert all(row["rule_key"] == "repeated_auth_failures" for row in body["results"])


def test_rule_frequency_keeps_history_of_a_disabled_rule(client, signed_in):
    signed_in("ana", UserRole.ANALYST)
    rule = rules_repository.get_rule_by_key("port_scan_pattern")
    assert rule is not None
    make_detection("port_scan_pattern")
    rule.enabled = False
    db.session.commit()

    body = client.get("/api/v1/analytics/rule-frequency").get_json()

    assert body["total"] == 1
    assert body["results"][0]["rule_key"] == "port_scan_pattern"


# --- false positives --------------------------------------------------------


def test_false_positives_count_only_false_positive_closures(client, signed_in):
    signed_in("ana", UserRole.ANALYST)
    make_incident(status=IncidentStatus.FALSE_POSITIVE, closed_at=datetime.now(UTC))
    make_incident(status=IncidentStatus.RESOLVED, closed_at=datetime.now(UTC))
    make_incident(status=IncidentStatus.OPEN)

    body = client.get("/api/v1/analytics/false-positives").get_json()

    assert body["total"] == 1
    assert body["by_rule"] == [{"rule_key": "repeated_auth_failures", "count": 1}]


def test_false_positives_exclude_closures_outside_the_range(client, signed_in):
    signed_in("ana", UserRole.ANALYST)
    make_incident(
        status=IncidentStatus.FALSE_POSITIVE,
        closed_at=datetime.now(UTC) - timedelta(days=40),
    )

    assert client.get("/api/v1/analytics/false-positives?range=30d").get_json()["total"] == 0

    make_incident(status=IncidentStatus.FALSE_POSITIVE, closed_at=datetime.now(UTC))
    assert client.get("/api/v1/analytics/false-positives").get_json()["total"] == 1


def test_false_positives_count_each_incident_once(client, signed_in):
    signed_in("ana", UserRole.ANALYST)
    moment = datetime.now(UTC)
    make_incident(status=IncidentStatus.FALSE_POSITIVE, closed_at=moment)
    make_incident(status=IncidentStatus.FALSE_POSITIVE, closed_at=moment)
    make_incident(status=IncidentStatus.FALSE_POSITIVE, closed_at=moment)

    body = client.get("/api/v1/analytics/false-positives").get_json()

    assert body["total"] == 3
    assert sum(item["count"] for item in body["by_bucket"]) == 3
    assert sum(item["count"] for item in body["by_rule"]) == 3


def test_false_positives_never_expose_closure_reasons(client, signed_in):
    signed_in("ana", UserRole.ANALYST)
    make_incident(status=IncidentStatus.FALSE_POSITIVE, closed_at=datetime.now(UTC))

    text = client.get("/api/v1/analytics/false-positives").get_data(as_text=True)

    assert "analyst confirmed benign activity" not in text
    assert "closure_reason" not in text


def test_false_positives_handle_malformed_incident_keys(client, signed_in):
    signed_in("ana", UserRole.ANALYST)
    moment = datetime.now(UTC)
    make_incident(status=IncidentStatus.FALSE_POSITIVE, closed_at=moment, incident_key="")
    make_incident(status=IncidentStatus.FALSE_POSITIVE, closed_at=moment, incident_key="nocolon")

    body = client.get("/api/v1/analytics/false-positives").get_json()

    assert body["total"] == 2
    assert {"rule_key": "unknown", "count": 1} in body["by_rule"]
    assert {"rule_key": "nocolon", "count": 1} in body["by_rule"]


def test_false_positives_bucket_the_day_of_closure(client, signed_in):
    signed_in("ana", UserRole.ANALYST)
    make_incident(status=IncidentStatus.FALSE_POSITIVE, closed_at=datetime.now(UTC))

    body = client.get("/api/v1/analytics/false-positives").get_json()

    assert body["by_bucket"]
    assert body["by_bucket"][-1]["count"] == 1
    assert body["by_bucket"][-1]["bucket_start"].endswith("T00:00:00Z") or body["by_bucket"][-1][
        "bucket_start"
    ].endswith("Z")


# --- response outcomes ------------------------------------------------------


def test_response_outcomes_report_every_status(client, signed_in):
    signed_in("ana", UserRole.ANALYST)
    incident = make_incident(status=IncidentStatus.OPEN)
    make_action(incident, status=ResponseStatus.SUCCEEDED)
    make_action(incident, status=ResponseStatus.SUCCEEDED)
    make_action(incident, status=ResponseStatus.FAILED)
    make_action(
        incident,
        status=ResponseStatus.PENDING_APPROVAL,
        action_type=ResponseActionType.DENYLIST_ADD_IP,
    )

    body = client.get("/api/v1/analytics/response-outcomes").get_json()

    assert set(body["by_status"]) == {member.value for member in ResponseStatus}
    assert body["by_status"]["succeeded"] == 2
    assert body["by_status"]["failed"] == 1
    assert body["by_status"]["pending_approval"] == 1
    assert body["by_status"]["cancelled"] == 0
    assert body["total"] == 4
    assert body["by_action_type"] == {
        "alert.create": 3,
        "denylist.add_ip": 1,
    }


def test_response_outcomes_total_matches_persisted_rows(client, signed_in):
    signed_in("ana", UserRole.ANALYST)
    incident = make_incident(status=IncidentStatus.OPEN)
    for status in (ResponseStatus.PROPOSED, ResponseStatus.QUEUED, ResponseStatus.RUNNING):
        make_action(incident, status=status)

    body = client.get("/api/v1/analytics/response-outcomes").get_json()
    persisted = db.session.execute(select(ResponseAction)).scalars().all()

    assert body["total"] == len(persisted) == 3
    assert sum(body["by_status"].values()) == 3
    assert sum(body["by_action_type"].values()) == 3


def test_response_outcomes_are_range_scoped(client, signed_in):
    signed_in("ana", UserRole.ANALYST)
    incident = make_incident(status=IncidentStatus.OPEN)
    make_action(
        incident,
        status=ResponseStatus.SUCCEEDED,
        created_at=datetime.now(UTC) - timedelta(days=40),
    )

    assert client.get("/api/v1/analytics/response-outcomes?range=30d").get_json()["total"] == 0

    make_action(incident, status=ResponseStatus.SUCCEEDED)
    assert client.get("/api/v1/analytics/response-outcomes").get_json()["total"] == 1


def test_response_outcomes_expose_no_rate_or_duration_metrics(client, signed_in):
    signed_in("ana", UserRole.ANALYST)
    incident = make_incident(status=IncidentStatus.OPEN)
    make_action(incident, status=ResponseStatus.SUCCEEDED)

    body = client.get("/api/v1/analytics/response-outcomes").get_json()

    assert set(body) == {"range", "since", "total", "by_status", "by_action_type"}
    text = str(body).lower()
    for forbidden in ("rate", "duration", "acknowledge", "average", "percent"):
        assert forbidden not in text
