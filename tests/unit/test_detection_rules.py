"""Detection rules and engine (`docs/07` §2-§4, `docs/10` §2).

Each shipped rule is exercised through the real ingestion path so the test
proves the whole chain: event validation → persistence → rule evaluation →
detection row with evidence and event links. Thresholds below are the seeded
prototype defaults; a test that needs a different value edits the rule.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from app.domain.enums import DetectionEventRole
from app.extensions import db
from app.models.detection import Detection, DetectionEvent, DetectionRule
from app.models.event import SecurityEvent
from sqlalchemy import select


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
            ),
        )
        assert response.status_code == 201, response.get_json()


def detections() -> list[Detection]:
    return list(db.session.execute(select(Detection).order_by(Detection.id)).scalars())


def all_events() -> list[SecurityEvent]:
    return list(db.session.execute(select(SecurityEvent).order_by(SecurityEvent.id)).scalars())


def seeded_rules() -> dict[str, DetectionRule]:
    rows = db.session.execute(select(DetectionRule)).scalars()
    return {rule.rule_key: rule for rule in rows}


def test_migration_seeds_the_four_documented_rules(app):
    rules = seeded_rules()

    assert set(rules) == {
        "repeated_auth_failures",
        "port_scan_pattern",
        "suspicious_process_metadata",
        "unusual_outbound_volume",
    }
    assert all(rule.enabled for rule in rules.values())
    assert all(rule.version == 1 for rule in rules.values())
    assert rules["repeated_auth_failures"].default_severity.value == "high"
    assert rules["port_scan_pattern"].category.value == "reconnaissance"


def test_auth_rule_stays_quiet_below_the_threshold(client, make_source, ingest, make_event):
    _source, token = make_source("collector")
    push_failures(ingest, make_event, token, 9, start=datetime(2026, 11, 14, 10, 0, tzinfo=UTC))

    assert detections() == []


def test_auth_rule_fires_at_the_threshold_with_all_supporting_events(
    client, make_source, ingest, make_event
):
    _source, token = make_source("collector")
    push_failures(ingest, make_event, token, 10, start=datetime(2026, 11, 14, 10, 0, tzinfo=UTC))

    stored = detections()
    assert len(stored) == 1
    detection = stored[0]
    assert detection.severity.value == "high"
    assert 0.0 <= detection.confidence <= 1.0
    assert "failed authentication" in detection.reason
    assert detection.rule_version == 1
    assert detection.event_id == all_events()[0].id

    links = list(
        db.session.execute(
            select(DetectionEvent).where(DetectionEvent.detection_id == detection.id)
        ).scalars()
    )
    assert len(links) == 10
    assert sum(1 for link in links if link.role is DetectionEventRole.PRIMARY) == 1
    assert sum(1 for link in links if link.role is DetectionEventRole.CORRELATED) == 9

    evidence = detection.evidence_json
    for key in (
        "rule_key",
        "rule_version",
        "matched_fields",
        "threshold_summary",
        "event_ids",
        "contributing_factors",
    ):
        assert key in evidence
    assert evidence["matched_fields"]["failure_count"] == 10
    assert evidence["threshold_summary"]["configured_threshold"] == 10
    assert len(evidence["event_ids"]) == 10


def test_auth_rule_ignores_events_without_scope_fields(client, make_source, ingest, make_event):
    _source, token = make_source("collector")
    for index in range(10):
        response = ingest(
            token,
            make_event(
                occurred_at=iso(
                    datetime(2026, 11, 14, 10, 0, tzinfo=UTC) + timedelta(seconds=index)
                ),
                username=None,
                source_ip=None,
            ),
        )
        assert response.status_code == 201

    assert detections() == []


def test_auth_rule_does_not_mix_usernames_or_source_ips(client, make_source, ingest, make_event):
    _source, token = make_source("collector")
    start = datetime(2026, 11, 14, 10, 0, tzinfo=UTC)
    push_failures(ingest, make_event, token, 5, start=start, username="user-a")
    push_failures(ingest, make_event, token, 5, start=start, username="user-b")

    assert detections() == []


def test_port_scan_rule_needs_the_configured_distinct_ports(
    client, make_source, ingest, make_event
):
    _source, token = make_source("collector")
    start = datetime(2026, 11, 14, 11, 0, tzinfo=UTC)
    for index in range(14):
        response = ingest(
            token,
            make_event(
                event_type="network.scan_probe",
                occurred_at=iso(start + timedelta(seconds=index)),
                source_ip="192.0.2.77",
                destination_ip="192.0.2.10",
                username=None,
                attributes={"destination_port": 20 + index, "protocol": "tcp"},
            ),
        )
        assert response.status_code == 201

    assert detections() == []


def test_port_scan_rule_creates_one_detection_with_many_events(
    client, make_source, ingest, make_event
):
    _source, token = make_source("collector")
    start = datetime(2026, 11, 14, 11, 0, tzinfo=UTC)
    for index in range(15):
        response = ingest(
            token,
            make_event(
                event_type="network.scan_probe",
                occurred_at=iso(start + timedelta(seconds=index)),
                source_ip="192.0.2.77",
                destination_ip="192.0.2.10",
                username=None,
                attributes={"destination_port": 20 + index, "protocol": "tcp"},
            ),
        )
        assert response.status_code == 201

    stored = detections()
    assert len(stored) == 1
    detection = stored[0]
    assert detection.severity.value == "high"
    assert "distinct destination ports" in detection.reason
    assert detection.evidence_json["matched_fields"]["distinct_port_count"] == 15
    assert len(detection.evidence_json["event_ids"]) == 15


def test_port_scan_ignores_repeated_ports_and_malformed_ports(
    client, make_source, ingest, make_event
):
    _source, token = make_source("collector")
    start = datetime(2026, 11, 14, 11, 0, tzinfo=UTC)
    for index in range(20):
        attributes = {"destination_port": 80} if index < 10 else {"destination_port": "443"}
        response = ingest(
            token,
            make_event(
                event_type="network.scan_probe",
                occurred_at=iso(start + timedelta(seconds=index)),
                source_ip="192.0.2.88",
                username=None,
                attributes=attributes,
            ),
        )
        assert response.status_code == 201

    assert detections() == []


def test_suspicious_process_rule_names_the_matched_indicator(
    client, make_source, ingest, make_event
):
    _source, token = make_source("collector")
    response = ingest(
        token,
        make_event(
            event_type="process.start",
            occurred_at=iso(datetime(2026, 11, 14, 12, 0, tzinfo=UTC)),
            process_name="powershell.exe",
            source_ip=None,
            attributes={"parent_process": "winword.exe", "signer": "unsigned"},
        ),
    )
    assert response.status_code == 201
    assert response.get_json()["detections_created"] == 1

    detection = detections()[0]
    assert detection.severity.value == "medium"
    indicators = detection.evidence_json["matched_fields"]["indicators"]
    assert set(indicators) == {"process_name", "parent_process", "signer"}
    assert "powershell.exe" in detection.reason
    assert "winword.exe" in detection.reason


def test_suspicious_process_rule_ignores_unconfigured_processes(
    client, make_source, ingest, make_event
):
    _source, token = make_source("collector")
    response = ingest(
        token,
        make_event(
            event_type="process.metadata",
            occurred_at=iso(datetime(2026, 11, 14, 12, 0, tzinfo=UTC)),
            process_name="explorer.exe",
            source_ip=None,
            attributes={"parent_process": "userinit.exe", "signer": "microsoft"},
        ),
    )

    assert response.status_code == 201
    assert response.get_json()["detections_created"] == 0
    assert detections() == []


def test_outbound_rule_fires_above_the_configured_baseline(client, make_source, ingest, make_event):
    _source, token = make_source("collector")
    response = ingest(
        token,
        make_event(
            event_type="network.flow_summary",
            occurred_at=iso(datetime(2026, 11, 14, 13, 0, tzinfo=UTC)),
            username=None,
            source_ip="192.0.2.40",
            destination_ip="198.51.100.20",
            attributes={"bytes_out": 60_000_000, "baseline_bytes": 5_000_000},
        ),
    )

    assert response.status_code == 201
    assert response.get_json()["detections_created"] == 1
    detection = detections()[0]
    assert detection.severity.value == "medium"
    assert detection.evidence_json["threshold_summary"]["configured_threshold_bytes"] == 20_000_000
    assert "outbound volume" in detection.reason


def test_outbound_rule_ignores_normal_and_missing_byte_counts(
    client, make_source, ingest, make_event
):
    _source, token = make_source("collector")
    start = datetime(2026, 11, 14, 13, 0, tzinfo=UTC)
    normal = ingest(
        token,
        make_event(
            event_type="network.flow_summary",
            occurred_at=iso(start),
            username=None,
            attributes={"bytes_out": 4_000_000},
        ),
    )
    missing = ingest(
        token,
        make_event(
            event_type="network.flow_summary",
            occurred_at=iso(start + timedelta(seconds=1)),
            username=None,
            attributes={},
        ),
    )

    assert normal.status_code == 201
    assert missing.status_code == 201
    assert detections() == []


def test_disabled_rule_creates_no_detection(
    client, make_user, login, csrf_token, make_source, ingest, make_event
):
    from app.domain.enums import UserRole

    make_user("root", UserRole.ADMIN)
    assert login("root").status_code == 200
    rules = seeded_rules()
    rule = rules["repeated_auth_failures"]

    response = client.patch(
        f"/api/v1/rules/{rule.id}",
        json={"enabled": False},
        headers={"X-CSRF-Token": csrf_token()},
    )
    assert response.status_code == 200
    assert response.get_json()["rule"]["enabled"] is False
    assert response.get_json()["rule"]["version"] == 2

    _source, token = make_source("collector")
    push_failures(ingest, make_event, token, 10, start=datetime(2026, 11, 14, 10, 0, tzinfo=UTC))

    assert detections() == []


def test_rule_version_is_recorded_on_new_detections(
    client, make_user, login, csrf_token, make_source, ingest, make_event
):
    from app.domain.enums import UserRole

    make_user("root", UserRole.ADMIN)
    assert login("root").status_code == 200
    rule = seeded_rules()["repeated_auth_failures"]
    client.patch(
        f"/api/v1/rules/{rule.id}",
        json={"configuration_json": {**rule.configuration_json, "threshold": 3}},
        headers={"X-CSRF-Token": csrf_token()},
    )

    _source, token = make_source("collector")
    push_failures(ingest, make_event, token, 3, start=datetime(2026, 11, 14, 10, 0, tzinfo=UTC))

    stored = detections()
    assert len(stored) == 1
    assert stored[0].rule_version == 2
    assert stored[0].evidence_json["rule_version"] == 2
