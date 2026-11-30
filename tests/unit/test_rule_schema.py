"""Typed detection-rule configuration (`docs/06` §9, ADR-034)."""

from __future__ import annotations

import pytest
from app.core.errors import ValidationError
from app.domain.enums import UserRole
from app.extensions import db
from app.models.audit import AuditLog
from app.models.detection import DetectionRule
from app.repositories import rules as rules_repository
from app.services.rules.schema import validate_rule_configuration
from sqlalchemy import select


def test_every_seeded_rule_configuration_passes_validation(app):
    with app.app_context():
        rules = rules_repository.list_rules()
        assert len(rules) == 4
        for rule in rules:
            assert (
                validate_rule_configuration(rule.rule_key, dict(rule.configuration_json))
                == rule.configuration_json
            )


@pytest.mark.parametrize(
    ("rule_key", "mutation", "field"),
    [
        ("repeated_auth_failures", {"threshold": "10"}, "configuration_json.threshold"),
        ("repeated_auth_failures", {"threshold": True}, "configuration_json.threshold"),
        ("repeated_auth_failures", {"threshold": 0}, "configuration_json.threshold"),
        ("port_scan_pattern", {"max_events": 0}, "configuration_json.max_events"),
        (
            "repeated_auth_failures",
            {"trigger_event_types": ["made.up"]},
            "configuration_json.trigger_event_types",
        ),
        (
            "repeated_auth_failures",
            {"scope_fields": ["password"]},
            "configuration_json.scope_fields",
        ),
        (
            "repeated_auth_failures",
            {"confidence": {"base": 2}},
            "configuration_json.confidence.base",
        ),
        (
            "repeated_auth_failures",
            {"confidence": {"hidden_multiplier": 0.2}},
            "configuration_json.confidence",
        ),
        (
            "suspicious_process_metadata",
            {"indicators": {"process_name": "powershell.exe"}},
            "configuration_json.indicators.process_name",
        ),
        (
            "unusual_outbound_volume",
            {"threshold_multiplier": 1.5},
            "configuration_json.threshold_multiplier",
        ),
    ],
)
def test_invalid_configurations_are_rejected(app, rule_key, mutation, field):
    with app.app_context():
        rule = rules_repository.get_rule_by_key(rule_key)
        configuration = {**rule.configuration_json, **mutation}
        with pytest.raises(ValidationError) as excinfo:
            validate_rule_configuration(rule_key, configuration)
        assert excinfo.value.details[0]["field"] == field


def test_unknown_top_level_key_is_rejected(app):
    with app.app_context():
        rule = rules_repository.get_rule_by_key("port_scan_pattern")
        configuration = {**rule.configuration_json, "surprise": 1}
        with pytest.raises(ValidationError) as excinfo:
            validate_rule_configuration(rule.rule_key, configuration)
        assert excinfo.value.details[0]["field"] == "configuration_json.surprise"


def test_rule_api_rejects_invalid_configuration_and_audits_valid_edits(
    client, make_user, login, csrf_token
):
    make_user("admin", UserRole.ADMIN)
    make_user("ana", UserRole.ANALYST)
    assert login("ana").status_code == 200
    rule = client.get("/api/v1/rules").get_json()["data"][0]
    denied = client.patch(
        f"/api/v1/rules/{rule['id']}",
        json={"configuration_json": rule["configuration"]},
        headers={"X-CSRF-Token": csrf_token()},
    )
    assert denied.status_code == 403

    assert login("admin").status_code == 200
    invalid = client.patch(
        f"/api/v1/rules/{rule['id']}",
        json={"configuration_json": {**rule["configuration"], "threshold": 0}},
        headers={"X-CSRF-Token": csrf_token()},
    )
    assert invalid.status_code == 422

    with client.application.app_context():
        stored = db.session.get(DetectionRule, rule["id"])
        assert stored.version == 1

    valid = client.patch(
        f"/api/v1/rules/{rule['id']}",
        json={"configuration_json": {**rule["configuration"], "threshold": 12}},
        headers={"X-CSRF-Token": csrf_token()},
    )
    assert valid.status_code == 200, valid.get_json()
    assert valid.get_json()["rule"]["version"] == 2

    with client.application.app_context():
        entry = db.session.execute(
            select(AuditLog).where(AuditLog.action == "rule.updated")
        ).scalar_one()
        assert entry.entity_id == rule["id"]
        assert entry.details_json["new_version"] == 2
        stored = db.session.get(DetectionRule, rule["id"])
        assert stored.configuration_json["threshold"] == 12
