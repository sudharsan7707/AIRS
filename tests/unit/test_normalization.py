"""Normalization, sanitization, and limit unit tests (`docs/07` §1, `docs/06` §12)."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from app.core.errors import ValidationError
from app.core.limits import MAX_ATTRIBUTE_KEYS
from app.domain.enums import EventType, Severity
from app.services.normalization import (
    build_raw_payload,
    normalize_event,
    sanitize,
    strip_control_characters,
)


def payload(**overrides):
    base = {
        "event_type": "network.scan_probe",
        "occurred_at": "2026-11-14T09:30:00+02:00",
        "external_event_id": "scan-1",
        "host_name": "LAB-WIN-01",
        "source_ip": "192.0.2.77",
        "destination_ip": "192.0.2.10",
        "username": "lab-user",
        "process_name": "nmap.exe",
        "severity_hint": "low",
        "attributes": {"destination_port": 22},
        "is_synthetic": True,
    }
    base.update(overrides)
    return base


def test_normalizes_types_and_converts_to_utc():
    event = normalize_event(payload())

    assert event.event_type is EventType.NETWORK_SCAN_PROBE
    assert event.severity_hint is Severity.LOW
    assert event.occurred_at == datetime(2026, 11, 14, 7, 30, tzinfo=UTC)
    assert event.is_synthetic is True
    assert event.attributes == {"destination_port": 22}


def test_rejects_an_unknown_event_type():
    with pytest.raises(ValidationError) as error:
        normalize_event(payload(event_type="network.scan"))

    assert any(detail["field"] == "event_type" for detail in error.value.details)


def test_rejects_a_payload_that_is_not_an_object():
    with pytest.raises(ValidationError) as error:
        normalize_event(["not", "an", "object"])

    assert error.value.details[0]["field"] == "body"


def test_rejects_nesting_deeper_than_the_documented_limit():
    nested: dict[str, object] = {"value": 1}
    for _ in range(9):
        nested = {"level": nested}

    with pytest.raises(ValidationError) as error:
        normalize_event(payload(attributes=nested))

    assert error.value.details


def test_accepts_the_documented_attribute_key_limit_and_rejects_one_more():
    at_limit = {f"key_{index}": index for index in range(MAX_ATTRIBUTE_KEYS)}
    assert normalize_event(payload(attributes=at_limit)).attributes == at_limit

    too_many = {f"key_{index}": index for index in range(MAX_ATTRIBUTE_KEYS + 1)}
    with pytest.raises(ValidationError):
        normalize_event(payload(attributes=too_many))


def test_redacts_credential_like_keys_and_keeps_their_shape():
    sanitized = sanitize({"password": "hunter2", "nested": {"api_key": "abc"}, "keep": 1})

    assert sanitized == {"password": "[redacted]", "nested": {"api_key": "[redacted]"}, "keep": 1}


def test_strips_control_characters():
    assert strip_control_characters("a\x00b\x1fc\t") == "abc\t"


def test_raw_payload_is_truncated_with_a_flag_past_16_kib():
    small, small_truncated = build_raw_payload({"attributes": {"note": "short"}})
    assert small_truncated is False
    assert small["attributes"]["note"] == "short"

    large, large_truncated = build_raw_payload({"attributes": {"blob": "x" * 20_000}})
    assert large_truncated is True
    assert large["_truncated"] is True
    assert large["original_bytes"] > 16 * 1024
    assert len(large["preview"]) <= 4096


def test_event_without_external_id_normalizes_with_none():
    body = payload()
    body.pop("external_event_id")

    assert normalize_event(body).external_event_id is None
