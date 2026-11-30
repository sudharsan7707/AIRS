"""Simulator reproducibility and scenario-shape tests (`docs/06` §5.4-§5.5)."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from app.adapters.sources.simulator import (
    SCENARIOS,
    build_scenario_events,
    scenario_catalog,
)
from app.domain.enums import EventType

BASE_TIME = datetime(2026, 11, 14, 12, 0, tzinfo=UTC)


def build(scenario: str = "port_scan", *, seed: int = 11, count: int = 5):
    return build_scenario_events(
        scenario,
        count=count,
        seed=seed,
        source_name="airs-simulator",
        base_time=BASE_TIME,
    )


def test_the_same_seed_reproduces_identical_payloads():
    assert build() == build()


def test_a_different_seed_changes_the_payloads():
    assert build(seed=11) != build(seed=12)


def test_every_generated_event_is_synthetic_with_a_stable_external_id():
    events = build()

    assert len(events) == 5
    assert all(event["is_synthetic"] is True for event in events)
    assert [event["external_event_id"] for event in events] == [
        f"sim-port_scan-11-{index:04d}" for index in range(5)
    ]
    assert len({event["external_event_id"] for event in events}) == 5


def test_event_times_are_unique_and_ordered():
    occurred = [event["occurred_at"] for event in build()]

    assert occurred == sorted(occurred)
    assert len(set(occurred)) == len(occurred)


def test_port_scan_uses_distinct_destination_ports():
    ports = [event["attributes"]["destination_port"] for event in build()]

    assert len(set(ports)) == len(ports)
    assert all(event["event_type"] == EventType.NETWORK_SCAN_PROBE.value for event in build())


def test_benign_baseline_expects_no_detections():
    details = SCENARIOS["benign_baseline"]

    assert details["expected_detections"] == []
    assert scenario_catalog()[-1]["scenario"] in SCENARIOS


def test_catalog_lists_every_scenario_with_a_description():
    catalog = scenario_catalog()

    assert {item["scenario"] for item in catalog} == set(SCENARIOS)
    assert all(item["description"] for item in catalog)
    assert all(item["event_count"] > 0 for item in catalog)


def test_unknown_scenario_and_out_of_range_counts_are_rejected():
    with pytest.raises(ValueError):
        build("worm")
    with pytest.raises(ValueError):
        build(count=0)
    with pytest.raises(ValueError):
        build(count=10_000)
