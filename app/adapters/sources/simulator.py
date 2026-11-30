"""Reproducible synthetic scenarios (`docs/06` §5.4-§5.5).

The simulator is a data generator, not a collector: it produces the same
canonical payloads an approved collector would send, and every payload is
marked ``is_synthetic: true`` so the UI can label it and the demo reset can
delete it (`docs/18` ADR-020).

A run is reproducible: the same ``scenario``, ``seed`` and ``count`` produce
the same events, including their ``external_event_id`` values. Re-running a
scenario with the same seed therefore reports duplicates rather than
duplicating demo data (`docs/18` ADR-017).
"""

from __future__ import annotations

import random
from datetime import UTC, datetime, timedelta
from typing import Any

from app.domain.schemas import iso_utc

SCENARIO_AUTH_BRUTEFORCE = "auth_bruteforce"
SCENARIO_PORT_SCAN = "port_scan"
SCENARIO_SUSPICIOUS_PROCESS = "suspicious_process"
SCENARIO_OUTBOUND_SPIKE = "outbound_spike"
SCENARIO_BENIGN_BASELINE = "benign_baseline"

SCENARIOS: dict[str, dict[str, Any]] = {
    SCENARIO_AUTH_BRUTEFORCE: {
        "description": "Repeated failed logons for one account from a single lab host.",
        "event_count": 12,
        "expected_detections": ["repeated_auth_failures"],
    },
    SCENARIO_PORT_SCAN: {
        "description": "Sequential probes across distinct destination ports from one source.",
        "event_count": 20,
        "expected_detections": ["port_scan_pattern"],
    },
    SCENARIO_SUSPICIOUS_PROCESS: {
        "description": "Office application spawning an unsigned script interpreter.",
        "event_count": 3,
        "expected_detections": ["suspicious_process_metadata"],
    },
    SCENARIO_OUTBOUND_SPIKE: {
        "description": "Outbound transfer well above the configured per-host baseline.",
        "event_count": 5,
        "expected_detections": ["unusual_outbound_volume"],
    },
    SCENARIO_BENIGN_BASELINE: {
        "description": "Normal logons and routine process metadata with no detection expected.",
        "event_count": 8,
        "expected_detections": [],
    },
}

MIN_EVENTS_PER_RUN = 1
MAX_EVENTS_PER_RUN = 500

_LAB_HOST = "LAB-WIN-01"
_LAB_USER = "lab-user"
_ATTACKER_IP = "192.0.2.25"
_SCAN_SOURCE_IP = "192.0.2.77"
_SCAN_TARGET_IP = "192.0.2.10"


def scenario_catalog() -> list[dict[str, Any]]:
    """Return the documented scenario list (`docs/06` §5.4)."""
    return [
        {
            "scenario": name,
            "description": details["description"],
            "event_count": details["event_count"],
            "expected_detections": list(details["expected_detections"]),
        }
        for name, details in SCENARIOS.items()
    ]


def _base_payload(
    *,
    scenario: str,
    seed: int,
    index: int,
    source_name: str,
    occurred_at: datetime,
    event_type: str,
) -> dict[str, Any]:
    return {
        "source": source_name,
        "external_event_id": f"sim-{scenario}-{seed}-{index:04d}",
        "event_type": event_type,
        "occurred_at": iso_utc(occurred_at),
        "is_synthetic": True,
    }


def _auth_bruteforce(
    rng: random.Random, index: int, base_payload: dict[str, Any]
) -> dict[str, Any]:
    return {
        **base_payload,
        "event_type": "authentication.failure",
        "host_name": _LAB_HOST,
        "source_ip": _ATTACKER_IP,
        # One account, as the scenario describes; splitting the burst across
        # accounts would keep each below the documented 10-failure threshold.
        "username": _LAB_USER,
        "severity_hint": "medium",
        "attributes": {
            "failure_count_window": 12,
            "window_seconds": 300,
            "logon_type": 3,
            "authentication_package": "NTLM",
        },
    }


def _port_scan(rng: random.Random, index: int, base_payload: dict[str, Any]) -> dict[str, Any]:
    return {
        **base_payload,
        "event_type": "network.scan_probe",
        "host_name": _LAB_HOST,
        "source_ip": _SCAN_SOURCE_IP,
        "destination_ip": _SCAN_TARGET_IP,
        "severity_hint": "low",
        "attributes": {
            "destination_port": 20 + index,
            "protocol": "tcp",
            "flags": rng.choice(["S", "SA", "R"]),
        },
    }


def _suspicious_process(
    rng: random.Random, index: int, base_payload: dict[str, Any]
) -> dict[str, Any]:
    return {
        **base_payload,
        "event_type": "process.start",
        "host_name": _LAB_HOST,
        "username": _LAB_USER,
        "process_name": "powershell.exe",
        "severity_hint": "medium",
        "attributes": {
            "parent_process": "winword.exe",
            "signer": "unsigned",
            "command_hash": f"{rng.getrandbits(64):016x}",
            "command_line_redacted": True,
            "attempt": index,
        },
    }


def _outbound_spike(rng: random.Random, index: int, base_payload: dict[str, Any]) -> dict[str, Any]:
    baseline = 5_000_000
    return {
        **base_payload,
        "event_type": "network.flow_summary",
        "host_name": _LAB_HOST,
        "source_ip": "192.0.2.40",
        "destination_ip": "198.51.100.20",
        "severity_hint": "medium",
        "attributes": {
            "bytes_out": baseline + rng.randint(40_000_000, 60_000_000),
            "baseline_bytes": baseline,
            "destination_port": 443,
            "protocol": "tcp",
            "sample": index,
        },
    }


def _benign_baseline(
    rng: random.Random, index: int, base_payload: dict[str, Any]
) -> dict[str, Any]:
    if index % 2 == 0:
        return {
            **base_payload,
            "event_type": "authentication.success",
            "host_name": _LAB_HOST,
            "source_ip": "192.0.2.30",
            "username": _LAB_USER,
            "severity_hint": "informational",
            "attributes": {"logon_type": 2},
        }
    return {
        **base_payload,
        "event_type": "process.metadata",
        "host_name": _LAB_HOST,
        "username": _LAB_USER,
        "process_name": "explorer.exe",
        "severity_hint": "informational",
        "attributes": {"signer": "microsoft", "parent_process": "userinit.exe"},
    }


_BUILDERS = {
    SCENARIO_AUTH_BRUTEFORCE: _auth_bruteforce,
    SCENARIO_PORT_SCAN: _port_scan,
    SCENARIO_SUSPICIOUS_PROCESS: _suspicious_process,
    SCENARIO_OUTBOUND_SPIKE: _outbound_spike,
    SCENARIO_BENIGN_BASELINE: _benign_baseline,
}


def build_scenario_events(
    scenario: str,
    *,
    count: int,
    seed: int,
    source_name: str,
    base_time: datetime | None = None,
) -> list[dict[str, Any]]:
    """Build ``count`` synthetic payloads for ``scenario`` deterministically.

    ``base_time`` fixes the newest event timestamp; later events in the batch
    are one second apart so the sequence is stable for a given input.
    """
    if scenario not in SCENARIOS:
        allowed = ", ".join(SCENARIOS)
        raise ValueError(f"Unknown scenario {scenario!r}. Expected one of: {allowed}.")
    if not MIN_EVENTS_PER_RUN <= count <= MAX_EVENTS_PER_RUN:
        raise ValueError(f"count must be between {MIN_EVENTS_PER_RUN} and {MAX_EVENTS_PER_RUN}.")

    rng = random.Random(seed)
    newest = (base_time or datetime.now(UTC)).replace(microsecond=0)
    builder = _BUILDERS[scenario]
    events: list[dict[str, Any]] = []
    for index in range(count):
        occurred_at = newest - timedelta(seconds=count - index)
        base = _base_payload(
            scenario=scenario,
            seed=seed,
            index=index,
            source_name=source_name,
            occurred_at=occurred_at,
            event_type="authentication.failure",
        )
        events.append(builder(rng, index, base))
    return events
