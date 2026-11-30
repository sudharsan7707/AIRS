"""Simulator endpoints (`docs/06` §5.4-§5.6) and the demo reset."""

from __future__ import annotations

import pytest
from app import create_app
from app.domain.enums import DataSourceType, UserRole
from app.extensions import db
from app.models.event import SecurityEvent
from app.models.source import DataSource
from flask_migrate import upgrade as alembic_upgrade
from sqlalchemy import select
from tests.conftest import MIGRATIONS_DIRECTORY, build_config


@pytest.fixture()
def live_app(tmp_path):
    """Application started in live mode, where the simulator must refuse."""
    application = create_app(build_config(tmp_path / "airs-live.db", AIRS_MODE="live"))
    with application.app_context():
        alembic_upgrade(directory=str(MIGRATIONS_DIRECTORY))
        yield application
        db.session.remove()


def run_scenario(client, csrf_token, **overrides):
    body = {"scenario": "auth_bruteforce", "count": 5, "seed": 7}
    body.update(overrides)
    return client.post(
        "/api/v1/simulator/run",
        json=body,
        headers={"X-CSRF-Token": csrf_token()},
    )


def events() -> list[SecurityEvent]:
    return list(db.session.execute(select(SecurityEvent)).scalars())


def test_documented_scenarios_produce_their_expected_detections(
    client, make_user, login, csrf_token
):
    """Each catalogued scenario must match or not match as its entry claims."""
    from app.adapters.sources.simulator import SCENARIOS

    make_user("root", UserRole.ADMIN)
    assert login("root").status_code == 200

    for name, details in SCENARIOS.items():
        response = run_scenario(
            client, csrf_token, scenario=name, count=details["event_count"], seed=99
        )
        assert response.status_code == 202, name
        body = response.get_json()
        if details["expected_detections"]:
            assert body["detections_created"] >= 1, name
            assert body["incidents_touched"] >= 1, name
        else:
            assert body["detections_created"] == 0, name


def test_scenarios_are_listed_for_admins(client, make_user, login):
    make_user("root", UserRole.ADMIN)
    assert login("root").status_code == 200

    response = client.get("/api/v1/simulator/scenarios")

    assert response.status_code == 200
    scenarios = {item["scenario"] for item in response.get_json()["data"]}
    assert scenarios == {
        "auth_bruteforce",
        "port_scan",
        "suspicious_process",
        "outbound_spike",
        "benign_baseline",
    }


def test_scenarios_require_admin(client, make_user, login):
    make_user("view", UserRole.VIEWER)
    assert login("view").status_code == 200

    assert client.get("/api/v1/simulator/scenarios").status_code == 403


def test_run_persists_synthetic_events_through_the_ingestion_path(
    client, make_user, login, csrf_token
):
    make_user("root", UserRole.ADMIN)
    assert login("root").status_code == 200

    response = run_scenario(client, csrf_token)

    assert response.status_code == 202
    body = response.get_json()
    assert body["events_created"] == 5
    assert body["detections_created"] == 0
    assert body["incidents_touched"] == 0
    assert body["run_id"]

    stored = events()
    assert len(stored) == 5
    assert all(event.is_synthetic for event in stored)
    assert all(event.event_type.value == "authentication.failure" for event in stored)

    source = db.session.execute(select(DataSource)).scalar_one()
    assert source.name == "airs-simulator"
    assert source.source_type == DataSourceType.SIMULATOR
    assert source.last_seen_at is not None


def test_rerunning_the_same_seed_reports_duplicates_instead_of_duplicating(
    client, make_user, login, csrf_token
):
    make_user("root", UserRole.ADMIN)
    assert login("root").status_code == 200

    first = run_scenario(client, csrf_token).get_json()
    second = run_scenario(client, csrf_token).get_json()

    assert first["events_created"] == 5
    assert second["events_created"] == 0
    assert len(events()) == 5


def test_a_different_seed_creates_new_events(client, make_user, login, csrf_token):
    make_user("root", UserRole.ADMIN)
    assert login("root").status_code == 200

    run_scenario(client, csrf_token, seed=7)
    second = run_scenario(client, csrf_token, seed=8).get_json()

    assert second["events_created"] == 5
    assert len(events()) == 10


def test_invalid_scenario_and_count_are_rejected(client, make_user, login, csrf_token):
    make_user("root", UserRole.ADMIN)
    assert login("root").status_code == 200

    assert run_scenario(client, csrf_token, scenario="worm").status_code == 422
    assert run_scenario(client, csrf_token, count=0).status_code == 422
    assert run_scenario(client, csrf_token, count=10_000).status_code == 422


def test_simulator_requires_admin(client, make_user, login, csrf_token):
    make_user("ana", UserRole.ANALYST)
    assert login("ana").status_code == 200

    assert run_scenario(client, csrf_token).status_code == 403


def test_simulator_requires_csrf(client, make_user, login):
    make_user("root", UserRole.ADMIN)
    assert login("root").status_code == 200

    response = client.post(
        "/api/v1/simulator/run",
        json={"scenario": "auth_bruteforce", "count": 2, "seed": 1},
    )

    assert response.status_code == 403
    assert response.get_json()["error"]["code"] == "CSRF_ERROR"


def test_simulator_is_refused_in_live_mode(live_app):
    with live_app.app_context():
        from tests.conftest import create_user

        create_user("root", role=UserRole.ADMIN)
        live_client = live_app.test_client()
        login_token = live_client.get("/api/v1/auth/csrf").get_json()["csrf_token"]
        assert (
            live_client.post(
                "/api/v1/auth/login",
                json={"username": "root", "password": "correct horse battery staple"},
                headers={"X-CSRF-Token": login_token},
            ).status_code
            == 200
        )

        # Login replaces the session, so the token must be fetched again.
        token = live_client.get("/api/v1/auth/csrf").get_json()["csrf_token"]
        response = live_client.post(
            "/api/v1/simulator/run",
            json={"scenario": "auth_bruteforce", "count": 2, "seed": 1},
            headers={"X-CSRF-Token": token},
        )

        assert response.status_code == 403
        assert response.get_json()["error"]["code"] == "MODE_NOT_ALLOWED"


def test_reset_requires_the_confirmation_token(client, make_user, login, csrf_token):
    make_user("root", UserRole.ADMIN)
    assert login("root").status_code == 200

    response = client.post(
        "/api/v1/simulator/reset",
        json={"confirm": "nope"},
        headers={"X-CSRF-Token": csrf_token()},
    )

    assert response.status_code == 409
    assert response.get_json()["error"]["code"] == "CONFLICT"


def test_reset_deletes_synthetic_events_only(client, make_user, login, csrf_token, make_source):
    make_user("root", UserRole.ADMIN)
    assert login("root").status_code == 200
    run_scenario(client, csrf_token)

    _source, token = make_source("live-collector")
    live_event = client.post(
        "/api/v1/events/ingest",
        json={
            "event_type": "process.start",
            "occurred_at": "2026-11-14T10:00:00Z",
            "is_synthetic": False,
        },
        headers={"Authorization": f"Bearer {token}"},
    )
    assert live_event.status_code == 201

    response = client.post(
        "/api/v1/simulator/reset",
        json={"confirm": "RESET_DEMO_DATA"},
        headers={"X-CSRF-Token": csrf_token()},
    )

    assert response.status_code == 200
    body = response.get_json()
    assert body["deleted"]["security_events"] == 5
    assert body["skipped_mixed_incidents"] == 0
    assert len(events()) == 1
    assert events()[0].is_synthetic is False
