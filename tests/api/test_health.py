"""Health endpoint tests (`docs/06` §3, `docs/18` ADR-009)."""

from __future__ import annotations


def test_liveness_returns_ok_and_version(client):
    response = client.get("/health")

    assert response.status_code == 200
    assert response.get_json() == {"status": "ok", "version": "0.1.0"}


def test_liveness_does_not_probe_the_database(client, monkeypatch):
    from app.api import health

    def _explode():
        raise AssertionError("liveness must not probe the database")

    monkeypatch.setattr(health, "_database_component", _explode)

    assert client.get("/health").status_code == 200


def test_diagnostics_reports_real_database_health(client):
    response = client.get("/api/v1/health")

    assert response.status_code == 200
    body = response.get_json()
    assert body["status"] in {"ok", "degraded"}
    assert body["components"]["database"]["status"] == "ok"
    assert body["components"]["database"]["migration_revision"]


def test_diagnostics_reports_mode_version_and_uptime(client):
    body = client.get("/api/v1/health").get_json()

    assert body["mode"] == "demo"
    assert body["version"] == "0.1.0"
    assert isinstance(body["uptime_seconds"], int)
    assert body["uptime_seconds"] >= 0


def test_diagnostics_marks_unbuilt_components_honestly(client):
    components = client.get("/api/v1/health").get_json()["components"]

    for name in ("collectors", "realtime"):
        assert components[name]["status"] != "ok"
    # The simulator and dry-run adapter exist, so they report their real state.
    assert components["simulator"]["status"] == "ok"
    assert components["simulator"]["enabled"] is True
    assert components["response_adapter"]["status"] == "ok"
    assert components["response_adapter"]["adapter"] == "dry_run"
    assert components["response_adapter"]["real_actions_enabled"] is False
    # Tests run with the worker disabled, so the component must not claim ok.
    assert components["background_worker"]["status"] == "disabled"
    assert components["last_successful_ingestion_at"] is None


def test_diagnostics_reports_the_last_ingestion(client, make_source):
    _source, token = make_source("health-source")
    response = client.post(
        "/api/v1/events/ingest",
        json={
            "event_type": "authentication.failure",
            "occurred_at": "2026-11-14T10:00:00Z",
        },
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 201

    components = client.get("/api/v1/health").get_json()["components"]
    assert components["last_successful_ingestion_at"] is not None


def test_diagnostics_never_leaks_paths_or_secrets(app, client):
    text = client.get("/api/v1/health").get_data(as_text=True).lower()

    assert "sqlite" not in text
    assert "instance" not in text
    assert ".db" not in text
    assert app.config["SECRET_KEY"].lower() not in text


def test_database_failure_returns_503_without_internals(client, monkeypatch):
    from app.api import health

    monkeypatch.setattr(
        health,
        "_database_component",
        lambda: ({"status": "error", "detail": "database check failed"}, False),
    )

    response = client.get("/api/v1/health")
    body = response.get_json()

    assert response.status_code == 503
    assert body["status"] == "error"
    assert body["components"]["database"]["status"] == "error"
    text = response.get_data(as_text=True).lower()
    assert "traceback" not in text
    assert "sqlalchemy" not in text


def test_request_id_is_generated_and_echoed(client):
    generated = client.get("/health")

    assert generated.headers.get("X-Request-Id")

    echoed = client.get("/health", headers={"X-Request-Id": "client-supplied-1"})

    assert echoed.headers["X-Request-Id"] == "client-supplied-1"
