"""Error envelope tests (`docs/06` §1.5, `docs/02` §8)."""

from __future__ import annotations

from app.core.errors import Forbidden


def test_unknown_route_returns_standard_envelope(client):
    response = client.get("/api/v1/does-not-exist")
    body = response.get_json()

    assert response.status_code == 404
    assert body["error"]["code"] == "NOT_FOUND"
    assert body["error"]["request_id"] == response.headers["X-Request-Id"]
    assert body["error"]["details"] == []


def test_typed_error_renders_envelope(app, client):
    @app.get("/_test/forbidden")
    def _raise_forbidden():
        raise Forbidden()

    response = client.get("/_test/forbidden")
    body = response.get_json()

    assert response.status_code == 403
    assert body["error"]["code"] == "FORBIDDEN"
    assert body["error"]["request_id"] == response.headers["X-Request-Id"]
    assert "you do not have permission" in body["error"]["message"].lower()


def test_unexpected_error_is_logged_not_exposed(app, client):
    @app.get("/_test/boom")
    def _raise_boom():
        raise RuntimeError("internal detail that must not leak")

    response = client.get("/_test/boom")
    body = response.get_json()

    assert response.status_code == 500
    assert body["error"]["code"] == "INTERNAL_ERROR"
    assert "internal detail" not in response.get_data(as_text=True)
