"""Page shell and navigation tests (`docs/03` §2, `docs/13`, `docs/14` M2 gate)."""

from __future__ import annotations

import re

from app.domain.enums import UserRole


def test_login_page_is_public(client):
    response = client.get("/login")
    body = response.get_data(as_text=True)

    assert response.status_code == 200
    assert 'id="login-form"' in body
    assert "create-admin" in body


def test_login_page_redirects_when_already_signed_in(client, make_user, login):
    make_user("alice", UserRole.ADMIN)
    assert login("alice").status_code == 200

    response = client.get("/login")

    assert response.status_code == 302
    assert response.headers["Location"].endswith("/")


def test_pages_require_login(client):
    response = client.get("/")

    assert response.status_code == 302
    assert "/login" in response.headers["Location"]


def test_overview_renders_the_shell_with_real_session_data(client, make_user, login):
    make_user("alice", UserRole.ANALYST)
    assert login("alice").status_code == 200

    response = client.get("/")
    body = response.get_data(as_text=True)

    assert response.status_code == 200
    assert "Overview" in body
    assert "alice" in body
    assert "analyst" in body
    assert "DEMO" in body
    # Milestone 4: the overview renders real KPI placeholders wired to the API.
    assert 'data-endpoint="/api/v1/dashboard/summary"' in body
    assert "Open incidents" in body
    assert "Recent incidents" in body
    assert "/api/v1/auth/me" in body


def test_viewer_cannot_open_audit_logs(client, make_user, login):
    make_user("val", UserRole.VIEWER)
    assert login("val").status_code == 200

    response = client.get("/audit-logs")

    assert response.status_code == 403
    assert "cannot open this page" in response.get_data(as_text=True)


def test_analyst_can_open_audit_logs(client, make_user, login):
    make_user("ana", UserRole.ANALYST)
    assert login("ana").status_code == 200

    response = client.get("/audit-logs")

    assert response.status_code == 200
    assert "Append-only" in response.get_data(as_text=True)


def test_viewer_sees_read_only_settings(client, make_user, login):
    make_user("val", UserRole.VIEWER)
    assert login("val").status_code == 200

    body = client.get("/settings").get_data(as_text=True)

    assert "Read-only view" in body
    assert "create-admin" in body


def test_admin_settings_do_not_show_the_read_only_banner(client, make_user, login):
    make_user("root", UserRole.ADMIN)
    assert login("root").status_code == 200

    body = client.get("/settings").get_data(as_text=True)

    assert "Read-only view" not in body
    assert "Dry run" in body


def test_sidebar_hides_audit_logs_from_viewers(client, make_user, login):
    make_user("val", UserRole.VIEWER)
    assert login("val").status_code == 200

    body = client.get("/").get_data(as_text=True)

    assert "Audit Logs" not in body
    assert "Incidents" in body


def test_sidebar_shows_audit_logs_to_analysts(client, make_user, login):
    make_user("ana", UserRole.ANALYST)
    assert login("ana").status_code == 200

    assert "Audit Logs" in client.get("/").get_data(as_text=True)


def test_every_sidebar_link_resolves(client, make_user, login):
    make_user("root", UserRole.ADMIN)
    assert login("root").status_code == 200

    body = client.get("/").get_data(as_text=True)
    hrefs = sorted(set(re.findall(r'href="(/[^"#]*)"', body)))
    assert len(hrefs) >= 9, hrefs

    for href in hrefs:
        response = client.get(href)
        assert response.status_code == 200, f"{href} returned {response.status_code}"


def test_response_center_states_dry_run_mode(client, make_user, login):
    make_user("ana", UserRole.ANALYST)
    assert login("ana").status_code == 200

    body = client.get("/response-center").get_data(as_text=True)

    assert "Dry run — no system change" in body
    # Analysts may propose but the approval controls are rendered only for admins.
    # The flags are data attributes so the page needs no inline script.
    assert 'data-can-approve="false"' in body
    assert 'data-can-propose="true"' in body


def test_static_assets_are_served(client):
    for path in ("css/tokens.css", "css/layout.css", "css/components.css", "js/api.js"):
        response = client.get(f"/static/{path}")
        assert response.status_code == 200, path


def test_monitoring_page_renders_real_filter_controls(client, make_user, login):
    make_user("view", UserRole.VIEWER)
    assert login("view").status_code == 200

    body = client.get("/monitoring").get_data(as_text=True)

    assert 'id="events-body"' in body
    assert "authentication.failure" in body
    assert "network.scan_probe" in body
    assert "No events received" not in body


def test_monitoring_page_marks_synthetic_rows_in_the_ui(client, make_user, login):
    make_user("view", UserRole.VIEWER)
    assert login("view").status_code == 200

    body = client.get("/monitoring").get_data(as_text=True)

    assert "tag tag--synthetic" in body
    assert "SYNTHETIC" in body


def test_sources_page_shows_the_one_time_token_warning(client, make_user, login):
    make_user("root", UserRole.ADMIN)
    assert login("root").status_code == 200

    body = client.get("/sources").get_data(as_text=True)

    assert 'id="token-modal"' in body
    assert "cannot be displayed again" in body
    assert 'id="source-form"' in body


def test_sources_page_hides_management_controls_from_viewers(client, make_user, login):
    make_user("view", UserRole.VIEWER)
    assert login("view").status_code == 200

    body = client.get("/sources").get_data(as_text=True)

    assert 'id="source-form"' not in body
    assert "Register a source" not in body
