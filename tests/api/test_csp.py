"""Content Security Policy and companion headers (`docs/09` §4.1, ADR-043).

The policy is same-origin only and must not need `unsafe-inline` or
`unsafe-eval`: inline scripts, inline styles and inline handlers are removed
from the templates rather than excused.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from app.core.headers import CONTENT_SECURITY_POLICY
from app.domain.enums import UserRole

ROOT = Path(__file__).resolve().parents[2]
TEMPLATES = ROOT / "app" / "templates"
STATIC = ROOT / "app" / "static"

PAGES = (
    "/",
    "/monitoring",
    "/incidents",
    "/response-center",
    "/analytics",
    "/sources",
    "/settings",
    "/audit-logs",
)


@pytest.fixture()
def signed_in(client, make_user, login):
    """Sign in an administrator so every page renders."""
    make_user("csp-admin", UserRole.ADMIN)
    assert login("csp-admin").status_code == 200
    return client


def test_login_page_carries_the_documented_headers(client):
    headers = client.get("/login").headers

    assert headers["Content-Security-Policy"] == CONTENT_SECURITY_POLICY
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["X-Frame-Options"] == "DENY"
    assert headers["Referrer-Policy"] == "no-referrer"
    assert "camera=()" in headers["Permissions-Policy"]
    assert "microphone=()" in headers["Permissions-Policy"]
    assert "geolocation=()" in headers["Permissions-Policy"]


def test_policy_forbids_inline_and_eval(client):
    policy = client.get("/login").headers["Content-Security-Policy"]

    assert "unsafe-inline" not in policy
    assert "unsafe-eval" not in policy
    assert "default-src 'self'" in policy
    assert "script-src 'self'" in policy
    assert "style-src 'self'" in policy
    assert "frame-ancestors 'none'" in policy


def test_connect_src_allows_only_the_same_origin(client):
    policy = client.get("/login").headers["Content-Security-Policy"]

    assert "connect-src 'self'" in policy
    assert "ws:" not in policy
    assert "wss:" not in policy
    assert "*" not in policy


def test_api_responses_carry_the_policy(client):
    headers = client.get("/api/v1/health").headers

    assert headers["Content-Security-Policy"] == CONTENT_SECURITY_POLICY
    assert headers["X-Frame-Options"] == "DENY"


def test_hsts_is_absent_over_http(client):
    assert "Strict-Transport-Security" not in client.get("/login").headers


def test_forwarded_proto_is_ignored_without_proxy_trust(client):
    # Any direct client can send the header, so it is not evidence of HTTPS.
    response = client.get("/login", headers={"X-Forwarded-Proto": "https"})

    assert "Strict-Transport-Security" not in response.headers


def test_hsts_is_present_behind_a_trusted_https_proxy(app, client):
    app.config["TRUST_PROXY_HEADERS"] = True

    response = client.get("/login", headers={"X-Forwarded-Proto": "https"})

    assert "max-age=31536000" in response.headers["Strict-Transport-Security"]


def test_hsts_is_present_on_a_direct_https_request(client):
    response = client.get("/login", base_url="https://localhost")

    assert "max-age=31536000" in response.headers["Strict-Transport-Security"]


def test_pages_render_without_inline_script_or_style(signed_in):
    for page in PAGES:
        response = signed_in.get(page)
        assert response.status_code == 200, page
        html = response.get_data(as_text=True)
        for script in re.findall(r"<script[^>]*>", html):
            assert "src=" in script, f"{page} has an inline <script>"
        assert " style=" not in html, f"{page} has an inline style attribute"
        assert not re.search(r"\son[a-z]+=", html), f"{page} has an inline event handler"


def test_templates_contain_no_inline_script_blocks():
    for template in TEMPLATES.rglob("*.html"):
        text = template.read_text(encoding="utf-8")
        inline = [tag for tag in re.findall(r"<script[^>]*>", text) if "src=" not in tag]
        assert not inline, f"{template.name} still has an inline script block"


def test_vendored_assets_are_served_locally(signed_in):
    chart = signed_in.get("/static/vendor/chartjs/chart.umd.min.js")
    socket = signed_in.get("/static/vendor/socketio/socket.io.min.js")

    assert chart.status_code == 200
    assert socket.status_code == 200
    assert (STATIC / "vendor" / "socketio" / "LICENSE").exists()
    assert (STATIC / "vendor" / "socketio" / "VERSION").exists()
