"""Security headers applied to every response (`docs/09` §4.1, ADR-043).

The policy is same-origin only: no CDN, no inline script, no inline style and no
``unsafe-eval``. Chart.js and the Socket.IO client are vendored under
``app/static/vendor/`` so ``script-src 'self'`` covers them, and Same-origin
``connect-src 'self'`` covers both the polling API and the WebSocket handshake.

HSTS is emitted only when the request actually arrived over HTTPS, so a
loopback development server never advertises a transport it cannot serve.
``X-Forwarded-Proto`` is honoured only when ``TRUST_PROXY_HEADERS`` is enabled:
any direct client can send that header, so trusting it by default would let a
plain-HTTP request claim to be secure.
"""

from __future__ import annotations

from collections.abc import Iterable

from flask import Flask, Response, current_app, request

CONTENT_SECURITY_POLICY = "; ".join(
    (
        "default-src 'self'",
        "script-src 'self'",
        "style-src 'self'",
        "connect-src 'self'",
        "img-src 'self' data:",
        "font-src 'self'",
        "object-src 'none'",
        "base-uri 'self'",
        "form-action 'self'",
        "frame-ancestors 'none'",
    )
)

PERMISSIONS_POLICY = "camera=(), microphone=(), geolocation=(), payment=()"
HSTS_VALUE = "max-age=31536000; includeSubDomains"
NO_STORE_VALUE = "private, no-store"


def _is_secure_request() -> bool:
    """Whether this request was served over HTTPS.

    A forwarded-protocol header is evidence only when the deployment states
    that a trusted proxy sets it (`TRUST_PROXY_HEADERS`, `docs/11` §4).
    """
    if request.is_secure:
        return True
    if not current_app.config.get("TRUST_PROXY_HEADERS", False):
        return False
    forwarded = request.headers.get("X-Forwarded-Proto", "")
    return forwarded.split(",")[0].strip().lower() == "https"


def no_store(response: Response) -> Response:
    """Mark a personalised response as uncacheable.

    The change feed and `/auth/me` are per-session and per-role, so no shared or
    browser cache may retain them (`docs/06` §2.3, §13.2).
    """
    response.headers["Cache-Control"] = NO_STORE_VALUE
    return response


def init_no_store_policy(app: Flask, blueprints: Iterable[str]) -> None:
    """Mark every response of the named blueprints as uncacheable.

    The JSON API is authenticated and personalised (capabilities, another
    user's notification references), so no shared or browser cache may retain
    it. A blueprint hook is used instead of touching every endpoint, and an
    explicit header set by a handler (a download, for example) is preserved.
    Public pages, static assets and the health endpoints are not blueprints in
    ``blueprints``, so they are unaffected.
    """
    private = frozenset(blueprints)

    @app.after_request
    def _apply_no_store(response: Response) -> Response:
        if request.blueprint in private:
            response.headers.setdefault("Cache-Control", NO_STORE_VALUE)
        return response


def init_security_headers(app: Flask) -> None:
    """Attach the documented security headers to every response."""

    @app.after_request
    def _apply_security_headers(response: Response) -> Response:
        headers = response.headers
        headers.setdefault("Content-Security-Policy", CONTENT_SECURITY_POLICY)
        headers.setdefault("X-Content-Type-Options", "nosniff")
        headers.setdefault("X-Frame-Options", "DENY")
        headers.setdefault("Referrer-Policy", "no-referrer")
        headers.setdefault("Permissions-Policy", PERMISSIONS_POLICY)
        if _is_secure_request():
            headers.setdefault("Strict-Transport-Security", HSTS_VALUE)
        return response


__all__ = [
    "CONTENT_SECURITY_POLICY",
    "HSTS_VALUE",
    "NO_STORE_VALUE",
    "PERMISSIONS_POLICY",
    "init_security_headers",
    "no_store",
]
