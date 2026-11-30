"""Structured logging with request ids and secret redaction.

Every response carries ``X-Request-Id`` (`docs/06` §1) and the same value
appears on the log line for the request. A filter redacts secret-looking
values centrally instead of relying on each call site (`docs/04` §6).
"""

from __future__ import annotations

import logging
import re
import uuid

from flask import Flask, g, has_request_context, request

REQUEST_ID_HEADER = "X-Request-Id"
_LOGGER_HANDLER_NAME = "airs"

_REQUEST_ID_PATTERN = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_REDACTION_PATTERN = re.compile(
    r"(?i)\b(password|passwd|secret|token|authorization|api[_-]?key)\b\s*[=:]\s*([^\s,;]+)"
)


def get_request_id() -> str:
    """Return the current request id, or an empty string outside a request."""
    if has_request_context():
        return getattr(g, "request_id", "") or ""
    return ""


class RequestContextFilter(logging.Filter):
    """Attach ``request_id`` and ``actor_user_id`` to every record."""

    def filter(self, record: logging.LogRecord) -> bool:
        record.request_id = get_request_id() or "-"
        # Keep an id supplied through `extra=` instead of overwriting it with None.
        if getattr(record, "actor_user_id", None) is None:
            record.actor_user_id = (
                getattr(g, "actor_user_id", None) if has_request_context() else None
            )
        return True


class RedactionFilter(logging.Filter):
    """Redact values that look like passwords, tokens, or secrets."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:  # a malformed record must not break the request
            return True
        redacted = _REDACTION_PATTERN.sub(lambda match: f"{match.group(1)}=***", message)
        if redacted != message:
            record.msg = redacted
            record.args = ()
        return True


def configure_logging(app: Flask) -> None:
    """Configure process logging once, at the level from configuration."""
    level_name = str(app.config.get("LOG_LEVEL", "INFO")).upper()
    level = getattr(logging, level_name, logging.INFO)

    root = logging.getLogger()
    if not any(handler.get_name() == _LOGGER_HANDLER_NAME for handler in root.handlers):
        handler = logging.StreamHandler()
        handler.set_name(_LOGGER_HANDLER_NAME)
        handler.setFormatter(
            logging.Formatter("%(asctime)s %(levelname)-8s [%(request_id)s] %(name)s: %(message)s")
        )
        handler.addFilter(RequestContextFilter())
        handler.addFilter(RedactionFilter())
        root.addHandler(handler)

    root.setLevel(level)
    app.logger.handlers = []
    app.logger.propagate = True
    app.logger.setLevel(level)


def init_request_context(app: Flask) -> None:
    """Assign a request id per request and echo it on the response."""

    @app.before_request
    def _assign_request_id() -> None:
        incoming = request.headers.get(REQUEST_ID_HEADER, "")
        g.request_id = incoming if _REQUEST_ID_PATTERN.match(incoming) else uuid.uuid4().hex
        g.actor_user_id = None

    @app.after_request
    def _echo_request_id(response):
        response.headers[REQUEST_ID_HEADER] = get_request_id()
        return response
