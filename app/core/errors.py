"""Typed application errors and the standard JSON error envelope.

Routes and services raise these; the handlers registered here render the
envelope defined in `docs/06` §1.5 with the request id that also appears in
the server log line (`docs/02` §8). Stack traces never reach a client.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from flask import Flask, current_app, g, jsonify
from flask_wtf.csrf import CSRFError
from werkzeug.exceptions import HTTPException

from app.domain.errors import ERROR_CATALOGUE, ErrorCode

_STATUS_TO_CODE: dict[int, ErrorCode] = {
    400: ErrorCode.VALIDATION_ERROR,
    401: ErrorCode.AUTHENTICATION_REQUIRED,
    403: ErrorCode.FORBIDDEN,
    404: ErrorCode.NOT_FOUND,
    405: ErrorCode.VALIDATION_ERROR,
    409: ErrorCode.CONFLICT,
    413: ErrorCode.PAYLOAD_TOO_LARGE,
    415: ErrorCode.UNSUPPORTED_MEDIA_TYPE,
    429: ErrorCode.RATE_LIMITED,
    503: ErrorCode.DEPENDENCY_UNAVAILABLE,
}


def current_request_id() -> str:
    """Return the request id for the active request, or an empty string."""
    return getattr(g, "request_id", "") or ""


class AppError(Exception):
    """Base class for errors the API renders as the standard envelope."""

    code: ErrorCode = ErrorCode.INTERNAL_ERROR

    def __init__(
        self,
        message: str | None = None,
        details: Iterable[Mapping[str, Any]] | None = None,
    ) -> None:
        spec = ERROR_CATALOGUE[self.code]
        self.message = message or spec.message
        self.details = list(details or [])
        super().__init__(self.message)

    @property
    def status(self) -> int:
        return ERROR_CATALOGUE[self.code].status

    def to_dict(self, request_id: str) -> dict[str, Any]:
        return {
            "error": {
                "code": self.code.value,
                "message": self.message,
                "request_id": request_id,
                "details": self.details,
            }
        }


class ValidationError(AppError):
    code = ErrorCode.VALIDATION_ERROR


class AuthenticationRequired(AppError):
    code = ErrorCode.AUTHENTICATION_REQUIRED


class InvalidCredentials(AppError):
    code = ErrorCode.INVALID_CREDENTIALS


class CsrfError(AppError):
    code = ErrorCode.CSRF_ERROR


class Forbidden(AppError):
    code = ErrorCode.FORBIDDEN


class SourceDisabled(AppError):
    code = ErrorCode.SOURCE_DISABLED


class PolicyBlocked(AppError):
    code = ErrorCode.POLICY_BLOCKED


class KillSwitchActive(AppError):
    code = ErrorCode.KILL_SWITCH_ACTIVE


class ModeNotAllowed(AppError):
    code = ErrorCode.MODE_NOT_ALLOWED


class NotFound(AppError):
    code = ErrorCode.NOT_FOUND


class Conflict(AppError):
    code = ErrorCode.CONFLICT


class PayloadTooLarge(AppError):
    code = ErrorCode.PAYLOAD_TOO_LARGE


class UnsupportedMediaType(AppError):
    code = ErrorCode.UNSUPPORTED_MEDIA_TYPE


class RateLimited(AppError):
    code = ErrorCode.RATE_LIMITED


class DependencyUnavailable(AppError):
    code = ErrorCode.DEPENDENCY_UNAVAILABLE


def _error_body(code: ErrorCode, message: str) -> dict[str, Any]:
    return {
        "error": {
            "code": code.value,
            "message": message,
            "request_id": current_request_id(),
            "details": [],
        }
    }


def register_error_handlers(app: Flask) -> None:
    """Attach JSON error handlers to ``app``."""

    @app.errorhandler(AppError)
    def _handle_app_error(error: AppError):
        return jsonify(error.to_dict(current_request_id())), error.status

    @app.errorhandler(CSRFError)
    def _handle_csrf_error(error: CSRFError):
        current_app.logger.warning(
            "csrf rejected", extra={"action": "auth.csrf_failed", "outcome": "denied"}
        )
        return (
            jsonify(
                _error_body(ErrorCode.CSRF_ERROR, ERROR_CATALOGUE[ErrorCode.CSRF_ERROR].message)
            ),
            ERROR_CATALOGUE[ErrorCode.CSRF_ERROR].status,
        )

    @app.errorhandler(HTTPException)
    def _handle_http_error(error: HTTPException):
        code = _STATUS_TO_CODE.get(error.code or 500, ErrorCode.INTERNAL_ERROR)
        message = ERROR_CATALOGUE[code].message
        if error.code not in {404, 405, 429} and error.description:
            message = error.description
        response = jsonify(_error_body(code, message))
        if code is ErrorCode.RATE_LIMITED:
            retry_after = getattr(error, "retry_after", None) or 60
            response.headers["Retry-After"] = str(int(retry_after))
        return response, ERROR_CATALOGUE[code].status

    @app.errorhandler(Exception)
    def _handle_unexpected_error(error: Exception):
        current_app.logger.error("unhandled error: %s", type(error).__name__, exc_info=error)
        return (
            jsonify(
                _error_body(
                    ErrorCode.INTERNAL_ERROR, ERROR_CATALOGUE[ErrorCode.INTERNAL_ERROR].message
                )
            ),
            ERROR_CATALOGUE[ErrorCode.INTERNAL_ERROR].status,
        )
