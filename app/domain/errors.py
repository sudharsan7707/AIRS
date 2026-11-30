"""Error catalogue: the codes and statuses in `docs/06` §1.6.

The catalogue is data only. `app/core/errors.py` turns these entries into
typed exceptions and the standard JSON envelope, so a code is defined once.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class ErrorCode(StrEnum):
    VALIDATION_ERROR = "VALIDATION_ERROR"
    AUTHENTICATION_REQUIRED = "AUTHENTICATION_REQUIRED"
    INVALID_CREDENTIALS = "INVALID_CREDENTIALS"
    CSRF_ERROR = "CSRF_ERROR"
    FORBIDDEN = "FORBIDDEN"
    SOURCE_DISABLED = "SOURCE_DISABLED"
    POLICY_BLOCKED = "POLICY_BLOCKED"
    NOT_FOUND = "NOT_FOUND"
    CONFLICT = "CONFLICT"
    KILL_SWITCH_ACTIVE = "KILL_SWITCH_ACTIVE"
    MODE_NOT_ALLOWED = "MODE_NOT_ALLOWED"
    PAYLOAD_TOO_LARGE = "PAYLOAD_TOO_LARGE"
    UNSUPPORTED_MEDIA_TYPE = "UNSUPPORTED_MEDIA_TYPE"
    RATE_LIMITED = "RATE_LIMITED"
    DEPENDENCY_UNAVAILABLE = "DEPENDENCY_UNAVAILABLE"
    INTERNAL_ERROR = "INTERNAL_ERROR"


@dataclass(frozen=True)
class ErrorSpec:
    """Default HTTP status and public message for one error code."""

    status: int
    message: str


ERROR_CATALOGUE: dict[ErrorCode, ErrorSpec] = {
    ErrorCode.VALIDATION_ERROR: ErrorSpec(422, "The request could not be validated."),
    ErrorCode.AUTHENTICATION_REQUIRED: ErrorSpec(401, "Authentication is required."),
    ErrorCode.INVALID_CREDENTIALS: ErrorSpec(401, "The username or password is incorrect."),
    ErrorCode.CSRF_ERROR: ErrorSpec(403, "The CSRF token is missing or invalid."),
    ErrorCode.FORBIDDEN: ErrorSpec(403, "You do not have permission to perform this action."),
    ErrorCode.SOURCE_DISABLED: ErrorSpec(403, "This data source is not accepting events."),
    ErrorCode.POLICY_BLOCKED: ErrorSpec(403, "A response policy refused this action."),
    ErrorCode.NOT_FOUND: ErrorSpec(404, "The requested resource was not found."),
    ErrorCode.CONFLICT: ErrorSpec(409, "The resource is not in a state that allows this change."),
    ErrorCode.KILL_SWITCH_ACTIVE: ErrorSpec(409, "The response kill switch is active."),
    ErrorCode.MODE_NOT_ALLOWED: ErrorSpec(403, "This action is not allowed in the current mode."),
    ErrorCode.PAYLOAD_TOO_LARGE: ErrorSpec(413, "The request body is too large."),
    ErrorCode.UNSUPPORTED_MEDIA_TYPE: ErrorSpec(415, "The request media type is not supported."),
    ErrorCode.RATE_LIMITED: ErrorSpec(429, "Too many requests. Try again later."),
    ErrorCode.DEPENDENCY_UNAVAILABLE: ErrorSpec(503, "A required component is unavailable."),
    ErrorCode.INTERNAL_ERROR: ErrorSpec(500, "An unexpected error occurred."),
}
