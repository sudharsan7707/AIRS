"""Event validation, normalization, and sanitization (`docs/07` §1, `docs/06` §12).

Everything entering the system is untrusted. This module is the single place
that decides what a valid event is, so the HTTP layer and the simulator cannot
drift apart. It raises `ValidationError` with ``{"field", "reason"}`` details
exactly as `docs/06` §1.6 requires.

Rules implemented here:
- the canonical ``event_type`` enum only; an unknown value is rejected, never remapped;
- timestamps must be ISO-8601 with an explicit UTC offset;
- IP fields must parse as IPv4 or IPv6;
- string lengths follow `docs/06` §12;
- ``attributes`` ≤32 keys, nesting ≤4, serialized ≤8 KiB;
- JSON nesting ≤8 for the whole body;
- control characters stripped, credential-like keys replaced with ``[redacted]``
  (never silently dropped), and the raw payload bounded to 16 KiB with
  ``raw_payload_truncated`` set (`docs/18` ADR-018).
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from app.core.errors import ValidationError
from app.core.limits import (
    MAX_ATTRIBUTE_BYTES,
    MAX_ATTRIBUTE_DEPTH,
    MAX_ATTRIBUTE_KEYS,
    MAX_EVENT_TYPE_LENGTH,
    MAX_EVENT_USERNAME_LENGTH,
    MAX_EXTERNAL_EVENT_ID_LENGTH,
    MAX_HOST_NAME_LENGTH,
    MAX_JSON_DEPTH,
    MAX_PROCESS_NAME_LENGTH,
    MAX_RAW_PAYLOAD_BYTES,
    MAX_SOURCE_NAME_LENGTH,
)
from app.domain.enums import EventType, Severity

REDACTED = "[redacted]"
MAX_RAW_PAYLOAD_PREVIEW_CHARS = 4096

ALLOWED_FIELDS: frozenset[str] = frozenset(
    {
        "source",
        "external_event_id",
        "event_type",
        "occurred_at",
        "host_name",
        "source_ip",
        "destination_ip",
        "username",
        "process_name",
        "severity_hint",
        "attributes",
        "is_synthetic",
    }
)

_SECRET_KEY_PATTERN = re.compile(
    r"(password|passwd|secret|token|credential|authorization|api[_-]?key|private[_-]?key|session)",
    re.IGNORECASE,
)
_CONTROL_CHARACTERS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


@dataclass(frozen=True)
class NormalizedEvent:
    """A validated event, ready to be persisted."""

    event_type: EventType
    occurred_at: datetime
    external_event_id: str | None = None
    source_name: str | None = None
    host_name: str | None = None
    source_ip: str | None = None
    destination_ip: str | None = None
    username: str | None = None
    process_name: str | None = None
    severity_hint: Severity | None = None
    attributes: dict[str, Any] = field(default_factory=dict)
    is_synthetic: bool = False


def _error(field_name: str, reason: str) -> dict[str, str]:
    return {"field": field_name, "reason": reason}


def strip_control_characters(value: str) -> str:
    """Remove control characters from free text (`docs/07` §1.2)."""
    return _CONTROL_CHARACTERS.sub("", value)


def is_secret_field(name: str) -> bool:
    """Whether a key name looks like credential material."""
    return bool(_SECRET_KEY_PATTERN.search(name))


def sanitize(value: Any, *, depth: int = 0) -> Any:
    """Return ``value`` with secrets redacted and control characters stripped.

    A credential-like key is replaced with ``"[redacted]"``; it is never
    dropped, so the shape of the payload stays visible (`docs/07` §1.2).
    """
    if isinstance(value, Mapping):
        return {
            str(key): (REDACTED if is_secret_field(str(key)) else sanitize(item, depth=depth + 1))
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [sanitize(item, depth=depth + 1) for item in value]
    if isinstance(value, str):
        return strip_control_characters(value)
    return value


def json_depth(value: Any, *, current: int = 1) -> int:
    """Return the maximum nesting depth of ``value``."""
    if isinstance(value, Mapping):
        return max(
            (json_depth(item, current=current + 1) for item in value.values()), default=current
        )
    if isinstance(value, list):
        return max((json_depth(item, current=current + 1) for item in value), default=current)
    return current


def _validate_json_value(value: Any, *, depth: int, field_name: str) -> list[dict[str, str]]:
    """Reject values JSON cannot round-trip or nesting beyond the limit."""
    errors: list[dict[str, str]] = []
    if isinstance(value, Mapping):
        if depth > MAX_ATTRIBUTE_DEPTH:
            errors.append(_error(field_name, f"nesting exceeds {MAX_ATTRIBUTE_DEPTH} levels"))
            return errors
        for key, item in value.items():
            if not isinstance(key, str):
                errors.append(_error(field_name, "object keys must be strings"))
                break
            errors.extend(_validate_json_value(item, depth=depth + 1, field_name=field_name))
    elif isinstance(value, list):
        if depth > MAX_ATTRIBUTE_DEPTH:
            errors.append(_error(field_name, f"nesting exceeds {MAX_ATTRIBUTE_DEPTH} levels"))
            return errors
        for item in value:
            errors.extend(_validate_json_value(item, depth=depth + 1, field_name=field_name))
    elif not isinstance(value, str | int | float | bool) and value is not None:
        errors.append(_error(field_name, "contains a value that is not valid JSON"))
    return errors


def _parse_timestamp(value: Any) -> datetime:
    """Parse an ISO-8601 timestamp with an explicit offset into UTC."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("is required and must be an ISO-8601 string")
    text = value.strip()
    if text.endswith("Z"):
        text = f"{text[:-1]}+00:00"
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        raise ValueError("must include a UTC offset (for example a trailing Z)")
    return parsed.astimezone(UTC)


def _clean_optional_string(
    payload: Mapping[str, Any],
    name: str,
    max_length: int,
    errors: list[dict[str, str]],
) -> str | None:
    value = payload.get(name)
    if value is None:
        return None
    if not isinstance(value, str):
        errors.append(_error(name, "must be a string or null"))
        return None
    cleaned = strip_control_characters(value.strip())
    if not cleaned:
        return None
    if len(cleaned) > max_length:
        errors.append(_error(name, f"must be at most {max_length} characters"))
        return None
    return cleaned


def _parse_ip(value: Any, name: str, errors: list[dict[str, str]]) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        errors.append(_error(name, "must be a string or null"))
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        errors.append(_error(name, "must be a valid IPv4 or IPv6 address"))
        return None


def validate_attributes(value: Any, errors: list[dict[str, str]]) -> dict[str, Any]:
    """Validate and sanitize the ``attributes`` object (`docs/06` §12)."""
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        errors.append(_error("attributes", "must be a JSON object"))
        return {}
    if len(value) > MAX_ATTRIBUTE_KEYS:
        errors.append(_error("attributes", f"must have at most {MAX_ATTRIBUTE_KEYS} keys"))
        return {}
    errors.extend(_validate_json_value(value, depth=2, field_name="attributes"))
    sanitized = sanitize(value)
    serialized = json.dumps(sanitized, separators=(",", ":"), ensure_ascii=False)
    if len(serialized.encode("utf-8")) > MAX_ATTRIBUTE_BYTES:
        errors.append(
            _error("attributes", f"must serialize to at most {MAX_ATTRIBUTE_BYTES} bytes")
        )
    return dict(sanitized)


def build_raw_payload(payload: Mapping[str, Any]) -> tuple[dict[str, Any], bool]:
    """Return the sanitized raw payload plus the truncation flag.

    The stored value stays a JSON object: when the sanitized body exceeds
    16 KiB it is replaced with a bounded preview and a byte count, and the
    flag tells the reader that they are not looking at the whole payload
    (`docs/18` ADR-018).
    """
    sanitized = sanitize(payload)
    serialized = json.dumps(sanitized, separators=(",", ":"), ensure_ascii=False)
    encoded = serialized.encode("utf-8")
    if len(encoded) <= MAX_RAW_PAYLOAD_BYTES:
        return dict(sanitized), False
    return (
        {
            "_truncated": True,
            "original_bytes": len(encoded),
            "preview": serialized[:MAX_RAW_PAYLOAD_PREVIEW_CHARS],
        },
        True,
    )


def normalize_event(payload: Any) -> NormalizedEvent:
    """Validate a collector payload and return a `NormalizedEvent`.

    Raises `ValidationError` listing every failing field, so a collector can
    fix the whole payload in one pass.
    """
    errors: list[dict[str, str]] = []

    if not isinstance(payload, Mapping):
        raise ValidationError(details=[_error("body", "must be a JSON object")])

    if json_depth(payload) > MAX_JSON_DEPTH:
        raise ValidationError(details=[_error("body", f"nesting exceeds {MAX_JSON_DEPTH} levels")])

    for key in payload:
        if key not in ALLOWED_FIELDS:
            errors.append(_error(str(key), "is not a recognized field"))

    event_type_value = payload.get("event_type")
    event_type: EventType | None = None
    if not isinstance(event_type_value, str) or not event_type_value:
        errors.append(_error("event_type", "is required"))
    elif len(event_type_value) > MAX_EVENT_TYPE_LENGTH:
        errors.append(_error("event_type", f"must be at most {MAX_EVENT_TYPE_LENGTH} characters"))
    else:
        try:
            event_type = EventType(event_type_value)
        except ValueError:
            allowed = ", ".join(member.value for member in EventType)
            errors.append(_error("event_type", f"must be one of: {allowed}"))

    occurred_at: datetime | None = None
    try:
        occurred_at = _parse_timestamp(payload.get("occurred_at"))
    except ValueError as exc:
        errors.append(_error("occurred_at", str(exc)))

    is_synthetic = payload.get("is_synthetic", False)
    if not isinstance(is_synthetic, bool):
        errors.append(_error("is_synthetic", "must be a boolean"))
        is_synthetic = False

    severity_hint: Severity | None = None
    severity_value = payload.get("severity_hint")
    if severity_value is not None:
        if not isinstance(severity_value, str):
            errors.append(_error("severity_hint", "must be a string or null"))
        else:
            try:
                severity_hint = Severity(severity_value)
            except ValueError:
                allowed = ", ".join(member.value for member in Severity)
                errors.append(_error("severity_hint", f"must be one of: {allowed}"))

    external_event_id = _clean_optional_string(
        payload, "external_event_id", MAX_EXTERNAL_EVENT_ID_LENGTH, errors
    )
    source_name = _clean_optional_string(payload, "source", MAX_SOURCE_NAME_LENGTH, errors)
    host_name = _clean_optional_string(payload, "host_name", MAX_HOST_NAME_LENGTH, errors)
    username = _clean_optional_string(payload, "username", MAX_EVENT_USERNAME_LENGTH, errors)
    process_name = _clean_optional_string(payload, "process_name", MAX_PROCESS_NAME_LENGTH, errors)
    source_ip = _parse_ip(payload.get("source_ip"), "source_ip", errors)
    destination_ip = _parse_ip(payload.get("destination_ip"), "destination_ip", errors)
    attributes = validate_attributes(payload.get("attributes"), errors)

    if errors:
        raise ValidationError(details=errors)

    assert event_type is not None and occurred_at is not None  # guarded by the errors above
    return NormalizedEvent(
        event_type=event_type,
        occurred_at=occurred_at,
        external_event_id=external_event_id,
        source_name=source_name,
        host_name=host_name,
        source_ip=source_ip,
        destination_ip=destination_ip,
        username=username,
        process_name=process_name,
        severity_hint=severity_hint,
        attributes=attributes,
        is_synthetic=is_synthetic,
    )
