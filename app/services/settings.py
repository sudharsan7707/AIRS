"""Typed system settings (`docs/05` §7, `docs/18` ADR-014/ADR-015).

The database is authoritative. Values are validated against their declared
``value_type`` before storage; a wrong type is a 422, never a silent coercion.
``response.kill_switch`` and ``response.real_actions_enabled`` are read by the
safety interlock on every execution attempt, never cached.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import select

from app.core.errors import ValidationError
from app.extensions import db
from app.models.setting import SystemSetting

KILL_SWITCH_KEY = "response.kill_switch"
REAL_ACTIONS_KEY = "response.real_actions_enabled"
PROTECTED_TARGETS_KEY = "response.protected_targets"
DEFAULT_DECISION_KEY = "response.default_decision"

#: `docs/06` §2.3, `docs/18` ADR-041: the polling interval is delivered through
#: ``/auth/me`` and bounded so an administrator cannot make the UI poll
#: continuously or appear frozen.
POLLING_INTERVAL_KEY = "ui.polling_interval_seconds"
MIN_POLLING_INTERVAL_SECONDS = 5
MAX_POLLING_INTERVAL_SECONDS = 60
DEFAULT_POLLING_INTERVAL_SECONDS = 10


def get_setting(key: str) -> SystemSetting | None:
    """Return the persisted setting row, or ``None``."""
    return db.session.get(SystemSetting, key)


def get_value(key: str, default: Any = None) -> Any:
    """Return a setting's value, or ``default`` when it is absent."""
    setting = get_setting(key)
    if setting is None:
        return default
    return setting.value_json


def get_int(key: str, default: int) -> int:
    """Return an integer setting, falling back when it is absent or malformed."""
    value = get_value(key, default)
    if isinstance(value, bool) or not isinstance(value, int):
        return default
    return value


def get_bool(key: str, default: bool) -> bool:
    """Return a boolean setting, falling back when absent or malformed."""
    value = get_value(key, default)
    return value if isinstance(value, bool) else default


def get_string(key: str, default: str) -> str:
    """Return a string setting, falling back when absent or malformed."""
    value = get_value(key, default)
    return value if isinstance(value, str) else default


def kill_switch_active() -> bool:
    """Whether the emergency kill switch is on (`docs/18` ADR-015)."""
    return get_bool(KILL_SWITCH_KEY, False)


def real_actions_enabled() -> bool:
    """Whether the database half of the interlock is enabled."""
    return get_bool(REAL_ACTIONS_KEY, False)


def clamp_polling_interval(value: Any) -> int:
    """Clamp an arbitrary value to the documented 5-60 second range."""
    if isinstance(value, bool) or not isinstance(value, int):
        return DEFAULT_POLLING_INTERVAL_SECONDS
    return max(MIN_POLLING_INTERVAL_SECONDS, min(MAX_POLLING_INTERVAL_SECONDS, value))


def polling_interval_seconds() -> int:
    """Return the effective polling interval, clamped to 5-60 seconds."""
    stored = get_int(POLLING_INTERVAL_KEY, DEFAULT_POLLING_INTERVAL_SECONDS)
    return clamp_polling_interval(stored)


def protected_targets() -> list[str]:
    """Return the operator-configured extra denied addresses."""
    value = get_value(PROTECTED_TARGETS_KEY, [])
    if not isinstance(value, list):
        return []
    return [str(item) for item in value if isinstance(item, str)]


def _check_type(key: str, value: Any, value_type: str) -> Any:
    """Validate ``value`` against ``value_type`` and return the stored form."""
    if value_type == "boolean":
        if not isinstance(value, bool):
            raise _invalid(key, "must be a boolean")
        return value
    if value_type == "integer":
        if isinstance(value, bool) or not isinstance(value, int):
            raise _invalid(key, "must be an integer")
        return value
    if value_type == "string":
        if not isinstance(value, str):
            raise _invalid(key, "must be a string")
        if len(value) > 255:
            raise _invalid(key, "must be at most 255 characters")
        return value
    if value_type == "json":
        if not isinstance(value, list | dict):
            raise _invalid(key, "must be a JSON object or array")
        return value
    raise _invalid(key, f"has unsupported value_type {value_type!r}")


def _invalid(key: str, reason: str) -> ValidationError:
    return ValidationError(details=[{"field": key, "reason": reason}])


def validate_setting(key: str, value: Any) -> tuple[SystemSetting, Any]:
    """Return the setting row and the validated value, without writing it."""
    setting = get_setting(key)
    if setting is None:
        raise ValidationError(details=[{"field": key, "reason": "is not a known setting key"}])
    if not setting.is_editable:
        raise ValidationError(details=[{"field": key, "reason": "is not editable"}])
    stored = _check_type(key, value, setting.value_type)
    if key == POLLING_INTERVAL_KEY and not (
        MIN_POLLING_INTERVAL_SECONDS <= stored <= MAX_POLLING_INTERVAL_SECONDS
    ):
        raise _invalid(
            key,
            "must be between "
            f"{MIN_POLLING_INTERVAL_SECONDS} and {MAX_POLLING_INTERVAL_SECONDS} seconds",
        )
    return setting, stored


def update_setting(key: str, value: Any, *, actor_user_id: int | None = None) -> SystemSetting:
    """Validate and persist one setting, recording who changed it."""
    setting, stored = validate_setting(key, value)
    setting.value_json = stored
    setting.updated_by = actor_user_id
    db.session.flush()
    return setting


def list_settings(*, include_non_editable: bool = True) -> list[SystemSetting]:
    """Return every setting ordered by key."""
    statement = select(SystemSetting).order_by(SystemSetting.key)
    if not include_non_editable:
        statement = statement.where(SystemSetting.is_editable.is_(True))
    return list(db.session.execute(statement).scalars())


def serialise(setting: SystemSetting) -> dict[str, Any]:
    """Return one setting for the API (no secrets live here)."""
    from app.domain.schemas import iso_utc

    return {
        "key": setting.key,
        "value": setting.value_json,
        "value_type": setting.value_type,
        "description": setting.description,
        "is_editable": setting.is_editable,
        "updated_by": setting.updated_by,
        "updated_at": iso_utc(setting.updated_at),
    }


__all__ = [
    "DEFAULT_POLLING_INTERVAL_SECONDS",
    "KILL_SWITCH_KEY",
    "MAX_POLLING_INTERVAL_SECONDS",
    "MIN_POLLING_INTERVAL_SECONDS",
    "POLLING_INTERVAL_KEY",
    "PROTECTED_TARGETS_KEY",
    "REAL_ACTIONS_KEY",
    "clamp_polling_interval",
    "get_bool",
    "get_int",
    "get_setting",
    "get_string",
    "get_value",
    "kill_switch_active",
    "list_settings",
    "polling_interval_seconds",
    "protected_targets",
    "real_actions_enabled",
    "serialise",
    "update_setting",
    "validate_setting",
]
