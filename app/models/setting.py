"""Typed system settings model (`docs/05` §2/§7, `docs/18` ADR-014).

The database is authoritative for operational toggles after the migration.
Two keys are environment-gated rather than database-only:
``response.real_actions_enabled`` and ``response.kill_switch`` participate in
the six-condition interlock (`docs/18` ADR-031).
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, String, true
from sqlalchemy import Enum as SqlEnum
from sqlalchemy.orm import Mapped, mapped_column

from app.core.limits import MAX_SETTING_KEY_LENGTH
from app.extensions import db


def utcnow() -> datetime:
    """Return the current UTC time."""
    return datetime.now(UTC)


class SystemSetting(db.Model):
    """One typed key/value setting."""

    __tablename__ = "system_settings"

    key: Mapped[str] = mapped_column(String(MAX_SETTING_KEY_LENGTH), primary_key=True)
    value_json: Mapped[Any] = mapped_column(JSON, nullable=False)
    value_type: Mapped[str] = mapped_column(
        SqlEnum(
            "boolean",
            "integer",
            "string",
            "json",
            name="setting_value_type",
            native_enum=False,
            create_constraint=True,
            length=16,
        ),
        nullable=False,
    )
    description: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    is_editable: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=true()
    )
    updated_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<SystemSetting {self.key}={self.value_json!r}>"


__all__ = ["SystemSetting"]
