"""Versioned response policy model (`docs/05` §2, `docs/18` ADR-013).

Policy rows are immutable: editing a policy creates version N+1 and archives
the previous row. Exactly one row per ``policy_key`` may be ``active``; the
partial unique index enforces it where the backend supports one, and the
policy service enforces it in every transaction.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    UniqueConstraint,
    text,
)
from sqlalchemy import Enum as SqlEnum
from sqlalchemy.orm import Mapped, mapped_column

from app.core.limits import MAX_POLICY_KEY_LENGTH, MAX_POLICY_NAME_LENGTH
from app.extensions import db


def utcnow() -> datetime:
    """Return the current UTC time."""
    return datetime.now(UTC)


class ResponsePolicy(db.Model):
    """One immutable version of a response policy."""

    __tablename__ = "response_policies"
    __table_args__ = (
        UniqueConstraint("policy_key", "version", name="uq_response_policies_key_version"),
        Index(
            "uq_response_policies_active_key",
            "policy_key",
            unique=True,
            sqlite_where=text("status = 'active'"),
            postgresql_where=text("status = 'active'"),
        ),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    policy_key: Mapped[str] = mapped_column(
        String(MAX_POLICY_KEY_LENGTH), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(MAX_POLICY_NAME_LENGTH), nullable=False)
    description: Mapped[str] = mapped_column(String(2000), nullable=False, default="")
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(
        SqlEnum(
            "active",
            "archived",
            name="response_policy_status",
            native_enum=False,
            create_constraint=True,
            length=16,
        ),
        nullable=False,
    )
    rules_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    created_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    activated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<ResponsePolicy {self.policy_key!r} v{self.version} {self.status}>"


__all__ = ["ResponsePolicy"]
