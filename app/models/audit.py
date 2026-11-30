"""Append-only audit log model (`docs/05` §2, `docs/18` ADR-025).

The model rejects UPDATE and DELETE through SQLAlchemy listeners. The retention
sweep is the single sanctioned deletion and it uses a Core ``DELETE`` (which
does not pass through ORM instance listeners) plus its own audit entry, so
retention can never erase history silently.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import JSON, DateTime, ForeignKey, Index, Integer, String, event
from sqlalchemy import Enum as SqlEnum
from sqlalchemy.orm import Mapped, mapped_column

from app.core.limits import MAX_AUDIT_ACTION_LENGTH, MAX_AUDIT_ENTITY_TYPE_LENGTH
from app.domain.enums import AuditOutcome, enum_values
from app.extensions import db


def utcnow() -> datetime:
    """Return the current UTC time."""
    return datetime.now(UTC)


class AuditLog(db.Model):
    """One immutable audit record."""

    __tablename__ = "audit_logs"
    __table_args__ = (
        Index("ix_audit_logs_created_at", "created_at"),
        Index("ix_audit_logs_actor_user_id", "actor_user_id"),
        Index("ix_audit_logs_entity", "entity_type", "entity_id"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    actor_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    action: Mapped[str] = mapped_column(String(MAX_AUDIT_ACTION_LENGTH), nullable=False, index=True)
    entity_type: Mapped[str] = mapped_column(
        String(MAX_AUDIT_ENTITY_TYPE_LENGTH), nullable=False, default="system"
    )
    entity_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    outcome: Mapped[AuditOutcome] = mapped_column(
        SqlEnum(
            AuditOutcome,
            name="audit_outcome",
            native_enum=False,
            create_constraint=True,
            validate_strings=True,
            values_callable=enum_values,
            length=16,
        ),
        nullable=False,
    )
    details_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    request_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<AuditLog {self.id} {self.action} {self.outcome}>"


def _reject_mutation(*_args: Any, **_kwargs: Any) -> None:
    raise RuntimeError("audit_logs is append-only (`docs/18` ADR-025).")


event.listen(AuditLog, "before_update", _reject_mutation)
event.listen(AuditLog, "before_delete", _reject_mutation)


__all__ = ["AuditLog"]
