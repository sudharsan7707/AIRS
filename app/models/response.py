"""Response action model (`docs/05` §2, `docs/08` §5, `docs/18` ADR-004).

``response_actions`` is both the audit-bearing record of a proposal and the
durable work queue: rows in ``queued`` status are the jobs the in-process
worker executes. Human approval is required for ``approval`` mode, and the
stored ``policy_id``/``policy_version`` always name the exact policy version
that produced the decision (`docs/18` ADR-013).
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import JSON, DateTime, ForeignKey, Index, Integer, Text
from sqlalchemy import Enum as SqlEnum
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.domain.enums import (
    PolicyDecision,
    ResponseActionMode,
    ResponseActionType,
    ResponseErrorCategory,
    ResponseStatus,
    enum_values,
)
from app.extensions import db

TERMINAL_STATUSES = frozenset(
    {
        ResponseStatus.SUCCEEDED,
        ResponseStatus.FAILED,
        ResponseStatus.REJECTED,
        ResponseStatus.CANCELLED,
    }
)


def utcnow() -> datetime:
    """Return the current UTC time."""
    return datetime.now(UTC)


class ResponseAction(db.Model):
    """A proposed, approved, executed, or refused response action."""

    __tablename__ = "response_actions"
    __table_args__ = (
        Index("ix_response_actions_incident_created", "incident_id", "created_at"),
        Index("ix_response_actions_status_created", "status", "created_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    incident_id: Mapped[int] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    action_type: Mapped[ResponseActionType] = mapped_column(
        SqlEnum(
            ResponseActionType,
            name="response_action_type",
            native_enum=False,
            create_constraint=True,
            validate_strings=True,
            values_callable=enum_values,
            length=32,
        ),
        nullable=False,
    )
    mode: Mapped[ResponseActionMode] = mapped_column(
        SqlEnum(
            ResponseActionMode,
            name="response_action_mode",
            native_enum=False,
            create_constraint=True,
            validate_strings=True,
            values_callable=enum_values,
            length=16,
        ),
        nullable=False,
    )
    policy_id: Mapped[int | None] = mapped_column(
        ForeignKey("response_policies.id", ondelete="RESTRICT"), nullable=True
    )
    policy_version: Mapped[int | None] = mapped_column(Integer, nullable=True)
    policy_rationale_json: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    policy_decision: Mapped[PolicyDecision] = mapped_column(
        SqlEnum(
            PolicyDecision,
            name="policy_decision",
            native_enum=False,
            create_constraint=True,
            validate_strings=True,
            values_callable=enum_values,
            length=24,
        ),
        nullable=False,
    )
    status: Mapped[ResponseStatus] = mapped_column(
        SqlEnum(
            ResponseStatus,
            name="response_status",
            native_enum=False,
            create_constraint=True,
            validate_strings=True,
            values_callable=enum_values,
            length=16,
        ),
        nullable=False,
        index=True,
    )
    parameters_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    requested_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    approved_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    result_json: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    error_category: Mapped[ResponseErrorCategory | None] = mapped_column(
        SqlEnum(
            ResponseErrorCategory,
            name="response_error_category",
            native_enum=False,
            create_constraint=True,
            validate_strings=True,
            values_callable=enum_values,
            length=32,
        ),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, index=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )

    incident = relationship("Incident")
    policy = relationship("ResponsePolicy")
    requester = relationship("User", foreign_keys=[requested_by])
    approver = relationship("User", foreign_keys=[approved_by])

    @property
    def is_terminal(self) -> bool:
        """Whether the action can no longer transition."""
        return self.status in TERMINAL_STATUSES

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<ResponseAction {self.id} {self.action_type} {self.status}>"


__all__ = ["TERMINAL_STATUSES", "ResponseAction"]
