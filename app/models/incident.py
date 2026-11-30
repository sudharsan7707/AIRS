"""Incident models (`docs/05` §2, `docs/07` §7, `docs/18` ADR-012/ADR-026).

`incident_key` groups detections of one rule with the same scope. It is indexed
but deliberately **not** unique: the same pattern legitimately recurs after an
incident is closed, and closed incidents are never reopened (`docs/07` §7.3).
Open-incident uniqueness is enforced by the correlation service inside the
creating transaction, not by the schema.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING

from sqlalchemy import (
    DateTime,
    Float,
    ForeignKey,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy import Enum as SqlEnum
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.limits import (
    MAX_INCIDENT_KEY_LENGTH,
    MAX_INCIDENT_SUMMARY_LENGTH,
    MAX_INCIDENT_TITLE_LENGTH,
)
from app.domain.enums import IncidentCategory, IncidentStatus, Severity, enum_values
from app.extensions import db

if TYPE_CHECKING:  # pragma: no cover - typing only
    from app.models.detection import Detection
    from app.models.event import SecurityEvent
    from app.models.user import User


def utcnow() -> datetime:
    """Return the current UTC time."""
    return datetime.now(UTC)


class Incident(db.Model):
    """A correlated group of detections and their supporting events."""

    __tablename__ = "incidents"

    id: Mapped[int] = mapped_column(primary_key=True)
    incident_key: Mapped[str] = mapped_column(
        String(MAX_INCIDENT_KEY_LENGTH), nullable=False, index=True
    )
    title: Mapped[str] = mapped_column(String(MAX_INCIDENT_TITLE_LENGTH), nullable=False)
    category: Mapped[IncidentCategory] = mapped_column(
        SqlEnum(
            IncidentCategory,
            name="incident_category",
            native_enum=False,
            create_constraint=True,
            validate_strings=True,
            values_callable=enum_values,
            length=32,
        ),
        nullable=False,
    )
    severity: Mapped[Severity] = mapped_column(
        SqlEnum(
            Severity,
            name="severity",
            native_enum=False,
            create_constraint=True,
            validate_strings=True,
            values_callable=enum_values,
            length=16,
        ),
        nullable=False,
        index=True,
    )
    status: Mapped[IncidentStatus] = mapped_column(
        SqlEnum(
            IncidentStatus,
            name="incident_status",
            native_enum=False,
            create_constraint=True,
            validate_strings=True,
            values_callable=enum_values,
            length=16,
        ),
        nullable=False,
        default=IncidentStatus.OPEN,
        index=True,
    )
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    summary: Mapped[str] = mapped_column(String(MAX_INCIDENT_SUMMARY_LENGTH), nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    assigned_to: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    closure_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    assignee: Mapped[User | None] = relationship(foreign_keys=[assigned_to])
    event_links: Mapped[list[IncidentEvent]] = relationship(
        back_populates="incident", cascade="all, delete-orphan", passive_deletes=True
    )

    @property
    def is_closed(self) -> bool:
        """Whether this incident reached a terminal state (`docs/18` ADR-026)."""
        return self.status in {IncidentStatus.RESOLVED, IncidentStatus.FALSE_POSITIVE}

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<Incident {self.id} {self.severity}/{self.status}>"


class IncidentEvent(db.Model):
    """Join row linking an incident to one supporting event (`docs/05` §2)."""

    __tablename__ = "incident_events"
    __table_args__ = (UniqueConstraint("incident_id", "event_id", name="uq_incident_events"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    incident_id: Mapped[int] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    event_id: Mapped[int] = mapped_column(
        ForeignKey("security_events.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    detection_id: Mapped[int | None] = mapped_column(
        ForeignKey("detections.id", ondelete="SET NULL"), nullable=True, index=True
    )
    linked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )

    incident: Mapped[Incident] = relationship(back_populates="event_links")
    event: Mapped[SecurityEvent] = relationship()
    detection: Mapped[Detection | None] = relationship()

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<IncidentEvent incident={self.incident_id} event={self.event_id}>"


__all__ = ["Incident", "IncidentEvent"]
