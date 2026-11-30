"""Detection models (`docs/05` §2, `docs/07` §3, `docs/18` ADR-011).

A *rule* is configuration: thresholds, windows, indicator lists, and the scope
fields that decide which incident a detection belongs to. A *detection* is one
evaluation result. `detections.event_id` names the primary event for
single-event rules, while ``detection_events`` links every contributing event,
so a correlating rule such as the port scan produces one detection with N
events instead of N duplicate detections (`docs/07` §3.1).
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    true,
)
from sqlalchemy import Enum as SqlEnum
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.limits import MAX_RULE_KEY_LENGTH, MAX_RULE_NAME_LENGTH
from app.domain.enums import DetectionEventRole, IncidentCategory, Severity, enum_values
from app.extensions import db

if TYPE_CHECKING:  # pragma: no cover - typing only
    from app.models.event import SecurityEvent


def utcnow() -> datetime:
    """Return the current UTC time."""
    return datetime.now(UTC)


class DetectionRule(db.Model):
    """A configurable, deterministic detection rule (`docs/07` §2)."""

    __tablename__ = "detection_rules"

    id: Mapped[int] = mapped_column(primary_key=True)
    rule_key: Mapped[str] = mapped_column(
        String(MAX_RULE_KEY_LENGTH), unique=True, nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(MAX_RULE_NAME_LENGTH), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=true()
    )
    default_severity: Mapped[Severity] = mapped_column(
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
    )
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
    configuration_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )

    detections: Mapped[list[Detection]] = relationship(back_populates="rule")

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<DetectionRule {self.rule_key!r} v{self.version} enabled={self.enabled}>"


class Detection(db.Model):
    """One rule evaluation with its evidence and severity (`docs/07` §3)."""

    __tablename__ = "detections"
    __table_args__ = (
        Index("ix_detections_rule_created", "rule_id", "created_at"),
        Index("ix_detections_event_id", "event_id"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    # The primary event for single-event rules; corroborating events live in
    # `detection_events` (ADR-011).
    event_id: Mapped[int | None] = mapped_column(
        ForeignKey("security_events.id", ondelete="SET NULL"), nullable=True
    )
    rule_id: Mapped[int] = mapped_column(
        ForeignKey("detection_rules.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    rule_version: Mapped[int] = mapped_column(Integer, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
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
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, index=True
    )

    rule: Mapped[DetectionRule] = relationship(back_populates="detections")
    event: Mapped[SecurityEvent | None] = relationship(foreign_keys=[event_id])
    event_links: Mapped[list[DetectionEvent]] = relationship(
        back_populates="detection", cascade="all, delete-orphan", passive_deletes=True
    )

    def event_ids(self) -> list[int]:
        """Return every linked event id, primary first."""
        return [link.event_id for link in self.event_links]

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<Detection {self.id} rule={self.rule_id} severity={self.severity}>"


class DetectionEvent(db.Model):
    """Join row linking a detection to one contributing event (ADR-011)."""

    __tablename__ = "detection_events"
    __table_args__ = (UniqueConstraint("detection_id", "event_id", name="uq_detection_events"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    detection_id: Mapped[int] = mapped_column(
        ForeignKey("detections.id", ondelete="CASCADE"), nullable=False, index=True
    )
    event_id: Mapped[int] = mapped_column(
        ForeignKey("security_events.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    role: Mapped[DetectionEventRole] = mapped_column(
        SqlEnum(
            DetectionEventRole,
            name="detection_event_role",
            native_enum=False,
            create_constraint=True,
            validate_strings=True,
            values_callable=enum_values,
            length=16,
        ),
        nullable=False,
        default=DetectionEventRole.CORRELATED,
    )

    detection: Mapped[Detection] = relationship(back_populates="event_links")
    event: Mapped[SecurityEvent] = relationship()

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<DetectionEvent detection={self.detection_id} event={self.event_id} {self.role}>"
