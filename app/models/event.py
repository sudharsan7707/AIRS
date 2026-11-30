"""Normalized security event model (`docs/05` §2, `docs/07` §1).

Every collector payload ends up here in one canonical shape. Destination ports
and other protocol detail live inside ``normalized_payload_json.attributes``
rather than dedicated columns (`docs/05` §2).

Idempotency is enforced by the database, not by a pre-check: a partial unique
index makes ``(source_id, external_event_id)`` unique when an external id is
present, so a concurrent replay cannot create a second row
(`docs/04` §5, `docs/18` ADR-017).
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    String,
    false,
    text,
)
from sqlalchemy import Enum as SqlEnum
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.limits import (
    MAX_EVENT_USERNAME_LENGTH,
    MAX_EXTERNAL_EVENT_ID_LENGTH,
    MAX_HOST_NAME_LENGTH,
    MAX_IP_ADDRESS_LENGTH,
    MAX_PROCESS_NAME_LENGTH,
)
from app.domain.enums import EventType, Severity, enum_values
from app.extensions import db

if TYPE_CHECKING:  # pragma: no cover - typing only
    from app.models.source import DataSource


def utcnow() -> datetime:
    """Return the current UTC time."""
    return datetime.now(UTC)


class SecurityEvent(db.Model):
    """One normalized telemetry event."""

    __tablename__ = "security_events"
    __table_args__ = (
        Index(
            "uq_security_events_source_external",
            "source_id",
            "external_event_id",
            unique=True,
            sqlite_where=text("external_event_id IS NOT NULL"),
            postgresql_where=text("external_event_id IS NOT NULL"),
        ),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    source_id: Mapped[int] = mapped_column(
        ForeignKey("data_sources.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    external_event_id: Mapped[str | None] = mapped_column(
        String(MAX_EXTERNAL_EVENT_ID_LENGTH), nullable=True
    )
    event_type: Mapped[EventType] = mapped_column(
        SqlEnum(
            EventType,
            name="event_type",
            native_enum=False,
            create_constraint=True,
            validate_strings=True,
            values_callable=enum_values,
            length=32,
        ),
        nullable=False,
        index=True,
    )
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, index=True
    )

    source_ip: Mapped[str | None] = mapped_column(String(MAX_IP_ADDRESS_LENGTH), nullable=True)
    destination_ip: Mapped[str | None] = mapped_column(String(MAX_IP_ADDRESS_LENGTH), nullable=True)
    username: Mapped[str | None] = mapped_column(String(MAX_EVENT_USERNAME_LENGTH), nullable=True)
    host_name: Mapped[str | None] = mapped_column(String(MAX_HOST_NAME_LENGTH), nullable=True)
    process_name: Mapped[str | None] = mapped_column(String(MAX_PROCESS_NAME_LENGTH), nullable=True)
    severity_hint: Mapped[Severity | None] = mapped_column(
        SqlEnum(
            Severity,
            name="severity_hint",
            native_enum=False,
            create_constraint=True,
            validate_strings=True,
            values_callable=enum_values,
            length=16,
        ),
        nullable=True,
    )

    raw_payload_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    raw_payload_truncated: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=false()
    )
    normalized_payload_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    is_synthetic: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=false(), index=True
    )

    source: Mapped[DataSource] = relationship(back_populates="events")

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<SecurityEvent {self.id} {self.event_type} source={self.source_id}>"
