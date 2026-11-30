"""Data source model (`docs/05` §2, `docs/18` ADR-016).

A source is a collector identity. It may hold exactly one credential: the
plaintext token is shown once at creation or rotation and only its HMAC-SHA256
hash is stored, together with a short display prefix and lifecycle timestamps.
Sources are never deleted — they are disabled — so event history keeps its
provenance.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import JSON, DateTime, ForeignKey, String
from sqlalchemy import Enum as SqlEnum
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.limits import MAX_SOURCE_NAME_LENGTH, MAX_SOURCE_TOKEN_PREFIX_LENGTH
from app.domain.enums import DataMode, DataSourceStatus, DataSourceType, enum_values
from app.extensions import db

if TYPE_CHECKING:  # pragma: no cover - typing only
    from app.models.event import SecurityEvent

TOKEN_HASH_LENGTH = 64


def utcnow() -> datetime:
    """Return the current UTC time."""
    return datetime.now(UTC)


class DataSource(db.Model):
    """A registered telemetry source and its collector credential."""

    __tablename__ = "data_sources"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(
        String(MAX_SOURCE_NAME_LENGTH), unique=True, nullable=False, index=True
    )
    source_type: Mapped[DataSourceType] = mapped_column(
        SqlEnum(
            DataSourceType,
            name="data_source_type",
            native_enum=False,
            create_constraint=True,
            validate_strings=True,
            values_callable=enum_values,
            length=24,
        ),
        nullable=False,
    )
    status: Mapped[DataSourceStatus] = mapped_column(
        SqlEnum(
            DataSourceStatus,
            name="data_source_status",
            native_enum=False,
            create_constraint=True,
            validate_strings=True,
            values_callable=enum_values,
            length=16,
        ),
        nullable=False,
        default=DataSourceStatus.ACTIVE,
        server_default=DataSourceStatus.ACTIVE.value,
    )
    mode: Mapped[DataMode] = mapped_column(
        SqlEnum(
            DataMode,
            name="data_mode",
            native_enum=False,
            create_constraint=True,
            validate_strings=True,
            values_callable=enum_values,
            length=8,
        ),
        nullable=False,
        default=DataMode.DEMO,
    )
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    configuration_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)

    token_hash: Mapped[str | None] = mapped_column(String(TOKEN_HASH_LENGTH), nullable=True)
    token_prefix: Mapped[str | None] = mapped_column(
        String(MAX_SOURCE_TOKEN_PREFIX_LENGTH), nullable=True
    )
    token_created_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    token_last_used_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    token_revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    created_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )

    events: Mapped[list[SecurityEvent]] = relationship(
        back_populates="source", passive_deletes=True
    )

    @property
    def has_token(self) -> bool:
        """Whether an unrevoked collector credential is configured."""
        return self.token_hash is not None and self.token_revoked_at is None

    @property
    def is_accepting_events(self) -> bool:
        """Only an ``active`` source accepts ingestion (`docs/06` §5.3)."""
        return self.status == DataSourceStatus.ACTIVE

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<DataSource {self.name!r} status={self.status}>"
