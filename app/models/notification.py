"""In-app notification model (`docs/05` §2, `docs/18` ADR-022).

Notifications are server-created and per-user; there is no external channel in
the MVP. Content is bounded by the documented title/message limits and never
carries raw telemetry payloads.
"""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import DateTime, ForeignKey, Index, Integer, String, Text
from sqlalchemy import Enum as SqlEnum
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.limits import MAX_NOTIFICATION_TITLE_LENGTH
from app.domain.enums import NotificationKind, enum_values
from app.extensions import db


def utcnow() -> datetime:
    """Return the current UTC time."""
    return datetime.now(UTC)


class Notification(db.Model):
    """One notification for one user."""

    __tablename__ = "notifications"
    __table_args__ = (Index("ix_notifications_user_read", "user_id", "read_at"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    kind: Mapped[NotificationKind] = mapped_column(
        SqlEnum(
            NotificationKind,
            name="notification_kind",
            native_enum=False,
            create_constraint=True,
            validate_strings=True,
            values_callable=enum_values,
            length=24,
        ),
        nullable=False,
    )
    title: Mapped[str] = mapped_column(String(MAX_NOTIFICATION_TITLE_LENGTH), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    entity_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    entity_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    read_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, index=True
    )

    user = relationship("User")

    @property
    def is_read(self) -> bool:
        """Whether the user already marked this notification read."""
        return self.read_at is not None

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<Notification {self.id} user={self.user_id} {self.kind}>"


__all__ = ["Notification"]
