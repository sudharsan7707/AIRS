"""User model (`docs/05` §2).

Fields and constraints match the documented ``users`` table: unique username
(≤64), Argon2id ``password_hash``, canonical ``user_role``, ``is_active``,
optional ``last_login_at``, and UTC timestamps.
"""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import Boolean, DateTime, Integer, String, true
from sqlalchemy import Enum as SqlEnum
from sqlalchemy.orm import Mapped, mapped_column

from app.core.security import hash_password, password_needs_rehash, verify_password
from app.domain.enums import UserRole, enum_values
from app.extensions import db

USERNAME_MAX_LENGTH = 64
PASSWORD_HASH_MAX_LENGTH = 255


def utcnow() -> datetime:
    """Return the current UTC time."""
    return datetime.now(UTC)


class User(db.Model):
    """An application account."""

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(
        String(USERNAME_MAX_LENGTH), unique=True, nullable=False, index=True
    )
    password_hash: Mapped[str] = mapped_column(String(PASSWORD_HASH_MAX_LENGTH), nullable=False)
    role: Mapped[UserRole] = mapped_column(
        SqlEnum(
            UserRole,
            name="user_role",
            native_enum=False,
            create_constraint=True,
            validate_strings=True,
            values_callable=enum_values,
            length=16,
        ),
        nullable=False,
        default=UserRole.VIEWER,
    )
    is_active: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=true()
    )
    # Embedded in the session cookie; a password change increments it so every
    # other browser session stops authenticating (`docs/18` ADR-033).
    session_epoch: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )

    @property
    def is_admin(self) -> bool:
        return self.role == UserRole.ADMIN

    def set_password(self, password: str) -> None:
        """Hash and store ``password`` (never the plaintext)."""
        self.password_hash = hash_password(password)

    def check_password(self, password: str) -> bool:
        """Return ``True`` when ``password`` matches the stored hash."""
        return verify_password(self.password_hash, password)

    def password_needs_rehash(self) -> bool:
        """Report whether the stored hash should be upgraded on next login."""
        return password_needs_rehash(self.password_hash)

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<User {self.username!r} role={self.role}>"
