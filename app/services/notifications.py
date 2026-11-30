"""In-app notifications (`docs/18` ADR-022).

Notifications are created server-side, are per-user, and are bounded in size.
They never include raw telemetry payloads. There is no email, SMS, or webhook
channel in the MVP, and none is implied by the UI.
"""

from __future__ import annotations

from collections.abc import Iterable

from sqlalchemy import func, select

from app.core.limits import (
    MAX_NOTIFICATION_MESSAGE_LENGTH,
    MAX_NOTIFICATION_TITLE_LENGTH,
)
from app.domain.enums import NotificationKind, UserRole
from app.extensions import db
from app.models.notification import Notification
from app.models.user import User
from app.realtime import events as realtime_events
from app.realtime.publisher import publish


def _clean(text: str, limit: int) -> str:
    return " ".join(str(text).split())[:limit]


def notify(
    user_ids: Iterable[int],
    *,
    kind: NotificationKind,
    title: str,
    message: str,
    entity_type: str | None = None,
    entity_id: int | None = None,
) -> list[Notification]:
    """Create one notification per user id; duplicates are ignored."""
    created: list[Notification] = []
    for user_id in dict.fromkeys(user_ids):
        if user_id is None:
            continue
        row = Notification(
            user_id=user_id,
            kind=kind,
            title=_clean(title, MAX_NOTIFICATION_TITLE_LENGTH),
            message=_clean(message, MAX_NOTIFICATION_MESSAGE_LENGTH),
            entity_type=entity_type,
            entity_id=entity_id,
        )
        db.session.add(row)
        created.append(row)
    if created:
        db.session.flush()
        for row in created:
            # Owner-only: `notification.created` is delivered to that user's
            # private room, never broadcast to every connected client.
            publish(
                realtime_events.NOTIFICATION_CREATED,
                entity_type="notification",
                entity_id=row.id,
                occurred_at=row.created_at,
                user_ids=(row.user_id,),
            )
    return created


def active_user_ids(*, roles: Iterable[UserRole] | None = None) -> list[int]:
    """Return ids of active users, optionally restricted to ``roles``."""
    statement = select(User.id).where(User.is_active.is_(True))
    if roles is not None:
        statement = statement.where(User.role.in_(tuple(roles)))
    return list(db.session.execute(statement).scalars())


def notify_admins(**kwargs) -> list[Notification]:
    """Send a notification to every active administrator."""
    return notify(active_user_ids(roles=[UserRole.ADMIN]), **kwargs)


def list_for_user(
    user_id: int, *, unread_only: bool = False, limit: int = 20
) -> list[Notification]:
    """Return a user's newest notifications."""
    statement = select(Notification).where(Notification.user_id == user_id)
    if unread_only:
        statement = statement.where(Notification.read_at.is_(None))
    statement = statement.order_by(Notification.created_at.desc(), Notification.id.desc())
    return list(db.session.execute(statement.limit(limit)).scalars())


def unread_count(user_id: int) -> int:
    """Return how many unread notifications the user has."""
    return int(
        db.session.execute(
            select(func.count(Notification.id)).where(
                Notification.user_id == user_id,
                Notification.read_at.is_(None),
            )
        ).scalar_one()
    )


def mark_read(notification_id: int, user_id: int) -> Notification | None:
    """Mark one of ``user_id``'s notifications read.

    Another user's id is reported as missing by the caller (404, not 403) so
    the endpoint cannot be used to probe notification existence.
    """
    row = db.session.get(Notification, notification_id)
    if row is None or row.user_id != user_id:
        return None
    if row.read_at is None:
        from datetime import UTC, datetime

        row.read_at = datetime.now(UTC)
        db.session.flush()
    return row


def mark_all_read(user_id: int) -> int:
    """Mark every unread notification of ``user_id`` read; return the count."""
    rows = list(
        db.session.execute(
            select(Notification).where(
                Notification.user_id == user_id, Notification.read_at.is_(None)
            )
        ).scalars()
    )
    from datetime import UTC, datetime

    moment = datetime.now(UTC)
    for row in rows:
        row.read_at = moment
    if rows:
        db.session.flush()
    return len(rows)


def serialise(row: Notification) -> dict[str, object]:
    """Return one notification for the API."""
    from app.domain.schemas import iso_utc

    return {
        "id": row.id,
        "kind": row.kind.value,
        "title": row.title,
        "message": row.message,
        "entity_type": row.entity_type,
        "entity_id": row.entity_id,
        "read_at": iso_utc(row.read_at),
        "created_at": iso_utc(row.created_at),
    }


__all__ = [
    "active_user_ids",
    "list_for_user",
    "mark_all_read",
    "mark_read",
    "notify",
    "notify_admins",
    "serialise",
    "unread_count",
]
