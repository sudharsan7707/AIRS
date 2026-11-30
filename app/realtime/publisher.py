"""Realtime publisher with an after-commit guarantee (`docs/02` §7, ADR-023).

Services call :func:`publish` and never import Socket.IO. Two implementations
exist:

* :class:`NullPublisher` — the default when ``AIRS_REALTIME_ENABLED=false``; it
  does nothing at all, so no transport work happens in that mode;
* :class:`SocketPublisher` — queues the event on the current SQLAlchemy session
  and emits it only from the session's ``after_commit`` hook.

The transaction rule is the important part: an event is **never** emitted from
inside the business transaction. A rolled-back transaction discards its queued
events, so no frame can describe a change that never became durable. Emission
failures are logged and swallowed after the commit, because a committed
business operation must not be reported as failed when only the notification
channel is unavailable.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from flask import current_app, has_app_context
from sqlalchemy import event
from sqlalchemy.orm import Session

from app.realtime import events as realtime_events
from app.realtime.events import ChangeEvent

PUBLISHER_KEY = "airs_publisher"
PENDING_KEY = "airs_pending_events"
LOGGER_ACTION = "realtime.emit_failed"


class NullPublisher:
    """The disabled transport: emits nothing and records nothing."""

    enabled = False

    def publish(self, change: ChangeEvent) -> None:
        """Discard the change. No transport is configured."""

    def emit(self, change: ChangeEvent) -> None:
        """Discard the change. No transport is configured."""


class SocketPublisher:
    """Queue on the ORM session, emit only after that session commits."""

    enabled = True

    def __init__(self, socketio: Any) -> None:
        self._socketio = socketio

    def publish(self, change: ChangeEvent) -> None:
        """Queue ``change`` on the current session; it is not emitted yet."""
        session = _current_session()
        if session is None:
            # Without a session there is no commit to wait for, so the safe
            # answer is to publish nothing rather than emit early.
            return
        session.info.setdefault(PENDING_KEY, []).append(change)

    def emit(self, change: ChangeEvent) -> None:
        """Broadcast one already-committed change to its permitted rooms."""
        payload = change.payload()
        if change.topic == realtime_events.NOTIFICATION_CREATED:
            for user_id in change.user_ids:
                self._socketio.emit(
                    realtime_events.CHANGE_EVENT,
                    payload,
                    to=realtime_events.user_room(user_id),
                    namespace=realtime_events.NAMESPACE,
                )
            return
        self._socketio.emit(
            realtime_events.CHANGE_EVENT,
            payload,
            to=realtime_events.topic_room(change.topic),
            namespace=realtime_events.NAMESPACE,
        )


def _current_session() -> Session | None:
    """Return the active SQLAlchemy session, or ``None`` outside an app context."""
    if not has_app_context():
        return None
    try:
        from app.extensions import db

        return db.session()
    except Exception:  # pragma: no cover - defensive; no session configured
        return None


def get_publisher() -> NullPublisher | SocketPublisher:
    """Return the publisher attached to the current application."""
    if not has_app_context():
        return NullPublisher()
    publisher = current_app.extensions.get(PUBLISHER_KEY)
    if isinstance(publisher, SocketPublisher | NullPublisher):
        return publisher
    return NullPublisher()


def publish(
    topic: str,
    *,
    entity_type: str,
    entity_id: int | None,
    occurred_at: datetime | None = None,
    severity: str | None = None,
    status: str | None = None,
    user_ids: tuple[int, ...] = (),
) -> ChangeEvent | None:
    """Publish one minimal change reference through the configured transport.

    Publishing never raises into the caller: a realtime problem must not change
    the outcome of the business operation it describes.
    """
    if entity_id is None:
        return None
    try:
        change = ChangeEvent(
            topic=topic,
            entity_type=entity_type,
            entity_id=int(entity_id),
            occurred_at=occurred_at,
            severity=severity,
            status=status,
            user_ids=tuple(user_ids),
        )
        get_publisher().publish(change)
        return change
    except Exception:  # pragma: no cover - defensive
        if has_app_context():
            current_app.logger.warning(
                "realtime publish failed", extra={"action": LOGGER_ACTION}, exc_info=True
            )
        return None


@event.listens_for(Session, "after_commit")
def _flush_after_commit(session: Session) -> None:
    """Emit queued changes after a successful commit, never before it."""
    pending = session.info.pop(PENDING_KEY, None)
    if not pending:
        return
    _emit_all(pending)


@event.listens_for(Session, "after_rollback")
def _clear_after_rollback(session: Session) -> None:
    """Drop queued changes when the transaction rolls back."""
    session.info.pop(PENDING_KEY, None)


@event.listens_for(Session, "after_soft_rollback")
def _clear_after_soft_rollback(session: Session, previous_transaction: Any) -> None:
    """Drop queued changes when a nested transaction is rolled back."""
    session.info.pop(PENDING_KEY, None)


def _emit_all(pending: list[ChangeEvent]) -> None:
    """Emit each committed change; failures are logged, never re-raised."""
    try:
        publisher = get_publisher()
    except Exception:  # pragma: no cover - defensive
        return
    for change in pending:
        try:
            publisher.emit(change)
        except Exception:
            if has_app_context():
                current_app.logger.warning(
                    "realtime emit failed",
                    extra={"action": LOGGER_ACTION, "topic": change.topic},
                    exc_info=True,
                )


def pending_changes() -> list[ChangeEvent]:
    """Return the changes queued on the current session (tests and diagnostics)."""
    session = _current_session()
    if session is None:
        return []
    return list(session.info.get(PENDING_KEY, ()))


__all__ = [
    "PENDING_KEY",
    "PUBLISHER_KEY",
    "NullPublisher",
    "SocketPublisher",
    "get_publisher",
    "pending_changes",
    "publish",
]
