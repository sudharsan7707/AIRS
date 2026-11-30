"""Authenticated, read-only Socket.IO namespace (`/realtime`).

Security model (`docs/09` §2.2, `docs/18` ADR-040):

* the handshake reuses the HTTP session validation (:func:`resolve_session_user`),
  including the absolute lifetime, the active-account check and
  ``users.session_epoch``;
* only the same origin may connect, and cross-origin CORS is disabled;
* connections are tracked per user and per signed session, at most five per
  user, and are dropped when the session is revoked or logged out;
* sessions are revalidated every 60 seconds by a background thread;
* the namespace is **read-only**: ``connect``, ``disconnect``, ``subscribe``
  and ``unsubscribe`` are the only handled events, and anything else is
  refused. Every mutation keeps using the REST API with CSRF protection.

Connection tracking is process-local by design: the documented deployment is a
single process (`docs/18` ADR-004, `docs/12` §1).
"""

from __future__ import annotations

import threading
from collections.abc import Iterable
from datetime import timedelta
from typing import Any
from urllib.parse import urlsplit

from flask import Flask, current_app, request, session
from flask_socketio import SocketIO, emit, join_room, leave_room
from socketio.exceptions import ConnectionRefusedError
from sqlalchemy.exc import SQLAlchemyError

from app.core.security import (
    SESSION_EPOCH_KEY,
    SESSION_ID_KEY,
    SESSION_ISSUED_KEY,
    permissions_for,
    resolve_session_user,
    session_timestamp_expired,
)
from app.extensions import db
from app.realtime import events as realtime_events
from app.realtime.events import NAMESPACE, TOPIC_PERMISSIONS, topic_room, user_room
from app.realtime.publisher import PUBLISHER_KEY, NullPublisher, SocketPublisher
from app.realtime.registry import Connection, ConnectionRegistry

SOCKET_KEY = "airs_socketio"
REGISTRY_KEY = "airs_connections"
MONITOR_KEY = "airs_realtime_monitor"
REVALIDATION_SECONDS = 60

#: Inbound HTTP body / frame cap for the Engine.IO layer. A subscribe payload
#: is a handful of topic names, so 64 KiB is already generous; the Engine.IO
#: default (100 MiB) would let one transport request allocate far more than
#: this application can ever use (`docs/09` §2.2, M1/M2 limits).
MAX_FRAME_BYTES = 64 * 1024
#: Reap an idle transport sooner than the Engine.IO defaults (25 s + 20 s).
#: The values are negotiated in the handshake, so a real client follows them.
PING_INTERVAL_SECONDS = 10
PING_TIMEOUT_SECONDS = 5
#: M2: namespace message budget per connection. One ``subscribe`` is normal;
#: this bounds a frame flood without touching the read-only contract.
MESSAGE_WINDOW_SECONDS = 10.0
MAX_MESSAGES_PER_WINDOW = 20
#: Events the namespace handles. Everything else is refused, never ignored
#: into a state change (there is no state-changing handler to reach).
READ_ONLY_EVENTS = frozenset({"connect", "disconnect", "subscribe", "unsubscribe"})

#: Machine-readable refusal codes carried by a CONNECT_ERROR packet. They name
#: the reason class only, so a client can stop retrying an invalid session
#: without learning whether an account exists (`docs/06` §13.1).
REFUSAL_ORIGIN = "REALTIME_ORIGIN_REFUSED"
REFUSAL_AUTH = "REALTIME_AUTH_REQUIRED"
REFUSAL_LIMIT = "REALTIME_CONNECTION_LIMIT"
REFUSAL_CODES = {
    "origin": REFUSAL_ORIGIN,
    "session": REFUSAL_AUTH,
    "connection_limit": REFUSAL_LIMIT,
}

#: Frame-level refusal code (`error` event, not a handshake refusal).
RATE_LIMITED_CODE = "REALTIME_RATE_LIMITED"


# --- helpers ----------------------------------------------------------------


def connection_registry(app: Flask | None = None) -> ConnectionRegistry:
    """Return the connection registry of ``app`` (creating it on first use)."""
    target = app or current_app
    registry = target.extensions.get(REGISTRY_KEY)
    if not isinstance(registry, ConnectionRegistry):
        registry = ConnectionRegistry()
        target.extensions[REGISTRY_KEY] = registry
    return registry


def _socket_server(app: Flask) -> SocketIO | None:
    server = app.extensions.get(SOCKET_KEY)
    return server if isinstance(server, SocketIO) else None


def _origin_allowed(origin: str | None, host: str) -> bool:
    """Whether ``origin`` is this application's own origin.

    A missing ``Origin`` is accepted for non-browser clients; a present but
    different origin is always refused. No wildcard origin is configured.
    """
    if not origin:
        return True
    parsed = urlsplit(origin)
    if parsed.scheme not in {"http", "https"}:
        return False
    return parsed.netloc.lower() == (host or "").lower()


def _topics_from(data: Any) -> list[str] | None:
    """Normalise a subscription payload into a list of topic names."""
    if isinstance(data, str):
        candidates: Iterable[Any] = [data]
    elif isinstance(data, dict):
        value = data.get("topics", data.get("topic"))
        if isinstance(value, str):
            candidates = [value]
        elif isinstance(value, list):
            candidates = value
        else:
            return None
    elif isinstance(data, list):
        candidates = data
    else:
        return None
    topics = [item for item in candidates if isinstance(item, str)]
    if not topics or len(topics) > len(TOPIC_PERMISSIONS):
        return None
    return list(dict.fromkeys(topics))


def _connection_state() -> dict[str, Any]:
    """Return the session fields a connection is tracked with."""
    return {
        "session_id": session.get(SESSION_ID_KEY),
        "session_epoch": int(session.get(SESSION_EPOCH_KEY, 0) or 0),
        "issued_at": session.get(SESSION_ISSUED_KEY),
    }


def _refuse_connection(reason: str) -> None:
    """Refuse a handshake with a code the client can act on."""
    raise ConnectionRefusedError(
        "The realtime connection was refused.",
        {"code": REFUSAL_CODES.get(reason, REFUSAL_AUTH)},
    )


def _message_allowed() -> bool:
    """Whether this connection may send another namespace message now (M2)."""
    return connection_registry().allow_message(
        request.sid, limit=MAX_MESSAGES_PER_WINDOW, window=MESSAGE_WINDOW_SECONDS
    )


def _rate_limited() -> dict[str, Any]:
    """Answer a frame flood without doing any further work for it."""
    emit(
        "error",
        {
            "code": RATE_LIMITED_CODE,
            "message": "Too many realtime messages; retry shortly.",
        },
    )
    current_app.logger.info(
        "realtime message throttled",
        extra={"action": "realtime.throttled"},
    )
    return {"ok": False, "error": "rate_limited"}


def _refuse(reason: str) -> dict[str, Any]:
    """Return a generic refusal body; never discloses account state."""
    emit(
        "error",
        {"code": "REALTIME_REFUSED", "message": "The realtime subscription was refused."},
    )
    current_app.logger.info(
        "realtime event refused",
        extra={"action": "realtime.refused", "reason": reason},
    )
    return {"ok": False, "error": "refused"}


# --- namespace handlers -----------------------------------------------------


def _register_handlers(app: Flask, server: SocketIO) -> None:
    """Attach the read-only namespace handlers to one SocketIO instance."""

    @server.on("connect", namespace=NAMESPACE)
    def handle_connect(auth: Any = None) -> Any:
        if not _origin_allowed(request.headers.get("Origin"), request.host):
            app.logger.warning(
                "realtime connection refused",
                extra={"action": "realtime.connect_refused", "reason": "origin"},
            )
            _refuse_connection("origin")

        user = resolve_session_user(session)
        if user is None:
            app.logger.info(
                "realtime connection refused",
                extra={"action": "realtime.connect_refused", "reason": "session"},
            )
            _refuse_connection("session")

        state = _connection_state()
        connection = Connection(
            sid=request.sid,
            user_id=user.id,
            session_id=state["session_id"],
            session_epoch=state["session_epoch"],
            issued_at=state["issued_at"],
        )
        registry = connection_registry(app)
        if not registry.register(connection):
            app.logger.warning(
                "realtime connection refused",
                extra={"action": "realtime.connect_refused", "reason": "connection_limit"},
            )
            _refuse_connection("connection_limit")
        return {"ok": True, "topics": sorted(TOPIC_PERMISSIONS)}

    @server.on("disconnect", namespace=NAMESPACE)
    def handle_disconnect(*_args: Any) -> None:
        connection_registry(app).unregister(request.sid)

    @server.on("subscribe", namespace=NAMESPACE)
    def handle_subscribe(data: Any = None) -> dict[str, Any]:
        # The budget is charged before any parsing or database work, so a
        # flood costs one counter check per frame (M2).
        if not _message_allowed():
            return _rate_limited()
        topics = _topics_from(data)
        if topics is None:
            return _refuse("invalid_subscription")

        user = resolve_session_user(session)
        if user is None:
            _refuse("session")
            server.server.disconnect(request.sid, namespace=NAMESPACE)
            return {"ok": False, "error": "unauthenticated"}

        connection = connection_registry(app).get(request.sid)
        if connection is None:
            return _refuse("unknown_connection")

        granted = permissions_for(user.role)
        accepted: list[str] = []
        refused: list[str] = []
        for topic in topics:
            if not realtime_events.is_known_topic(topic):
                refused.append(topic)
                continue
            capability = realtime_events.permission_for(topic)
            if capability is not None and capability not in granted:
                refused.append(topic)
                continue
            # Owner-only topics join the caller's private room; everything
            # else joins the topic room. A client-supplied user id is never
            # used as identity.
            room = user_room(user.id) if capability is None else topic_room(topic)
            join_room(room)
            connection.topics.add(topic)
            accepted.append(topic)

        if refused:
            _refuse("unauthorized_subscription")
        return {"ok": bool(accepted), "subscribed": accepted, "refused": refused}

    @server.on("unsubscribe", namespace=NAMESPACE)
    def handle_unsubscribe(data: Any = None) -> dict[str, Any]:
        if not _message_allowed():
            return _rate_limited()
        topics = _topics_from(data)
        if topics is None:
            return _refuse("invalid_subscription")
        connection = connection_registry(app).get(request.sid)
        user_id = connection.user_id if connection is not None else None
        accepted: list[str] = []
        for topic in topics:
            if not realtime_events.is_known_topic(topic):
                continue
            capability = realtime_events.permission_for(topic)
            room = user_room(user_id) if capability is None and user_id else topic_room(topic)
            leave_room(room)
            if connection is not None:
                connection.topics.discard(topic)
            accepted.append(topic)
        return {"ok": True, "unsubscribed": accepted}

    @server.on("*", namespace=NAMESPACE)
    def handle_unsupported(event: str, *_args: Any) -> dict[str, Any]:
        # The namespace is read-only: no client message can change state.
        if not _message_allowed():
            return _rate_limited()
        app.logger.info(
            "realtime event ignored",
            extra={"action": "realtime.event_ignored", "event": str(event)[:64]},
        )
        emit(
            "error",
            {
                "code": "REALTIME_READ_ONLY",
                "message": "The realtime namespace accepts no state-changing message.",
            },
        )
        return {"ok": False, "error": "read_only"}


# --- lifecycle --------------------------------------------------------------


def create_socket_server(app: Flask) -> SocketIO:
    """Build the Socket.IO server for ``app`` (threading mode, no CORS)."""
    # ``manage_session=False`` keeps Flask's own signed session: the handshake
    # cookie is read on every event and identity is validated from the database
    # rather than copied into a mutable socket session. Flask-SocketIO's
    # managed-session path is not compatible with Flask 3.1's request context.
    server = SocketIO(
        async_mode="threading",
        cors_allowed_origins=[],
        manage_session=False,
        logger=False,
        engineio_logger=False,
        # M1/M2 limits that Engine.IO enforces reliably in this architecture:
        # a bounded inbound frame and a short idle timeout for transports that
        # have not authenticated a namespace. Connection-count limits and
        # authentication before the transport exists are still open (see
        # `docs/09` §2.2 and `docs/12` §8).
        max_http_buffer_size=MAX_FRAME_BYTES,
        ping_interval=PING_INTERVAL_SECONDS,
        ping_timeout=PING_TIMEOUT_SECONDS,
    )
    server.init_app(app)
    _register_handlers(app, server)
    return server


def init_realtime(app: Flask) -> SocketIO | None:
    """Attach the publisher, registry and (when enabled) the socket server."""
    connection_registry(app)
    if not bool(app.config.get("REALTIME_ENABLED", False)):
        app.extensions[PUBLISHER_KEY] = NullPublisher()
        app.logger.info(
            "realtime disabled; polling is the only transport",
            extra={"action": "realtime.disabled"},
        )
        return None

    server = create_socket_server(app)
    app.extensions[SOCKET_KEY] = server
    app.extensions[PUBLISHER_KEY] = SocketPublisher(server)
    _start_monitor(app)
    app.logger.info(
        "realtime transport enabled",
        extra={"action": "realtime.enabled", "transport": "socket"},
    )
    return server


def _disconnect_sids(app: Flask, sids: Iterable[str]) -> list[str]:
    """Drop ``sids`` from the registry and close their server-side socket."""
    registry = connection_registry(app)
    server = _socket_server(app)
    removed: list[str] = []
    for sid in list(dict.fromkeys(sids)):
        if registry.unregister(sid) is None:
            continue
        removed.append(sid)
        if server is None:
            continue
        try:
            server.server.disconnect(sid, namespace=NAMESPACE)
        except Exception:  # pragma: no cover - the socket is already gone
            app.logger.warning(
                "realtime disconnect failed",
                extra={"action": "realtime.disconnect_failed"},
                exc_info=True,
            )
    return removed


def disconnect_session(session_id: str | None) -> list[str]:
    """Disconnect every socket of one signed session (logout)."""
    if not session_id:
        return []
    app = current_app._get_current_object()
    registry = connection_registry(app)
    return _disconnect_sids(app, [item.sid for item in registry.for_session(session_id)])


def disconnect_user(user_id: int) -> list[str]:
    """Disconnect every socket of one user (password change / revocation)."""
    app = current_app._get_current_object()
    registry = connection_registry(app)
    return _disconnect_sids(app, [item.sid for item in registry.for_user(user_id)])


def _still_valid(app: Flask, connection: Connection) -> bool:
    """Re-check one connection against the database and the session lifetime."""
    from app.models.user import User

    try:
        user = db.session.get(User, connection.user_id)
    except SQLAlchemyError:
        # Fail closed: a connection whose session cannot be re-derived from the
        # database is not proven valid, so it is dropped rather than kept alive
        # (a reconnecting client needs a working handshake anyway).
        db.session.rollback()
        app.logger.warning(
            "realtime revalidation failed closed",
            extra={"action": "realtime.revalidation_failed", "outcome": "disconnected"},
            exc_info=True,
        )
        return False
    if user is None or not user.is_active:
        return False
    if int(user.session_epoch or 0) != int(connection.session_epoch):
        return False
    lifetime = app.config.get("ABSOLUTE_SESSION_LIFETIME", timedelta(days=7))
    return not session_timestamp_expired(connection.issued_at, lifetime)


def revalidate_connections(app: Flask) -> list[str]:
    """Disconnect connections whose session is no longer valid."""
    stale: list[str] = []
    with app.app_context():
        for connection in connection_registry(app).all():
            if not _still_valid(app, connection):
                stale.append(connection.sid)
        removed = _disconnect_sids(app, stale)
        if removed:
            app.logger.info(
                "realtime sessions revalidated",
                extra={"action": "realtime.revalidated", "disconnected": len(removed)},
            )
        return removed


class RevalidationMonitor:
    """Daemon thread revalidating every live connection every 60 seconds."""

    def __init__(self, app: Flask, interval: int = REVALIDATION_SECONDS) -> None:
        self.app = app
        self.interval = interval
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, name="airs-realtime-monitor", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2)

    def _run(self) -> None:
        while not self._stop.wait(self.interval):
            try:
                revalidate_connections(self.app)
            except Exception:  # pragma: no cover - monitor is best-effort
                self.app.logger.warning(
                    "realtime revalidation failed",
                    extra={"action": "realtime.revalidation_failed"},
                    exc_info=True,
                )


def _start_monitor(app: Flask) -> RevalidationMonitor | None:
    """Start the 60-second revalidation thread outside tests."""
    if bool(app.config.get("TESTING", False)):
        return None
    monitor = RevalidationMonitor(app)
    monitor.start()
    app.extensions[MONITOR_KEY] = monitor
    return monitor


def realtime_status(app: Flask) -> dict[str, Any]:
    """Return the transport state for the diagnostic health report."""
    enabled = bool(app.config.get("REALTIME_ENABLED", False))
    server = _socket_server(app)
    if not enabled:
        return {
            "status": "disabled",
            "transport": "polling",
            "websockets_enabled": False,
            "detail": "AIRS_REALTIME_ENABLED is false; polling is the only transport",
        }
    return {
        "status": "ok" if server is not None else "error",
        "transport": "socket" if server is not None else "polling",
        "websockets_enabled": server is not None,
        "detail": (
            "the /realtime namespace accepts authenticated read-only subscriptions"
            if server is not None
            else "the realtime server is not attached"
        ),
    }


__all__ = [
    "MAX_FRAME_BYTES",
    "MAX_MESSAGES_PER_WINDOW",
    "MESSAGE_WINDOW_SECONDS",
    "PING_INTERVAL_SECONDS",
    "PING_TIMEOUT_SECONDS",
    "RATE_LIMITED_CODE",
    "READ_ONLY_EVENTS",
    "REFUSAL_AUTH",
    "REFUSAL_CODES",
    "REFUSAL_LIMIT",
    "REFUSAL_ORIGIN",
    "REVALIDATION_SECONDS",
    "RevalidationMonitor",
    "connection_registry",
    "create_socket_server",
    "disconnect_session",
    "disconnect_user",
    "init_realtime",
    "realtime_status",
    "revalidate_connections",
]
