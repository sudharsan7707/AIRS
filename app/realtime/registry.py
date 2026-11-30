"""In-process tracking of authenticated realtime connections.

The deployment is a single process (`docs/18` ADR-004), so a process-local
registry is the documented model: no shared store, no broker, no second
process. Connections are keyed by Socket.IO session id and grouped by the
signed-session identifier so logout can drop exactly that browser's sockets.

A user may hold at most five active connections (`docs/09` §2.2); a sixth is
refused rather than silently evicting a working tab.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field

MAX_CONNECTIONS_PER_USER = 5


@dataclass
class Connection:
    """One authenticated Socket.IO connection."""

    sid: str
    user_id: int
    session_id: str | None
    session_epoch: int
    issued_at: float | None
    topics: set[str] = field(default_factory=set)
    #: Bounded message budget (M2): frames seen in the current window.
    message_count: int = 0
    window_started: float = 0.0


class ConnectionRegistry:
    """Thread-safe registry of live connections for one application."""

    def __init__(self, max_per_user: int = MAX_CONNECTIONS_PER_USER) -> None:
        self.max_per_user = max_per_user
        self._lock = threading.RLock()
        self._connections: dict[str, Connection] = {}

    def register(self, connection: Connection) -> bool:
        """Add ``connection``; return ``False`` when the per-user cap is reached."""
        with self._lock:
            if self.count_for_user(connection.user_id) >= self.max_per_user:
                return False
            self._connections[connection.sid] = connection
            return True

    def unregister(self, sid: str) -> Connection | None:
        """Remove and return the connection for ``sid``."""
        with self._lock:
            return self._connections.pop(sid, None)

    def get(self, sid: str) -> Connection | None:
        """Return the connection for ``sid``, if any."""
        with self._lock:
            return self._connections.get(sid)

    def all(self) -> list[Connection]:
        """Return a snapshot of every connection."""
        with self._lock:
            return list(self._connections.values())

    def count_for_user(self, user_id: int) -> int:
        """Return how many connections ``user_id`` currently holds."""
        with self._lock:
            return sum(1 for item in self._connections.values() if item.user_id == user_id)

    def for_session(self, session_id: str) -> list[Connection]:
        """Return the connections belonging to one signed session."""
        with self._lock:
            return [item for item in self._connections.values() if item.session_id == session_id]

    def for_user(self, user_id: int) -> list[Connection]:
        """Return every connection of one user."""
        with self._lock:
            return [item for item in self._connections.values() if item.user_id == user_id]

    def allow_message(
        self, sid: str, *, limit: int, window: float, now: float | None = None
    ) -> bool:
        """Count one namespace message for ``sid``; ``False`` when over budget.

        A fixed window bounds what one connection can ask the namespace to do
        (M2): legitimate clients send one ``subscribe`` per page load, so a
        small budget never interrupts them, while a frame flood is refused.
        The counter lives on the connection and disappears with it.
        """
        with self._lock:
            connection = self._connections.get(sid)
            if connection is None:
                return False
            current = time.monotonic() if now is None else now
            if current - connection.window_started >= window:
                connection.window_started = current
                connection.message_count = 0
            connection.message_count += 1
            return connection.message_count <= limit

    def clear(self) -> None:
        """Drop every tracked connection (tests and shutdown)."""
        with self._lock:
            self._connections.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._connections)


__all__ = ["MAX_CONNECTIONS_PER_USER", "Connection", "ConnectionRegistry"]
