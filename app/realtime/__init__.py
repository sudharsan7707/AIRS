"""Realtime transport package (`docs/17`, `docs/18` ADR-023/ADR-040).

Services import :func:`app.realtime.publisher.publish` and never Socket.IO.
The publisher is a ``NullPublisher`` unless ``AIRS_REALTIME_ENABLED=true``, in
which case the ``/realtime`` namespace serves authenticated, read-only
subscriptions alongside the always-available polling fallback.
"""

from __future__ import annotations

from app.realtime.events import ChangeEvent
from app.realtime.publisher import NullPublisher, SocketPublisher, publish

__all__ = ["ChangeEvent", "NullPublisher", "SocketPublisher", "publish"]
