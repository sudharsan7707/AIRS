"""Derived source health (`docs/06` §4.3, `docs/18` ADR-039).

Health is a *view* of a source, computed at read time from the stored
``status`` and ``last_seen_at``. It is never persisted: a read must not change
what an operator configured, and a source that stops reporting must not have
its stored status rewritten by a health check. ``last_seen_at`` is likewise
only read here — this module never invents activity.

The staleness threshold is a provisional code constant, not a setting, so
changing it is a reviewed code change rather than an administrator action.
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import Any, NamedTuple

from app.domain.enums import DataSourceStatus

#: `docs/06` §4.3: an `active` source silent for longer than this is `stale`.
STALE_THRESHOLD = timedelta(minutes=15)

#: Every derived state, in a stable order for aggregate counts.
HEALTH_STATES: tuple[str, ...] = (
    "healthy",
    "stale",
    "never_seen",
    "paused",
    "disabled",
    "error",
    "unavailable",
)

#: Stored statuses that map straight through; only `active` depends on time.
_PASS_THROUGH: dict[DataSourceStatus, str] = {
    DataSourceStatus.DISABLED: "disabled",
    DataSourceStatus.PAUSED: "paused",
    DataSourceStatus.ERROR: "error",
    DataSourceStatus.UNAVAILABLE: "unavailable",
}

#: Reasons that do not depend on a timestamp. Each is factual and short, and
#: none reveals configuration values, token material or event contents.
_FIXED_REASONS: dict[str, str] = {
    "disabled": "disabled by an administrator",
    "paused": "paused by an administrator",
    "error": "the source reported an error",
    "unavailable": "the adapter is not available",
    "never_seen": "no events received since the source was registered",
}


class Health(NamedTuple):
    """The derived health of one source and a short human-readable reason."""

    health: str
    health_reason: str


def utcnow() -> datetime:
    """Return the current UTC time; patchable in tests."""
    return datetime.now(UTC)


def _aware(value: datetime) -> datetime:
    """Return ``value`` as an aware UTC datetime (SQLite returns naive UTC)."""
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _duration(delta: timedelta) -> str:
    """Describe a positive duration with one unit, e.g. ``8 days``."""
    seconds = max(int(delta.total_seconds()), 0)
    for unit, size in (("day", 86_400), ("hour", 3_600), ("minute", 60)):
        if seconds >= size:
            count = seconds // size
            return f"{count} {unit}" if count == 1 else f"{count} {unit}s"
    return "1 second" if seconds == 1 else f"{seconds} seconds"


def describe(source: Any, *, now: datetime | None = None) -> Health:
    """Return the derived health of ``source`` without changing it.

    A stored status other than `active` passes through unchanged. For an
    `active` source, a missing timestamp means nothing has ever arrived, an age
    above :data:`STALE_THRESHOLD` means the source has gone quiet, and anything
    at or below the threshold means it is reporting. Exactly 15 minutes is
    therefore still `healthy`, matching the table in `docs/06` §4.3.
    """
    passed = _PASS_THROUGH.get(source.status)
    if passed is not None:
        return Health(passed, _FIXED_REASONS[passed])

    last_seen = source.last_seen_at
    if last_seen is None:
        return Health("never_seen", _FIXED_REASONS["never_seen"])

    age = _aware(now or utcnow()) - _aware(last_seen)
    if age > STALE_THRESHOLD:
        return Health("stale", f"no events received for {_duration(age)}")
    if age.total_seconds() < 1:
        # Covers a timestamp in the future from clock skew without inventing
        # an uptime claim.
        return Health("healthy", "last event received just now")
    return Health("healthy", f"last event received {_duration(age)} ago")


def counts(health_values: Iterable[str]) -> dict[str, int]:
    """Return every health state with its count, zero included (`docs/06` §4.3)."""
    tally = dict.fromkeys(HEALTH_STATES, 0)
    for value in health_values:
        if value in tally:
            tally[value] += 1
    return tally


__all__ = ["HEALTH_STATES", "STALE_THRESHOLD", "Health", "counts", "describe", "utcnow"]
