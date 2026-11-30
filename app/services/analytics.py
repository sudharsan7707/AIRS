"""Read-only analytics aggregations (`docs/06` §4.2, §4.4, `docs/18` ADR-037).

Every value here is an aggregate over persisted rows and is scoped to the
requested range. There is no write path, no new table and no cached counter: a
number that cannot be computed from stored timestamps is not reported at all
(no rate, no duration, no time-to-acknowledge — `docs/13` §5).

Time series are bucketed in Python from a single streamed timestamp column per
series rather than with a dialect-specific SQL date function. That keeps the
code portable between SQLite and PostgreSQL without changing the contract, at
the cost of scanning one indexed column for the window; see the note in
``_tally`` and the Stage 1 report.
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime, timedelta

from app.core.errors import ValidationError
from app.domain.enums import Severity
from app.domain.schemas import BUCKET_OPTIONS, MAX_TREND_POINTS, iso_utc
from app.repositories import detections as detections_repository
from app.repositories import events as events_repository
from app.repositories import incidents as incidents_repository
from app.services import responses as responses_service

#: Bucket used when an ``incident_key`` cannot be attributed to a rule.
UNKNOWN_RULE_KEY = "unknown"

DEFAULT_RULE_LIMIT = 10
MAX_RULE_LIMIT = 20


def utcnow() -> datetime:
    """Return the current UTC time."""
    return datetime.now(UTC)


def _aware(value: datetime) -> datetime:
    """Return ``value`` as an aware UTC datetime (SQLite stores naive UTC)."""
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _bucket_start(since: datetime, bucket: timedelta) -> datetime:
    """Floor ``since`` to a UTC bucket boundary so buckets are exact.

    Hour buckets align to the hour and day buckets to midnight UTC. A partial
    first bucket can therefore begin before ``since``; its counts still only
    include rows inside the range.
    """
    moment = _aware(since)
    if bucket >= timedelta(days=1):
        return moment.replace(hour=0, minute=0, second=0, microsecond=0)
    return moment.replace(minute=0, second=0, microsecond=0)


def _bucket_count(start: datetime, moment: datetime, bucket: timedelta) -> int:
    seconds = int(bucket.total_seconds())
    return int((moment - start).total_seconds() // seconds) + 1


def _tally(
    times: Iterable[datetime],
    start: datetime,
    bucket: timedelta,
    count: int,
) -> list[int]:
    """Count ``times`` into ``count`` buckets starting at ``start``.

    The input is an iterator over one column streamed in batches, so memory use
    is bounded by the batch size rather than the number of rows.
    """
    seconds = int(bucket.total_seconds())
    tallies = [0] * count
    for value in times:
        index = int((_aware(value) - start).total_seconds() // seconds)
        if 0 <= index < count:
            tallies[index] += 1
    return tallies


def _rule_key(incident_key: str | None) -> str:
    """Derive the rule key from an ``incident_key`` (`docs/06` §4.4.2).

    ``incidents.incident_key`` is ``"{rule_key}:{digest}"``. A missing, empty or
    malformed key is attributed to ``unknown`` instead of raising: historical
    rows must never break a report.
    """
    if not isinstance(incident_key, str):
        return UNKNOWN_RULE_KEY
    prefix = incident_key.split(":", 1)[0].strip()
    return prefix or UNKNOWN_RULE_KEY


# --- rule frequency ---------------------------------------------------------


def rule_frequency(
    range_key: str,
    since: datetime,
    *,
    severity: Severity | None = None,
    limit: int | None = None,
) -> dict[str, object]:
    """Detection counts per rule for the selected range (`docs/06` §4.4.1).

    Counts detections only — raw events are not a detection and are never
    counted here. Rules with no detections in range are omitted; a rule that is
    currently disabled still appears if it has historical detections.
    """
    selected_limit = DEFAULT_RULE_LIMIT if limit is None else limit
    if not 1 <= selected_limit <= MAX_RULE_LIMIT:
        raise ValidationError(
            details=[
                {
                    "field": "limit",
                    "reason": f"must be between 1 and {MAX_RULE_LIMIT}",
                }
            ]
        )

    rows = detections_repository.rule_frequency_rows(since, severity=severity, limit=selected_limit)
    return {
        "range": range_key,
        "since": iso_utc(since),
        "total": detections_repository.count_since(since, severity=severity),
        "results": [
            {
                "rule_id": rule_id,
                "rule_key": rule_key,
                "name": name,
                "rule_version": rule_version,
                "count": count,
            }
            for rule_id, rule_key, name, rule_version, count in rows
        ],
    }


# --- false positives --------------------------------------------------------


def false_positives(
    range_key: str,
    since: datetime,
    *,
    bucket: timedelta = BUCKET_OPTIONS["day"],
    now: datetime | None = None,
) -> dict[str, object]:
    """False-positive incidents closed in range (`docs/07` §6, ADR-038).

    An incident counts once when ``status = false_positive`` and its
    ``closed_at`` falls inside the range. ``resolved`` incidents, closures
    outside the range, and closure reasons are excluded by construction; the
    per-rule breakdown is derived from ``incident_key`` and is context only,
    not a rule-quality measure.
    """
    moment = now or utcnow()
    start = _bucket_start(since, bucket)
    bucket_total = _bucket_count(start, moment, bucket)
    tallies = [0] * bucket_total
    per_rule: dict[str, int] = {}

    rows = incidents_repository.false_positive_closures(since, moment)
    seconds = int(bucket.total_seconds())
    for incident_key, closed_at in rows:
        index = int((_aware(closed_at) - start).total_seconds() // seconds)
        if 0 <= index < bucket_total:
            tallies[index] += 1
        key = _rule_key(incident_key)
        per_rule[key] = per_rule.get(key, 0) + 1

    return {
        "range": range_key,
        "since": iso_utc(since),
        "total": len(rows),
        "by_bucket": [
            {"bucket_start": iso_utc(start + bucket * index), "count": count}
            for index, count in enumerate(tallies)
        ],
        "by_rule": [
            {"rule_key": key, "count": count}
            for key, count in sorted(per_rule.items(), key=lambda item: (-item[1], item[0]))
        ],
    }


# --- response outcomes ------------------------------------------------------


def response_outcomes(range_key: str, since: datetime) -> dict[str, object]:
    """Response actions created in range by status and type (`docs/06` §4.4.3).

    Counts only: no success rate, no duration and no time-to-acknowledge,
    because no acknowledgement timestamp is stored (`docs/13` §5).
    """
    return {
        "range": range_key,
        "since": iso_utc(since),
        "total": responses_service.count_created_since(since),
        "by_status": responses_service.counts_by_status_since(since),
        "by_action_type": responses_service.counts_by_action_type_since(since),
    }


# --- dashboard trends -------------------------------------------------------


def trend(
    range_key: str,
    bucket_key: str,
    since: datetime,
    *,
    now: datetime | None = None,
) -> dict[str, object]:
    """Events and incidents per bucket (`docs/06` §4.2).

    Events are counted by ``occurred_at`` and incidents by ``first_seen_at``:
    both series answer "when did this happen", so a single bucket boundary
    means the same thing on both charts. Buckets are UTC-aligned and returned in
    ascending order, including buckets with zero rows, so the series is
    continuous rather than silently compressed.

    A combination that would exceed :data:`MAX_TREND_POINTS` (for example
    ``range=30d&bucket=hour``) is refused with a 422 instead of returning a
    truncated series.
    """
    bucket = BUCKET_OPTIONS[bucket_key]
    moment = now or utcnow()
    start = _bucket_start(since, bucket)
    bucket_total = _bucket_count(start, moment, bucket)
    if bucket_total > MAX_TREND_POINTS:
        raise ValidationError(
            details=[
                {
                    "field": "bucket",
                    "reason": (
                        f"produces {bucket_total} points; the maximum is "
                        f"{MAX_TREND_POINTS}. Use a larger bucket or a shorter range."
                    ),
                }
            ]
        )

    events = _tally(events_repository.occurred_times(start, moment), start, bucket, bucket_total)
    incidents = _tally(
        incidents_repository.first_seen_times(start, moment), start, bucket, bucket_total
    )
    return {
        "range": range_key,
        "bucket": bucket_key,
        "points": [
            {
                "bucket_start": iso_utc(start + bucket * index),
                "events": events[index],
                "incidents": incidents[index],
            }
            for index in range(bucket_total)
        ],
    }


__all__ = [
    "DEFAULT_RULE_LIMIT",
    "MAX_RULE_LIMIT",
    "UNKNOWN_RULE_KEY",
    "false_positives",
    "response_outcomes",
    "rule_frequency",
    "trend",
]
