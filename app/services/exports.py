"""Export documents (`docs/06` §11, `docs/18` ADR-021, ADR-045).

An export is built in memory from a bounded query and returned as bytes, never
written to a temporary file: a sensitive file would outlive the request, and a
partially written one could be mistaken for a complete export. The row cap is
checked by the caller before any row is read, so a response is either complete
or refused with a 422.

CSV cells are written through :func:`csv_cell`, which neutralises the formula
prefixes in `docs/09` §4.1 by prepending an apostrophe. Numbers and booleans
are written as values, never as text, so the protection cannot corrupt an
ordinary numeric column; JSON output is not touched by it at all.
"""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum
from typing import Any

from app.core.errors import ValidationError
from app.domain.schemas import iso_utc

FORMAT_CSV = "csv"
FORMAT_JSON = "json"
EXPORT_FORMATS: tuple[str, ...] = (FORMAT_CSV, FORMAT_JSON)
DEFAULT_FORMAT = FORMAT_CSV

#: `docs/06` §11: a filter matching more rows than this is refused, never cut.
MAX_EXPORT_ROWS = 50_000

CSV_CONTENT_TYPE = "text/csv; charset=utf-8"
JSON_CONTENT_TYPE = "application/json; charset=utf-8"

#: Characters Excel, LibreOffice and Sheets treat as the start of a formula
#: (`docs/09` §4.1: `= + - @`, tab and carriage return).
DANGEROUS_PREFIXES: tuple[str, ...] = ("=", "+", "-", "@", "\t", "\r")

INCIDENT_COLUMNS: tuple[str, ...] = (
    "id",
    "incident_key",
    "title",
    "category",
    "severity",
    "status",
    "confidence",
    "summary",
    "first_seen_at",
    "last_seen_at",
    "created_at",
    "closed_at",
    "assigned_to",
)

EVENT_COLUMNS: tuple[str, ...] = (
    "id",
    "source_id",
    "external_event_id",
    "event_type",
    "occurred_at",
    "received_at",
    "host_name",
    "source_ip",
    "destination_ip",
    "username",
    "process_name",
    "severity_hint",
    "is_synthetic",
)

AUDIT_COLUMNS: tuple[str, ...] = (
    "id",
    "created_at",
    "actor_user_id",
    "actor_username",
    "action",
    "entity_type",
    "entity_id",
    "outcome",
    "request_id",
    "details",
)


@dataclass(frozen=True)
class ExportDocument:
    """A complete export body and the headers that deliver it."""

    body: bytes
    content_type: str
    filename: str
    row_count: int


def parse_format(value: str | None) -> str:
    """Return the validated export format; CSV when ``format`` is omitted."""
    selected = (value or DEFAULT_FORMAT).strip().lower()
    if selected not in EXPORT_FORMATS:
        allowed = ", ".join(EXPORT_FORMATS)
        raise ValidationError(details=[{"field": "format", "reason": f"must be one of: {allowed}"}])
    return selected


def csv_cell(value: Any) -> Any:
    """Return one CSV cell, neutralising a dangerous leading character.

    Text is returned as a string with ``'`` prepended when it starts with a
    formula prefix. ``int``/``float``/``bool``/``None`` are returned unchanged
    so numeric columns keep their value and blanks stay blank.
    """
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int | float):
        return value
    if isinstance(value, Mapping | list | tuple):
        text = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
    else:
        text = str(value)
    if text.startswith(DANGEROUS_PREFIXES):
        return f"'{text}"
    return text


def _csv_bytes(headers: Sequence[str], rows: Iterable[Mapping[str, Any]]) -> bytes:
    """Render a header row and one row per record as UTF-8 CSV."""
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer)
    writer.writerow(headers)
    for row in rows:
        writer.writerow([csv_cell(row.get(column)) for column in headers])
    return buffer.getvalue().encode("utf-8")


def _json_bytes(rows: Iterable[Mapping[str, Any]]) -> bytes:
    """Render the rows as a UTF-8 JSON array, keys in the documented order."""
    return json.dumps(list(rows), ensure_ascii=False, default=str).encode("utf-8")


def build_document(
    *,
    export_type: str,
    export_format: str,
    columns: Sequence[str],
    rows: Sequence[Mapping[str, Any]],
    now: datetime | None = None,
) -> ExportDocument:
    """Build a complete export document for ``rows``.

    ``export_type`` is a fixed identifier such as ``incidents``; it appears in
    the filename and is never taken from user input, so the attachment name
    cannot carry a path or a quote.
    """
    if export_format == FORMAT_JSON:
        body = _json_bytes(rows)
        content_type = JSON_CONTENT_TYPE
    else:
        body = _csv_bytes(columns, rows)
        content_type = CSV_CONTENT_TYPE
    stamp = (now or datetime.now(UTC)).astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")
    return ExportDocument(
        body=body,
        content_type=content_type,
        filename=f"airs-{export_type}-{stamp}.{export_format}",
        row_count=len(rows),
    )


def filter_summary(**filters: Any) -> dict[str, Any]:
    """Return the non-empty filters as audit-safe scalars.

    Only the values the caller passed as filters are summarised; no row data,
    no payload and no credential can reach this mapping.
    """
    summary: dict[str, Any] = {}
    for name, value in filters.items():
        if value is None:
            continue
        if isinstance(value, Enum):
            summary[name] = value.value
        elif isinstance(value, datetime):
            summary[name] = iso_utc(value)
        else:
            summary[name] = value
    return summary


__all__ = [
    "AUDIT_COLUMNS",
    "DANGEROUS_PREFIXES",
    "EVENT_COLUMNS",
    "EXPORT_FORMATS",
    "FORMAT_CSV",
    "FORMAT_JSON",
    "INCIDENT_COLUMNS",
    "MAX_EXPORT_ROWS",
    "ExportDocument",
    "build_document",
    "csv_cell",
    "filter_summary",
    "parse_format",
]
