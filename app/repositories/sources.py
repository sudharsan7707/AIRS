"""Persistence for data sources (`docs/05` §2, `docs/17` repositories)."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import func, select

from app.extensions import db
from app.models.event import SecurityEvent
from app.models.source import DataSource


def get_source(source_id: int) -> DataSource | None:
    """Return the source with ``source_id``, or ``None``."""
    return db.session.get(DataSource, source_id)


def get_source_by_name(name: str) -> DataSource | None:
    """Return the source named ``name``, or ``None``."""
    return db.session.execute(
        select(DataSource).where(DataSource.name == name)
    ).scalar_one_or_none()


def get_source_by_token_hash(token_hash: str) -> DataSource | None:
    """Resolve a collector token hash to its source."""
    return db.session.execute(
        select(DataSource).where(DataSource.token_hash == token_hash)
    ).scalar_one_or_none()


def list_sources() -> list[DataSource]:
    """Return every source ordered by name."""
    return list(db.session.execute(select(DataSource).order_by(DataSource.name)).scalars())


def event_counts_by_source() -> dict[int, int]:
    """Return ``{source_id: event_count}`` in one aggregate query."""
    rows = db.session.execute(
        select(SecurityEvent.source_id, func.count(SecurityEvent.id)).group_by(
            SecurityEvent.source_id
        )
    ).all()
    return {source_id: count for source_id, count in rows}


def create_source(
    *,
    name: str,
    source_type: Any,
    mode: Any,
    status: Any,
    created_by: int | None,
) -> DataSource:
    """Insert and flush a source so the caller gets its id."""
    source = DataSource(
        name=name,
        source_type=source_type,
        mode=mode,
        status=status,
        configuration_json={},
        created_by=created_by,
    )
    db.session.add(source)
    db.session.flush()
    return source


def apply_token(
    source: DataSource,
    *,
    token_hash: str,
    token_prefix: str,
    issued_at: datetime,
) -> None:
    """Attach a freshly issued credential and clear revocation state."""
    source.token_hash = token_hash
    source.token_prefix = token_prefix
    source.token_created_at = issued_at
    source.token_last_used_at = None
    source.token_revoked_at = None


def revoke_token(source: DataSource, *, revoked_at: datetime) -> None:
    """Drop the stored hash and record revocation (`docs/06` §6)."""
    source.token_hash = None
    source.token_revoked_at = revoked_at
    source.token_last_used_at = None
