"""Realtime topics and the allowlisted frame payload (`docs/06` §13.1).

A frame carries identifiers and metadata only. Entity bodies, raw payloads,
sanitized attributes, host details, token material and other users'
notification content are never part of this contract, and the dataclass below
refuses a topic that is not one of the five approved ones.

`docs/09` §2.2 and `docs/18` ADR-040 fix the authorization model: each topic
maps to an existing capability, and ``notification.created`` is delivered only
to its owning user.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from app.domain.schemas import iso_utc

NAMESPACE = "/realtime"
CHANGE_EVENT = "change"

INCIDENT_CREATED = "incident.created"
INCIDENT_UPDATED = "incident.updated"
RESPONSE_UPDATED = "response.updated"
SOURCE_STATUS = "source.status"
NOTIFICATION_CREATED = "notification.created"

#: Approved topics, in a stable order (`docs/06` §13.1, ADR-023).
TOPICS: tuple[str, ...] = (
    INCIDENT_CREATED,
    INCIDENT_UPDATED,
    RESPONSE_UPDATED,
    SOURCE_STATUS,
    NOTIFICATION_CREATED,
)

#: Topic → capability required to subscribe. ``None`` means owner-only
#: delivery: the topic is delivered exclusively to the user named by the event.
TOPIC_PERMISSIONS: dict[str, str | None] = {
    INCIDENT_CREATED: "incidents.view",
    INCIDENT_UPDATED: "incidents.view",
    RESPONSE_UPDATED: "responses.view",
    SOURCE_STATUS: "sources.view",
    NOTIFICATION_CREATED: None,
}

#: The only fields a realtime frame may carry (allowlist, not a filter).
ALLOWED_PAYLOAD_FIELDS: tuple[str, ...] = (
    "topic",
    "entity_type",
    "entity_id",
    "severity",
    "status",
    "occurred_at",
)


def topic_room(topic: str) -> str:
    """Return the room name a topic is broadcast to."""
    return f"topic:{topic}"


def user_room(user_id: int) -> str:
    """Return the private room of one user (owner-only topics)."""
    return f"user:{user_id}"


@dataclass(frozen=True)
class ChangeEvent:
    """One minimal, allowlisted change notification."""

    topic: str
    entity_type: str
    entity_id: int
    occurred_at: datetime | None = None
    severity: str | None = None
    status: str | None = None
    #: Owners of an owner-only event (``notification.created``).
    user_ids: tuple[int, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        if self.topic not in TOPICS:
            raise ValueError(f"{self.topic!r} is not an approved realtime topic")

    def payload(self) -> dict[str, Any]:
        """Return the frame body: allowlisted keys only, empty values omitted."""
        body: dict[str, Any] = {
            "topic": self.topic,
            "entity_type": self.entity_type,
            "entity_id": self.entity_id,
            "severity": self.severity,
            "status": self.status,
            "occurred_at": iso_utc(self.occurred_at),
        }
        return {
            key: value
            for key, value in body.items()
            if key in ALLOWED_PAYLOAD_FIELDS and value is not None
        }


def permission_for(topic: str) -> str | None:
    """Return the capability a topic needs, or ``None`` for owner-only topics."""
    return TOPIC_PERMISSIONS.get(topic)


def is_known_topic(topic: str) -> bool:
    """Whether ``topic`` is one of the approved topics."""
    return topic in TOPIC_PERMISSIONS


__all__ = [
    "ALLOWED_PAYLOAD_FIELDS",
    "CHANGE_EVENT",
    "INCIDENT_CREATED",
    "INCIDENT_UPDATED",
    "NAMESPACE",
    "NOTIFICATION_CREATED",
    "RESPONSE_UPDATED",
    "SOURCE_STATUS",
    "TOPICS",
    "TOPIC_PERMISSIONS",
    "ChangeEvent",
    "is_known_topic",
    "permission_for",
    "topic_room",
    "user_room",
]
