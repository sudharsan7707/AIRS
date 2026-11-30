"""Canonical enumerations.

This module mirrors the table in `docs/18` ADR-010 exactly. Values are stored
as strings with a check constraint so the same schema works on SQLite and
PostgreSQL. Adding a value is a migration plus a documentation update, never
a silent string.
"""

from __future__ import annotations

from enum import StrEnum


class UserRole(StrEnum):
    ADMIN = "admin"
    ANALYST = "analyst"
    VIEWER = "viewer"


class DataSourceType(StrEnum):
    SIMULATOR = "simulator"
    FILE_LOG = "file_log"
    WINDOWS_EVENT_LOG = "windows_event_log"
    NETWORK_METADATA = "network_metadata"


class DataSourceStatus(StrEnum):
    ACTIVE = "active"
    PAUSED = "paused"
    ERROR = "error"
    UNAVAILABLE = "unavailable"
    DISABLED = "disabled"


class DataMode(StrEnum):
    DEMO = "demo"
    LIVE = "live"


class EventType(StrEnum):
    AUTHENTICATION_FAILURE = "authentication.failure"
    AUTHENTICATION_SUCCESS = "authentication.success"
    NETWORK_CONNECTION = "network.connection"
    NETWORK_FLOW_SUMMARY = "network.flow_summary"
    NETWORK_SCAN_PROBE = "network.scan_probe"
    PROCESS_START = "process.start"
    PROCESS_METADATA = "process.metadata"


class DetectionEventRole(StrEnum):
    PRIMARY = "primary"
    CORRELATED = "correlated"


class Severity(StrEnum):
    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class IncidentCategory(StrEnum):
    CREDENTIAL_ATTACK = "credential_attack"
    RECONNAISSANCE = "reconnaissance"
    SUSPICIOUS_PROCESS = "suspicious_process"
    UNUSUAL_NETWORK_ACTIVITY = "unusual_network_activity"
    POLICY_VIOLATION = "policy_violation"
    OTHER = "other"


class IncidentStatus(StrEnum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class PolicyDecision(StrEnum):
    NO_ACTION = "no_action"
    DRY_RUN = "dry_run"
    APPROVAL_REQUIRED = "approval_required"
    AUTOMATIC_SAFE = "automatic_safe"


class ResponseActionMode(StrEnum):
    DRY_RUN = "dry_run"
    APPROVAL = "approval"
    AUTOMATIC = "automatic"


class ResponseActionType(StrEnum):
    ALERT_CREATE = "alert.create"
    INCIDENT_MARK = "incident.mark"
    DENYLIST_ADD_IP = "denylist.add_ip"
    CONTAINMENT_SIMULATE = "containment.simulate"


class ResponseStatus(StrEnum):
    PROPOSED = "proposed"
    PENDING_APPROVAL = "pending_approval"
    APPROVED = "approved"
    REJECTED = "rejected"
    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"


class ResponseErrorCategory(StrEnum):
    VALIDATION_ERROR = "validation_error"
    AUTHORIZATION_ERROR = "authorization_error"
    TARGET_NOT_ALLOWED = "target_not_allowed"
    TIMEOUT = "timeout"
    ADAPTER_UNAVAILABLE = "adapter_unavailable"
    ADAPTER_ERROR = "adapter_error"
    POLICY_BLOCKED = "policy_blocked"
    KILLED = "killed"
    INTERNAL_ERROR = "internal_error"


class AuditOutcome(StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"
    DENIED = "denied"


class NotificationKind(StrEnum):
    INCIDENT_CREATED = "incident_created"
    INCIDENT_UPDATED = "incident_updated"
    RESPONSE_PENDING = "response_pending"
    RESPONSE_COMPLETED = "response_completed"
    SOURCE_STATUS = "source_status"
    SYSTEM = "system"


class ExportFormat(StrEnum):
    CSV = "csv"
    JSON = "json"


#: Severity values in ascending order (`docs/18` ADR-010).
SEVERITY_ORDER: tuple[Severity, ...] = (
    Severity.INFORMATIONAL,
    Severity.LOW,
    Severity.MEDIUM,
    Severity.HIGH,
    Severity.CRITICAL,
)


def enum_values(enum_class: type[StrEnum]) -> list[str]:
    """Return the stored string values for ``enum_class``.

    Used as SQLAlchemy's ``values_callable`` so the database stores the
    canonical value (``"admin"``) rather than the member name (``"ADMIN"``).
    """
    return [member.value for member in enum_class]
