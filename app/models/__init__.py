"""ORM models.

Every model is imported here so Alembic autogenerate sees the complete
metadata. Tables are added as their milestones arrive: the Milestone 1
baseline creates ``users`` (`docs/05` §4), Milestone 3 adds ``data_sources``
and ``security_events``, Milestone 4 adds ``detection_rules``, ``detections``,
``detection_events``, ``incidents``, and ``incident_events``, and Milestone 5
adds ``response_policies``, ``response_actions``, ``audit_logs``,
``notifications``, and ``system_settings``.
"""

from __future__ import annotations

from app.models.audit import AuditLog
from app.models.detection import Detection, DetectionEvent, DetectionRule
from app.models.event import SecurityEvent
from app.models.incident import Incident, IncidentEvent
from app.models.notification import Notification
from app.models.policy import ResponsePolicy
from app.models.response import ResponseAction
from app.models.setting import SystemSetting
from app.models.source import DataSource
from app.models.user import User

__all__ = [
    "AuditLog",
    "DataSource",
    "Detection",
    "DetectionEvent",
    "DetectionRule",
    "Incident",
    "IncidentEvent",
    "Notification",
    "ResponseAction",
    "ResponsePolicy",
    "SecurityEvent",
    "SystemSetting",
    "User",
]
