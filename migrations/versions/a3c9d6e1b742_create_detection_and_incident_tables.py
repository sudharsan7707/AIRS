"""create detection and incident tables

Revision ID: a3c9d6e1b742
Revises: 7e62f882ff09
Create Date: 2026-11-14 21:05:00.000000

Creates the five Milestone 4 tables from `docs/05` §2 and seeds the four
built-in detection rules required by `docs/05` §4, so a fresh database is
immediately usable. Seeded thresholds are documented prototype defaults from
`docs/07` §2 and are editable per rule (`docs/18` ADR-034). Existing users,
sources, and events are untouched.
"""

from datetime import UTC, datetime

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = "a3c9d6e1b742"
down_revision = "7e62f882ff09"
branch_labels = None
depends_on = None

SEVERITY = sa.Enum(
    "informational",
    "low",
    "medium",
    "high",
    "critical",
    name="severity",
    native_enum=False,
    create_constraint=True,
    length=16,
)
INCIDENT_CATEGORY = sa.Enum(
    "credential_attack",
    "reconnaissance",
    "suspicious_process",
    "unusual_network_activity",
    "policy_violation",
    "other",
    name="incident_category",
    native_enum=False,
    create_constraint=True,
    length=32,
)
INCIDENT_STATUS = sa.Enum(
    "open",
    "investigating",
    "contained",
    "resolved",
    "false_positive",
    name="incident_status",
    native_enum=False,
    create_constraint=True,
    length=16,
)
DETECTION_EVENT_ROLE = sa.Enum(
    "primary",
    "correlated",
    name="detection_event_role",
    native_enum=False,
    create_constraint=True,
    length=16,
)

SEEDED_RULES = [
    {
        "rule_key": "repeated_auth_failures",
        "name": "Repeated authentication failures",
        "description": (
            "Repeated authentication.failure events for one username and source IP "
            "inside the configured window."
        ),
        "default_severity": "high",
        "category": "credential_attack",
        "configuration_json": {
            "trigger_event_types": ["authentication.failure"],
            "threshold": 10,
            "window_seconds": 300,
            "scope_fields": ["source_ip", "username"],
            "correlation_window_seconds": 3600,
            "dedupe_window_seconds": 300,
            "confidence": {
                "base": 0.6,
                "high_volume_multiplier": 3,
                "high_volume_bonus": 0.15,
                "multi_source_bonus": 0.1,
            },
        },
    },
    {
        "rule_key": "port_scan_pattern",
        "name": "Port scan pattern",
        "description": (
            "Distinct destination ports probed from one source IP across "
            "network.scan_probe and network.connection events."
        ),
        "default_severity": "high",
        "category": "reconnaissance",
        "configuration_json": {
            "trigger_event_types": ["network.scan_probe", "network.connection"],
            "threshold": 15,
            "window_seconds": 120,
            "max_events": 5000,
            "scope_fields": ["source_ip"],
            "correlation_window_seconds": 3600,
            "dedupe_window_seconds": 120,
            "confidence": {"base": 0.65, "high_volume_multiplier": 2, "high_volume_bonus": 0.15},
        },
    },
    {
        "rule_key": "suspicious_process_metadata",
        "name": "Suspicious process metadata",
        "description": (
            "Process start or metadata matching the configured indicator lists for "
            "process name, parent process, or signer."
        ),
        "default_severity": "medium",
        "category": "suspicious_process",
        "configuration_json": {
            "trigger_event_types": ["process.start", "process.metadata"],
            "window_seconds": 60,
            "scope_fields": ["host_name", "process_name"],
            "correlation_window_seconds": 3600,
            "dedupe_window_seconds": 3600,
            "indicators": {
                "process_name": [
                    "powershell.exe",
                    "cmd.exe",
                    "wscript.exe",
                    "cscript.exe",
                    "mshta.exe",
                    "rundll32.exe",
                    "regsvr32.exe",
                ],
                "parent_process": [
                    "winword.exe",
                    "excel.exe",
                    "powerpnt.exe",
                    "outlook.exe",
                ],
                "signer": ["unsigned", "unknown"],
            },
            "confidence": {"base": 0.55, "multi_indicator_bonus": 0.1},
        },
    },
    {
        "rule_key": "unusual_outbound_volume",
        "name": "Unusual outbound volume",
        "description": (
            "A network.flow_summary event whose outbound bytes exceed the configured "
            "per-host baseline multiple."
        ),
        "default_severity": "medium",
        "category": "unusual_network_activity",
        "configuration_json": {
            "trigger_event_types": ["network.flow_summary"],
            "baseline_bytes": 5000000,
            "threshold_multiplier": 4,
            "window_seconds": 900,
            "scope_fields": ["host_name"],
            "correlation_window_seconds": 3600,
            "dedupe_window_seconds": 900,
            "confidence": {"base": 0.5, "high_volume_multiplier": 2, "high_volume_bonus": 0.15},
        },
    },
]


def upgrade():
    op.create_table(
        "detection_rules",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("rule_key", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("enabled", sa.Boolean(), server_default=sa.text("1"), nullable=False),
        sa.Column("default_severity", SEVERITY, nullable=False),
        sa.Column("category", INCIDENT_CATEGORY, nullable=False),
        sa.Column("configuration_json", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    with op.batch_alter_table("detection_rules", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_detection_rules_rule_key"), ["rule_key"], unique=True)

    op.create_table(
        "detections",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("event_id", sa.Integer(), nullable=True),
        sa.Column("rule_id", sa.Integer(), nullable=False),
        sa.Column("rule_version", sa.Integer(), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("severity", SEVERITY, nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("evidence_json", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["event_id"], ["security_events.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["rule_id"], ["detection_rules.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    with op.batch_alter_table("detections", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_detections_created_at"), ["created_at"], unique=False)
        batch_op.create_index(batch_op.f("ix_detections_event_id"), ["event_id"], unique=False)
        batch_op.create_index(batch_op.f("ix_detections_rule_id"), ["rule_id"], unique=False)
        batch_op.create_index(batch_op.f("ix_detections_severity"), ["severity"], unique=False)
        batch_op.create_index("ix_detections_rule_created", ["rule_id", "created_at"], unique=False)

    op.create_table(
        "detection_events",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("detection_id", sa.Integer(), nullable=False),
        sa.Column("event_id", sa.Integer(), nullable=False),
        sa.Column("role", DETECTION_EVENT_ROLE, nullable=False),
        sa.ForeignKeyConstraint(["detection_id"], ["detections.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["event_id"], ["security_events.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("detection_id", "event_id", name="uq_detection_events"),
    )
    with op.batch_alter_table("detection_events", schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f("ix_detection_events_detection_id"), ["detection_id"], unique=False
        )
        batch_op.create_index(
            batch_op.f("ix_detection_events_event_id"), ["event_id"], unique=False
        )

    op.create_table(
        "incidents",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("incident_key", sa.String(length=128), nullable=False),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column("category", INCIDENT_CATEGORY, nullable=False),
        sa.Column("severity", SEVERITY, nullable=False),
        sa.Column("status", INCIDENT_STATUS, nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("summary", sa.String(length=2000), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("assigned_to", sa.Integer(), nullable=True),
        sa.Column("closure_reason", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["assigned_to"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    with op.batch_alter_table("incidents", schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f("ix_incidents_incident_key"), ["incident_key"], unique=False
        )
        batch_op.create_index(
            batch_op.f("ix_incidents_last_seen_at"), ["last_seen_at"], unique=False
        )
        batch_op.create_index(batch_op.f("ix_incidents_severity"), ["severity"], unique=False)
        batch_op.create_index(batch_op.f("ix_incidents_status"), ["status"], unique=False)

    op.create_table(
        "incident_events",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("incident_id", sa.Integer(), nullable=False),
        sa.Column("event_id", sa.Integer(), nullable=False),
        sa.Column("detection_id", sa.Integer(), nullable=True),
        sa.Column("linked_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["event_id"], ["security_events.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["detection_id"], ["detections.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("incident_id", "event_id", name="uq_incident_events"),
    )
    with op.batch_alter_table("incident_events", schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f("ix_incident_events_detection_id"), ["detection_id"], unique=False
        )
        batch_op.create_index(batch_op.f("ix_incident_events_event_id"), ["event_id"], unique=False)
        batch_op.create_index(
            batch_op.f("ix_incident_events_incident_id"), ["incident_id"], unique=False
        )

    rules_table = sa.table(
        "detection_rules",
        sa.column("rule_key", sa.String),
        sa.column("name", sa.String),
        sa.column("description", sa.Text),
        sa.column("version", sa.Integer),
        sa.column("enabled", sa.Boolean),
        sa.column("default_severity", sa.String),
        sa.column("category", sa.String),
        sa.column("configuration_json", sa.JSON),
        sa.column("created_at", sa.DateTime),
        sa.column("updated_at", sa.DateTime),
    )
    timestamp = datetime(2026, 11, 14, 21, 5, 0, tzinfo=UTC)
    op.bulk_insert(
        rules_table,
        [
            {
                **rule,
                "version": 1,
                "enabled": True,
                "created_at": timestamp,
                "updated_at": timestamp,
            }
            for rule in SEEDED_RULES
        ],
    )


def downgrade():
    with op.batch_alter_table("incident_events", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_incident_events_incident_id"))
        batch_op.drop_index(batch_op.f("ix_incident_events_event_id"))
        batch_op.drop_index(batch_op.f("ix_incident_events_detection_id"))
    op.drop_table("incident_events")

    with op.batch_alter_table("incidents", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_incidents_status"))
        batch_op.drop_index(batch_op.f("ix_incidents_severity"))
        batch_op.drop_index(batch_op.f("ix_incidents_last_seen_at"))
        batch_op.drop_index(batch_op.f("ix_incidents_incident_key"))
    op.drop_table("incidents")

    with op.batch_alter_table("detection_events", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_detection_events_event_id"))
        batch_op.drop_index(batch_op.f("ix_detection_events_detection_id"))
    op.drop_table("detection_events")

    with op.batch_alter_table("detections", schema=None) as batch_op:
        batch_op.drop_index("ix_detections_rule_created")
        batch_op.drop_index(batch_op.f("ix_detections_severity"))
        batch_op.drop_index(batch_op.f("ix_detections_rule_id"))
        batch_op.drop_index(batch_op.f("ix_detections_event_id"))
        batch_op.drop_index(batch_op.f("ix_detections_created_at"))
    op.drop_table("detections")

    with op.batch_alter_table("detection_rules", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_detection_rules_rule_key"))
    op.drop_table("detection_rules")
