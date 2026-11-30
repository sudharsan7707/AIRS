"""add response policy, action, audit, notification, and settings tables

Revision ID: b4f7a2c9d1e6
Revises: a3c9d6e1b742
Create Date: 2026-11-15 20:10:00.000000

Creates the five Milestone 5 tables from `docs/05` §2, adds
``users.session_epoch`` (`docs/18` ADR-033), and seeds the default response
policy plus the `docs/05` §7 settings. Existing users, sources, events,
detections, and incidents are preserved untouched.
"""

from datetime import UTC, datetime

import sqlalchemy as sa
from alembic import op

revision = "b4f7a2c9d1e6"
down_revision = "a3c9d6e1b742"
branch_labels = None
depends_on = None

POLICY_STATUS = sa.Enum(
    "active", "archived", name="response_policy_status", native_enum=False, length=16
)
POLICY_DECISION = sa.Enum(
    "no_action",
    "dry_run",
    "approval_required",
    "automatic_safe",
    name="policy_decision",
    native_enum=False,
    length=24,
)
RESPONSE_ACTION_TYPE = sa.Enum(
    "alert.create",
    "incident.mark",
    "denylist.add_ip",
    "containment.simulate",
    name="response_action_type",
    native_enum=False,
    length=32,
)
RESPONSE_ACTION_MODE = sa.Enum(
    "dry_run", "approval", "automatic", name="response_action_mode", native_enum=False, length=16
)
RESPONSE_STATUS = sa.Enum(
    "proposed",
    "pending_approval",
    "approved",
    "rejected",
    "queued",
    "running",
    "succeeded",
    "failed",
    "cancelled",
    name="response_status",
    native_enum=False,
    length=16,
)
RESPONSE_ERROR_CATEGORY = sa.Enum(
    "validation_error",
    "authorization_error",
    "target_not_allowed",
    "timeout",
    "adapter_unavailable",
    "adapter_error",
    "policy_blocked",
    "killed",
    "internal_error",
    name="response_error_category",
    native_enum=False,
    length=32,
)
AUDIT_OUTCOME = sa.Enum(
    "success", "failure", "denied", name="audit_outcome", native_enum=False, length=16
)
NOTIFICATION_KIND = sa.Enum(
    "incident_created",
    "incident_updated",
    "response_pending",
    "response_completed",
    "source_status",
    "system",
    name="notification_kind",
    native_enum=False,
    length=24,
)
SETTING_VALUE_TYPE = sa.Enum(
    "boolean", "integer", "string", "json", name="setting_value_type", native_enum=False, length=16
)

SEEDED_SETTINGS = [
    ("demo.mode", "demo", "string", "UI badge and simulator gate", "ADMIN"),
    ("demo.label_required", True, "boolean", "Force DEMO DATA labelling", "ADMIN"),
    ("response.kill_switch", False, "boolean", "Blocks approvals and execution (ADR-015)", "ADMIN"),
    (
        "response.real_actions_enabled",
        False,
        "boolean",
        "Interlock half for real execution (ADR-031)",
        "ADMIN",
    ),
    ("response.default_decision", "dry_run", "string", "Fallback when no policy matches", "ADMIN"),
    ("response.protected_targets", [], "json", "Extra denied addresses", "ADMIN"),
    ("response.max_action_seconds", 60, "integer", "Adapter timeout", "ADMIN"),
    ("retention.events_days", 90, "integer", "Security event retention (0 = never)", "ADMIN"),
    ("retention.detections_days", 180, "integer", "Detection retention (0 = never)", "ADMIN"),
    ("retention.incidents_days", 730, "integer", "Incident retention (0 = never)", "ADMIN"),
    (
        "retention.response_actions_days",
        730,
        "integer",
        "Response action retention (0 = never)",
        "ADMIN",
    ),
    ("retention.notifications_days", 30, "integer", "Notification retention (0 = never)", "ADMIN"),
    ("retention.audit_logs_days", 730, "integer", "Audit retention (0 = never)", "ADMIN"),
    ("ui.polling_interval_seconds", 10, "integer", "Polling fallback interval", "ADMIN"),
    ("ingestion.max_event_bytes", 65536, "integer", "Per-event JSON limit", "ADMIN"),
]

DEFAULT_POLICY_RULES = {
    "description": "Default response policy (prototype defaults from docs/08 §3 and §6).",
    "action_defaults": {
        "alert.create": "automatic_safe",
        "incident.mark": "automatic_safe",
        "denylist.add_ip": "approval_required",
        "containment.simulate": "dry_run",
    },
    "severity_escalation": {
        "informational": "dry_run",
        "low": "dry_run",
        "medium": "dry_run",
        "high": "approval_required",
        "critical": "approval_required",
    },
    "max_open_actions_per_incident": 3,
    "max_proposals_per_user_hour": 20,
}


def upgrade() -> None:
    with op.batch_alter_table("users", schema=None) as batch_op:
        batch_op.add_column(
            sa.Column("session_epoch", sa.Integer(), nullable=False, server_default="0")
        )

    op.create_table(
        "response_policies",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("policy_key", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("description", sa.String(length=2000), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("status", POLICY_STATUS, nullable=False),
        sa.Column("rules_json", sa.JSON(), nullable=False),
        sa.Column("created_by", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("activated_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("policy_key", "version", name="uq_response_policies_key_version"),
    )
    with op.batch_alter_table("response_policies", schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f("ix_response_policies_policy_key"), ["policy_key"], unique=False
        )
        batch_op.create_index(
            "uq_response_policies_active_key",
            ["policy_key"],
            unique=True,
            sqlite_where=sa.text("status = 'active'"),
        )

    op.create_table(
        "response_actions",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("incident_id", sa.Integer(), nullable=False),
        sa.Column("action_type", RESPONSE_ACTION_TYPE, nullable=False),
        sa.Column("mode", RESPONSE_ACTION_MODE, nullable=False),
        sa.Column("policy_id", sa.Integer(), nullable=True),
        sa.Column("policy_version", sa.Integer(), nullable=True),
        sa.Column("policy_rationale_json", sa.JSON(), nullable=True),
        sa.Column("policy_decision", POLICY_DECISION, nullable=False),
        sa.Column("status", RESPONSE_STATUS, nullable=False),
        sa.Column("parameters_json", sa.JSON(), nullable=False),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column("requested_by", sa.Integer(), nullable=True),
        sa.Column("approved_by", sa.Integer(), nullable=True),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("result_json", sa.JSON(), nullable=True),
        sa.Column("error_category", RESPONSE_ERROR_CATEGORY, nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["policy_id"], ["response_policies.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["requested_by"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["approved_by"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    with op.batch_alter_table("response_actions", schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f("ix_response_actions_incident_id"), ["incident_id"], unique=False
        )
        batch_op.create_index(
            batch_op.f("ix_response_actions_requested_by"), ["requested_by"], unique=False
        )
        batch_op.create_index(batch_op.f("ix_response_actions_status"), ["status"], unique=False)
        batch_op.create_index(
            batch_op.f("ix_response_actions_created_at"), ["created_at"], unique=False
        )
        batch_op.create_index(
            "ix_response_actions_incident_created", ["incident_id", "created_at"], unique=False
        )
        batch_op.create_index(
            "ix_response_actions_status_created", ["status", "created_at"], unique=False
        )

    op.create_table(
        "audit_logs",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("actor_user_id", sa.Integer(), nullable=True),
        sa.Column("action", sa.String(length=64), nullable=False),
        sa.Column("entity_type", sa.String(length=64), nullable=False),
        sa.Column("entity_id", sa.Integer(), nullable=True),
        sa.Column("outcome", AUDIT_OUTCOME, nullable=False),
        sa.Column("details_json", sa.JSON(), nullable=False),
        sa.Column("request_id", sa.String(length=64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["actor_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    with op.batch_alter_table("audit_logs", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_audit_logs_action"), ["action"], unique=False)
        batch_op.create_index(batch_op.f("ix_audit_logs_created_at"), ["created_at"], unique=False)
        batch_op.create_index(
            batch_op.f("ix_audit_logs_actor_user_id"), ["actor_user_id"], unique=False
        )
        batch_op.create_index("ix_audit_logs_entity", ["entity_type", "entity_id"], unique=False)

    op.create_table(
        "notifications",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("kind", NOTIFICATION_KIND, nullable=False),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column("message", sa.Text(), nullable=False),
        sa.Column("entity_type", sa.String(length=32), nullable=True),
        sa.Column("entity_id", sa.Integer(), nullable=True),
        sa.Column("read_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    with op.batch_alter_table("notifications", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_notifications_user_id"), ["user_id"], unique=False)
        batch_op.create_index(
            batch_op.f("ix_notifications_created_at"), ["created_at"], unique=False
        )
        batch_op.create_index("ix_notifications_user_read", ["user_id", "read_at"], unique=False)

    op.create_table(
        "system_settings",
        sa.Column("key", sa.String(length=64), nullable=False),
        sa.Column("value_json", sa.JSON(), nullable=False),
        sa.Column("value_type", SETTING_VALUE_TYPE, nullable=False),
        sa.Column("description", sa.String(length=255), nullable=False),
        sa.Column("is_editable", sa.Boolean(), server_default=sa.text("1"), nullable=False),
        sa.Column("updated_by", sa.Integer(), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["updated_by"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("key"),
    )

    settings_table = sa.table(
        "system_settings",
        sa.column("key", sa.String),
        sa.column("value_json", sa.JSON),
        sa.column("value_type", sa.String),
        sa.column("description", sa.String),
        sa.column("is_editable", sa.Boolean),
        sa.column("updated_by", sa.Integer),
        sa.column("updated_at", sa.DateTime),
    )
    timestamp = datetime(2026, 11, 15, 20, 10, 0, tzinfo=UTC)
    op.bulk_insert(
        settings_table,
        [
            {
                "key": key,
                "value_json": value,
                "value_type": value_type,
                "description": description,
                "is_editable": editable == "ADMIN",
                "updated_by": None,
                "updated_at": timestamp,
            }
            for key, value, value_type, description, editable in SEEDED_SETTINGS
        ],
    )

    policies_table = sa.table(
        "response_policies",
        sa.column("policy_key", sa.String),
        sa.column("name", sa.String),
        sa.column("description", sa.String),
        sa.column("version", sa.Integer),
        sa.column("status", sa.String),
        sa.column("rules_json", sa.JSON),
        sa.column("created_by", sa.Integer),
        sa.column("created_at", sa.DateTime),
        sa.column("activated_at", sa.DateTime),
    )
    op.bulk_insert(
        policies_table,
        [
            {
                "policy_key": "default",
                "name": "Default response policy",
                "description": (
                    "Prototype policy: bookkeeping actions are automatic-safe, "
                    "denylist requires approval, containment is permanently dry-run."
                ),
                "version": 1,
                "status": "active",
                "rules_json": DEFAULT_POLICY_RULES,
                "created_by": None,
                "created_at": timestamp,
                "activated_at": timestamp,
            }
        ],
    )


def downgrade() -> None:
    op.drop_table("system_settings")
    with op.batch_alter_table("notifications", schema=None) as batch_op:
        batch_op.drop_index("ix_notifications_user_read")
        batch_op.drop_index(batch_op.f("ix_notifications_created_at"))
        batch_op.drop_index(batch_op.f("ix_notifications_user_id"))
    op.drop_table("notifications")
    with op.batch_alter_table("audit_logs", schema=None) as batch_op:
        batch_op.drop_index("ix_audit_logs_entity")
        batch_op.drop_index(batch_op.f("ix_audit_logs_actor_user_id"))
        batch_op.drop_index(batch_op.f("ix_audit_logs_created_at"))
        batch_op.drop_index(batch_op.f("ix_audit_logs_action"))
    op.drop_table("audit_logs")
    with op.batch_alter_table("response_actions", schema=None) as batch_op:
        batch_op.drop_index("ix_response_actions_status_created")
        batch_op.drop_index("ix_response_actions_incident_created")
        batch_op.drop_index(batch_op.f("ix_response_actions_created_at"))
        batch_op.drop_index(batch_op.f("ix_response_actions_status"))
        batch_op.drop_index(batch_op.f("ix_response_actions_requested_by"))
        batch_op.drop_index(batch_op.f("ix_response_actions_incident_id"))
    op.drop_table("response_actions")
    with op.batch_alter_table("response_policies", schema=None) as batch_op:
        batch_op.drop_index("uq_response_policies_active_key")
        batch_op.drop_index(batch_op.f("ix_response_policies_policy_key"))
    op.drop_table("response_policies")

    with op.batch_alter_table("users", schema=None) as batch_op:
        batch_op.drop_column("session_epoch")
