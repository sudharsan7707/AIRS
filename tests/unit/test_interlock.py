"""The six-condition interlock (`docs/08` §4.1, `docs/18` ADR-031)."""

from __future__ import annotations

from app.domain.enums import (
    PolicyDecision,
    ResponseActionMode,
    ResponseActionType,
    ResponseStatus,
    UserRole,
)
from app.extensions import db
from app.models.response import ResponseAction
from app.services import settings as settings_service
from app.services.responses import interlock_failures, is_protected_target


def build_action(*, ip: str = "203.0.113.9") -> ResponseAction:
    return ResponseAction(
        incident_id=1,
        action_type=ResponseActionType.DENYLIST_ADD_IP,
        mode=ResponseActionMode.APPROVAL,
        policy_decision=PolicyDecision.APPROVAL_REQUIRED,
        status=ResponseStatus.PENDING_APPROVAL,
        parameters_json={
            "ip": ip,
            "duration_seconds": 600,
            "reason": "Contain the source host.",
        },
    )


def satisfy_all(app, admin):
    app.config["DRY_RUN"] = False
    app.config["REAL_RESPONSE_ENABLED"] = True
    settings_service.update_setting("response.real_actions_enabled", True)
    settings_service.update_setting("response.kill_switch", False)
    db.session.commit()
    return admin


def test_all_six_conditions_can_be_satisfied(app, make_user):
    with app.app_context():
        admin = satisfy_all(app, make_user("admin", UserRole.ADMIN))
        assert interlock_failures(build_action(), approver=admin) == []


def test_each_condition_failure_is_named(app, make_user):
    with app.app_context():
        admin = satisfy_all(app, make_user("admin", UserRole.ADMIN))
        action = build_action()

        app.config["DRY_RUN"] = True
        assert [item["condition"] for item in interlock_failures(action, approver=admin)] == [
            "dry_run_disabled"
        ]
        app.config["DRY_RUN"] = False

        app.config["REAL_RESPONSE_ENABLED"] = False
        assert [item["condition"] for item in interlock_failures(action, approver=admin)] == [
            "real_response_enabled"
        ]
        app.config["REAL_RESPONSE_ENABLED"] = True

        settings_service.update_setting("response.real_actions_enabled", False)
        assert [item["condition"] for item in interlock_failures(action, approver=admin)] == [
            "db_real_actions_enabled"
        ]
        settings_service.update_setting("response.real_actions_enabled", True)

        settings_service.update_setting("response.kill_switch", True)
        assert [item["condition"] for item in interlock_failures(action, approver=admin)] == [
            "kill_switch_off"
        ]
        settings_service.update_setting("response.kill_switch", False)
        db.session.commit()

        assert [item["condition"] for item in interlock_failures(action)] == ["admin_approved"]

        analyst = make_user("ana", UserRole.ANALYST)
        assert [item["condition"] for item in interlock_failures(action, approver=analyst)] == [
            "admin_approved"
        ]

        protected = build_action(ip="127.0.0.1")
        assert [item["condition"] for item in interlock_failures(protected, approver=admin)] == [
            "target_allowed"
        ]


def test_protected_addresses_follow_the_documented_set(app):
    with app.app_context():
        assert is_protected_target("127.0.0.1")
        assert is_protected_target("::1")
        assert is_protected_target("169.254.10.10")
        assert is_protected_target("fe80::1")
        assert is_protected_target("224.0.0.1")
        assert is_protected_target("0.0.0.0")
        assert is_protected_target("::")
        assert is_protected_target("255.255.255.255")
        assert not is_protected_target("203.0.113.9")

        settings_service.update_setting("response.protected_targets", ["10.0.0.0/8"])
        db.session.commit()
        assert is_protected_target("10.20.30.40")
        assert not is_protected_target("203.0.113.9")
