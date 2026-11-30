"""Response proposals, approvals, interlock, and dry-run execution (`docs/08`)."""

from __future__ import annotations

from app.domain.enums import ResponseStatus, Severity, UserRole
from app.extensions import db
from app.models.incident import Incident
from app.models.response import ResponseAction
from app.services import settings as settings_service
from sqlalchemy import select


def start_incident(client, login, csrf_token) -> int:
    """Sign in as the admin, run the auth-bruteforce simulator, return the incident id."""
    assert login("admin").status_code == 200
    response = client.post(
        "/api/v1/simulator/run",
        json={"scenario": "auth_bruteforce", "count": 12, "seed": 42},
        headers={"X-CSRF-Token": csrf_token()},
    )
    assert response.status_code == 202, response.get_json()
    incident = db.session.execute(select(Incident).order_by(Incident.id.desc())).scalar_one()
    return incident.id


def propose(client, csrf_token, incident_id: int, action_type: str, parameters: dict):
    return client.post(
        f"/api/v1/incidents/{incident_id}/responses",
        json={"action_type": action_type, "parameters": parameters},
        headers={"X-CSRF-Token": csrf_token()},
    )


def approve(client, csrf_token, action_id: int):
    return client.post(
        f"/api/v1/responses/{action_id}/approve",
        json={},
        headers={"X-CSRF-Token": csrf_token()},
    )


def test_alert_action_is_simulated_and_says_no_system_change(client, make_user, login, csrf_token):
    make_user("admin", UserRole.ADMIN)
    incident_id = start_incident(client, login, csrf_token)

    response = propose(
        client,
        csrf_token,
        incident_id,
        "alert.create",
        {"title": "Suspicious login burst", "message": "Review the incident.", "severity": "high"},
    )
    assert response.status_code == 201, response.get_json()
    action = response.get_json()["response"]
    assert action["action_type"] == "alert.create"
    assert action["mode"] == "automatic"
    assert action["policy_decision"] == "automatic_safe"
    assert action["status"] == "succeeded"
    assert action["result"]["details"]["simulated"] is True
    assert action["result"]["details"]["system_change"] is False
    assert "No system change was made" in action["result"]["summary"]
    assert action["policy_rationale"]["policy_key"] == "default"
    assert action["policy_rationale"]["policy_version"] == 1


def test_containment_is_permanently_dry_run(client, make_user, login, csrf_token):
    make_user("admin", UserRole.ADMIN)
    make_user("ana", UserRole.ANALYST)
    incident_id = start_incident(client, login, csrf_token)
    assert login("ana").status_code == 200

    accepted = propose(
        client,
        csrf_token,
        incident_id,
        "containment.simulate",
        {"target_ip": "203.0.113.9", "method": "dry_run", "reason": "Validate containment."},
    )
    assert accepted.status_code == 201, accepted.get_json()
    action = accepted.get_json()["response"]
    assert action["mode"] == "dry_run"
    assert action["policy_decision"] == "dry_run"
    assert action["status"] == "succeeded"

    refused = propose(
        client,
        csrf_token,
        incident_id,
        "containment.simulate",
        {"target_ip": "203.0.113.9", "method": "block", "reason": "Attempt real action."},
    )
    assert refused.status_code == 422
    assert refused.get_json()["error"]["details"][0]["field"] == "parameters.method"


def test_denylist_requires_approval_and_the_interlock_blocks_it_by_default(
    client, make_user, login, csrf_token
):
    make_user("admin", UserRole.ADMIN)
    incident_id = start_incident(client, login, csrf_token)

    proposed = propose(
        client,
        csrf_token,
        incident_id,
        "denylist.add_ip",
        {"ip": "203.0.113.9", "duration_seconds": 600, "reason": "Contain the source host."},
    )
    assert proposed.status_code == 202, proposed.get_json()
    action = proposed.get_json()["response"]
    assert action["status"] == "pending_approval"
    assert action["policy_decision"] == "approval_required"
    assert action["policy_id"] is not None
    assert action["policy_version"] == 1

    blocked = approve(client, csrf_token, action["id"])
    assert blocked.status_code == 403
    error = blocked.get_json()["error"]
    assert error["code"] == "POLICY_BLOCKED"
    failed = {item["condition"] for item in error["details"]}
    assert failed == {"dry_run_disabled", "real_response_enabled", "db_real_actions_enabled"}

    db.session.expire_all()
    stored = db.session.get(ResponseAction, action["id"])
    assert stored.status is ResponseStatus.PENDING_APPROVAL


def test_full_interlock_allows_approval_but_execution_is_still_simulated(
    app, client, make_user, login, csrf_token
):
    make_user("admin", UserRole.ADMIN)
    incident_id = start_incident(client, login, csrf_token)
    proposed = propose(
        client,
        csrf_token,
        incident_id,
        "denylist.add_ip",
        {"ip": "203.0.113.9", "duration_seconds": 600, "reason": "Contain the source host."},
    )
    action_id = proposed.get_json()["response"]["id"]

    app.config["DRY_RUN"] = False
    app.config["REAL_RESPONSE_ENABLED"] = True
    settings_service.update_setting("response.real_actions_enabled", True)
    db.session.commit()

    approved = approve(client, csrf_token, action_id)
    assert approved.status_code == 200, approved.get_json()
    action = approved.get_json()["response"]
    assert action["status"] == "succeeded"
    assert action["approved_by"]["username"] == "admin"
    assert action["result"]["details"]["simulated"] is True
    assert action["result"]["details"]["system_change"] is False


def test_interlock_refuses_a_protected_target(client, make_user, login, csrf_token):
    make_user("admin", UserRole.ADMIN)
    incident_id = start_incident(client, login, csrf_token)
    proposed = propose(
        client,
        csrf_token,
        incident_id,
        "denylist.add_ip",
        {"ip": "127.0.0.1", "duration_seconds": 600, "reason": "Testing a protected target."},
    )
    assert proposed.status_code == 202

    response = approve(client, csrf_token, proposed.get_json()["response"]["id"])
    assert response.status_code == 403
    failed = {item["condition"] for item in response.get_json()["error"]["details"]}
    assert "target_allowed" in failed


def test_kill_switch_blocks_proposals_and_approvals(client, make_user, login, csrf_token):
    app = None  # readability: the switch lives in settings, not config
    make_user("admin", UserRole.ADMIN)
    incident_id = start_incident(client, login, csrf_token)
    pending = propose(
        client,
        csrf_token,
        incident_id,
        "denylist.add_ip",
        {"ip": "203.0.113.9", "duration_seconds": 600, "reason": "Contain the source host."},
    ).get_json()["response"]

    settings_service.update_setting("response.kill_switch", True)
    db.session.commit()

    refused = propose(
        client,
        csrf_token,
        incident_id,
        "alert.create",
        {"title": "Kill switch test", "message": "Should be refused."},
    )
    assert refused.status_code == 409
    assert refused.get_json()["error"]["code"] == "KILL_SWITCH_ACTIVE"

    blocked = approve(client, csrf_token, pending["id"])
    assert blocked.status_code == 409
    assert blocked.get_json()["error"]["code"] == "KILL_SWITCH_ACTIVE"

    settings_service.update_setting("response.kill_switch", False)
    db.session.commit()
    assert app is None


def test_rbac_and_csrf_for_response_mutations(client, make_user, login, csrf_token):
    make_user("admin", UserRole.ADMIN)
    make_user("ana", UserRole.ANALYST)
    make_user("view", UserRole.VIEWER)
    incident_id = start_incident(client, login, csrf_token)
    pending = propose(
        client,
        csrf_token,
        incident_id,
        "denylist.add_ip",
        {"ip": "203.0.113.9", "duration_seconds": 600, "reason": "Contain the source host."},
    ).get_json()["response"]

    assert login("view").status_code == 200
    assert (
        propose(
            client,
            csrf_token,
            incident_id,
            "alert.create",
            {"title": "Viewer", "message": "Not allowed."},
        ).status_code
        == 403
    )
    assert approve(client, csrf_token, pending["id"]).status_code == 403

    assert login("ana").status_code == 200
    assert approve(client, csrf_token, pending["id"]).status_code == 403

    assert login("admin").status_code == 200
    no_csrf = client.post(
        f"/api/v1/incidents/{incident_id}/responses",
        json={"action_type": "alert.create", "parameters": {"title": "x", "message": "y"}},
    )
    assert no_csrf.status_code == 403
    assert no_csrf.get_json()["error"]["code"] == "CSRF_ERROR"


def test_rejection_requires_a_reason_and_never_executes(client, make_user, login, csrf_token):
    make_user("admin", UserRole.ADMIN)
    incident_id = start_incident(client, login, csrf_token)
    pending = propose(
        client,
        csrf_token,
        incident_id,
        "denylist.add_ip",
        {"ip": "203.0.113.9", "duration_seconds": 600, "reason": "Contain the source host."},
    ).get_json()["response"]

    missing = client.post(
        f"/api/v1/responses/{pending['id']}/reject",
        json={},
        headers={"X-CSRF-Token": csrf_token()},
    )
    assert missing.status_code == 422
    short = client.post(
        f"/api/v1/responses/{pending['id']}/reject",
        json={"reason": "no"},
        headers={"X-CSRF-Token": csrf_token()},
    )
    assert short.status_code == 422

    rejected = client.post(
        f"/api/v1/responses/{pending['id']}/reject",
        json={"reason": "Not authorised for this lab."},
        headers={"X-CSRF-Token": csrf_token()},
    )
    assert rejected.status_code == 200
    body = rejected.get_json()["response"]
    assert body["status"] == "rejected"
    assert body["result"]["reason"] == "Not authorised for this lab."
    assert body["started_at"] is None

    db.session.expire_all()
    stored = db.session.get(ResponseAction, pending["id"])
    assert stored.status is ResponseStatus.REJECTED

    again = approve(client, csrf_token, pending["id"])
    assert again.status_code == 409
    assert again.get_json()["error"]["details"][0]["current"] == "rejected"


def test_cancellation_rules(client, make_user, login, csrf_token):
    make_user("admin", UserRole.ADMIN)
    make_user("ana", UserRole.ANALYST)
    make_user("other", UserRole.ANALYST)
    incident_id = start_incident(client, login, csrf_token)

    assert login("ana").status_code == 200
    own = propose(
        client,
        csrf_token,
        incident_id,
        "denylist.add_ip",
        {"ip": "203.0.113.9", "duration_seconds": 600, "reason": "Contain the source host."},
    ).get_json()["response"]
    cancelled = client.post(
        f"/api/v1/responses/{own['id']}/cancel",
        headers={"X-CSRF-Token": csrf_token()},
    )
    assert cancelled.status_code == 200
    assert cancelled.get_json()["response"]["status"] == "cancelled"

    assert login("admin").status_code == 200
    foreign = propose(
        client,
        csrf_token,
        incident_id,
        "denylist.add_ip",
        {"ip": "203.0.113.10", "duration_seconds": 600, "reason": "Contain another host."},
    ).get_json()["response"]
    assert login("other").status_code == 200
    denied = client.post(
        f"/api/v1/responses/{foreign['id']}/cancel",
        headers={"X-CSRF-Token": csrf_token()},
    )
    assert denied.status_code == 403
    assert denied.get_json()["error"]["code"] == "FORBIDDEN"


def test_invalid_state_transitions_return_conflict(client, make_user, login, csrf_token):
    make_user("admin", UserRole.ADMIN)
    incident_id = start_incident(client, login, csrf_token)
    pending = propose(
        client,
        csrf_token,
        incident_id,
        "denylist.add_ip",
        {"ip": "203.0.113.9", "duration_seconds": 600, "reason": "Contain the source host."},
    ).get_json()["response"]

    assert approve(client, csrf_token, pending["id"]).status_code == 403
    # Still pending, so rejecting works but approving again after rejection does not.
    rejected = client.post(
        f"/api/v1/responses/{pending['id']}/reject",
        json={"reason": "Declined for this environment."},
        headers={"X-CSRF-Token": csrf_token()},
    )
    assert rejected.status_code == 200
    conflict = approve(client, csrf_token, pending["id"])
    assert conflict.status_code == 409
    assert conflict.get_json()["error"]["details"][0]["requested"] == "approved"


def test_open_action_and_hourly_proposal_limits(client, make_user, login, csrf_token):
    make_user("admin", UserRole.ADMIN)
    incident_id = start_incident(client, login, csrf_token)

    for index in range(3):
        response = propose(
            client,
            csrf_token,
            incident_id,
            "denylist.add_ip",
            {
                "ip": f"203.0.113.{10 + index}",
                "duration_seconds": 600,
                "reason": "Contain the source host.",
            },
        )
        assert response.status_code == 202
    fourth = propose(
        client,
        csrf_token,
        incident_id,
        "denylist.add_ip",
        {"ip": "203.0.113.20", "duration_seconds": 600, "reason": "Over the limit."},
    )
    assert fourth.status_code == 409

    # The hourly limit is independent of the per-incident open-action limit.
    for index in range(17):
        propose(
            client,
            csrf_token,
            incident_id,
            "containment.simulate",
            {
                "target_ip": f"203.0.113.{100 + index}",
                "method": "dry_run",
                "reason": "Simulated check.",
            },
        )
    throttled = propose(
        client,
        csrf_token,
        incident_id,
        "containment.simulate",
        {"target_ip": "203.0.113.200", "method": "dry_run", "reason": "Too many proposals."},
    )
    assert throttled.status_code == 409


def test_incident_mark_applies_a_valid_transition(client, make_user, login, csrf_token):
    make_user("admin", UserRole.ADMIN)
    incident_id = start_incident(client, login, csrf_token)
    response = propose(
        client,
        csrf_token,
        incident_id,
        "incident.mark",
        {"status": "investigating", "reason": "Triaged by the on-call analyst."},
    )
    assert response.status_code == 201, response.get_json()
    assert response.get_json()["response"]["status"] == "succeeded"

    db.session.expire_all()
    incident = db.session.get(Incident, incident_id)
    assert incident.status.value == "investigating"


def test_response_filters_detail_and_404(client, make_user, login, csrf_token):
    make_user("admin", UserRole.ADMIN)
    incident_id = start_incident(client, login, csrf_token)
    created = propose(
        client,
        csrf_token,
        incident_id,
        "alert.create",
        {"title": "Filter test", "message": "Check the queue filters."},
    ).get_json()["response"]

    listing = client.get("/api/v1/responses").get_json()
    assert listing["pagination"]["total"] == 1
    assert listing["meta"]["dry_run"] is True
    assert listing["meta"]["kill_switch"] is False

    detail = client.get(f"/api/v1/responses/{created['id']}").get_json()["response"]
    assert detail["policy_decision"] == "automatic_safe"
    assert detail["incident_title"]
    assert client.get("/api/v1/responses/9999").status_code == 404

    assert client.get("/api/v1/responses?status=succeeded").get_json()["pagination"]["total"] == 1
    assert client.get("/api/v1/responses?status=nope").status_code == 422
    assert client.get("/api/v1/responses?bogus=1").status_code == 422


def test_policy_versioning_preserves_the_decision_version(client, make_user, login, csrf_token):
    make_user("admin", UserRole.ADMIN)
    incident_id = start_incident(client, login, csrf_token)
    before = propose(
        client,
        csrf_token,
        incident_id,
        "alert.create",
        {"title": "Before policy change", "message": "Captured under v1."},
    ).get_json()["response"]
    assert before["policy_version"] == 1

    policy = client.get("/api/v1/policies/default").get_json()
    rules = policy["active"]["rules"]
    rules["action_defaults"]["alert.create"] = "dry_run"

    patch = client.patch(
        "/api/v1/policies/default",
        json={"rules_json": rules, "note": "Record alerts without auto-safety."},
        headers={"X-CSRF-Token": csrf_token()},
    )
    assert patch.status_code == 200, patch.get_json()
    updated = patch.get_json()["policy"]
    assert updated["version"] == 2
    assert updated["status"] == "active"

    history = client.get("/api/v1/policies/default").get_json()
    assert [row["version"] for row in history["history"]] == [2, 1]
    assert history["history"][1]["status"] == "archived"

    after = propose(
        client,
        csrf_token,
        incident_id,
        "alert.create",
        {"title": "After policy change", "message": "Captured under v2."},
    ).get_json()["response"]
    assert after["policy_version"] == 2
    assert after["policy_decision"] == "dry_run"

    stale = client.get(f"/api/v1/responses/{before['id']}").get_json()["response"]
    assert stale["policy_version"] == 1


def test_policy_validation_and_permissions(client, make_user, login, csrf_token):
    make_user("admin", UserRole.ADMIN)
    make_user("ana", UserRole.ANALYST)
    assert login("ana").status_code == 200
    denied = client.patch(
        "/api/v1/policies/default",
        json={"rules_json": {}, "note": "Analyst attempt."},
        headers={"X-CSRF-Token": csrf_token()},
    )
    assert denied.status_code == 403

    assert login("admin").status_code == 200
    rules = client.get("/api/v1/policies/default").get_json()["active"]["rules"]
    rules["action_defaults"]["alert.create"] = "execute_now"
    invalid = client.patch(
        "/api/v1/policies/default",
        json={"rules_json": rules, "note": "Invalid decision value."},
        headers={"X-CSRF-Token": csrf_token()},
    )
    assert invalid.status_code == 422

    missing_note = client.patch(
        "/api/v1/policies/default",
        json={"rules_json": rules},
        headers={"X-CSRF-Token": csrf_token()},
    )
    assert missing_note.status_code == 422


def test_timeline_includes_status_audit_and_response_history(client, make_user, login, csrf_token):
    make_user("admin", UserRole.ADMIN)
    incident_id = start_incident(client, login, csrf_token)
    assert (
        client.patch(
            f"/api/v1/incidents/{incident_id}",
            json={"status": "investigating"},
            headers={"X-CSRF-Token": csrf_token()},
        ).status_code
        == 200
    )
    propose(
        client,
        csrf_token,
        incident_id,
        "alert.create",
        {"title": "Timeline test", "message": "Should appear in the timeline."},
    )

    timeline = client.get(f"/api/v1/incidents/{incident_id}/timeline").get_json()["data"]
    types = {entry["type"] for entry in timeline}
    assert {"event", "detection", "incident", "audit", "response"} <= types
    assert any(
        entry.get("action") == "incident.updated" for entry in timeline if entry["type"] == "audit"
    )
    assert any(
        entry.get("action_type") == "alert.create"
        for entry in timeline
        if entry["type"] == "response"
    )


def test_incident_closed_state_blocks_new_proposals(client, make_user, login, csrf_token):
    make_user("admin", UserRole.ADMIN)
    incident_id = start_incident(client, login, csrf_token)
    assert (
        client.patch(
            f"/api/v1/incidents/{incident_id}",
            json={"status": "investigating"},
            headers={"X-CSRF-Token": csrf_token()},
        ).status_code
        == 200
    )
    assert (
        client.patch(
            f"/api/v1/incidents/{incident_id}",
            json={"status": "resolved", "reason": "Confirmed benign during review."},
            headers={"X-CSRF-Token": csrf_token()},
        ).status_code
        == 200
    )
    response = propose(
        client,
        csrf_token,
        incident_id,
        "alert.create",
        {"title": "Late alert", "message": "Closed incident."},
    )
    assert response.status_code == 409


def test_severity_escalation_is_recorded_in_the_rationale(client, make_user, login, csrf_token):
    make_user("admin", UserRole.ADMIN)
    incident_id = start_incident(client, login, csrf_token)
    action = propose(
        client,
        csrf_token,
        incident_id,
        "denylist.add_ip",
        {"ip": "203.0.113.9", "duration_seconds": 600, "reason": "Contain the source host."},
    ).get_json()["response"]
    assert action["policy_rationale"]["severity"] == Severity.HIGH.value
    assert action["policy_rationale"]["reason"]
    assert action["policy_decision"] == "approval_required"
