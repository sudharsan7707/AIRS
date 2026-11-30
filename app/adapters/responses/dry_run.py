"""Dry-run response adapter (MVP, `docs/08` §6, `docs/11` §2).

This is the only response adapter in the MVP. It never invokes a shell, never
opens a socket, and never changes the host. ``execute`` returns a structured
result that says explicitly that the action was simulated, so nothing in the
API or UI can mistake it for a real-world system change.
"""

from __future__ import annotations

from typing import Any

from app.domain.enums import ResponseActionType

EFFECTS = {
    ResponseActionType.ALERT_CREATE: "would create an in-app alert",
    ResponseActionType.INCIDENT_MARK: "would update the incident record",
    ResponseActionType.DENYLIST_ADD_IP: "would add the address to the local denylist",
    ResponseActionType.CONTAINMENT_SIMULATE: "would run a containment simulation",
}


def describe(action_type: ResponseActionType, parameters: dict[str, Any]) -> str:
    """Return a short, factual effect description for an action."""
    effect = EFFECTS.get(action_type, "would perform the configured action")
    target = parameters.get("ip") or parameters.get("target_ip") or parameters.get("title")
    if target:
        return f"{effect} for {target}"
    return effect


class DryRunResponseAdapter:
    """Structured dry-run adapter with the documented interface."""

    name = "dry_run"

    def validate(self, action: Any) -> list[str]:
        """Return validation problems; the parameter schema is checked earlier."""
        if action.action_type not in EFFECTS:
            return ["unsupported action type"]
        return []

    def dry_run(self, action: Any) -> dict[str, Any]:
        """Return the simulated result without touching the host."""
        return self._result(action, simulated=True)

    def execute(self, action: Any) -> dict[str, Any]:
        """Simulate execution. No operating-system or network call is made."""
        return self._result(action, simulated=True)

    def verify(self, action: Any) -> dict[str, Any]:
        """Report that there is nothing real to verify for a simulated action."""
        return {"verified": False, "detail": "dry-run action: no system state to verify"}

    def rollback(self, action: Any) -> dict[str, Any]:
        """Return the rollback note for an action that never changed anything."""
        return {"rollback": None, "detail": "nothing to roll back: no system change was made"}

    def _result(self, action: Any, *, simulated: bool) -> dict[str, Any]:
        parameters = action.parameters_json or {}
        effect = describe(action.action_type, parameters)
        return {
            "status": "succeeded",
            "summary": (
                f"Simulated: {effect}. No system change was made "
                f"(dry-run adapter, {action.action_type.value})."
            ),
            "details": {
                "simulated": simulated,
                "adapter": self.name,
                "action_type": action.action_type.value,
                "parameters": parameters,
                "system_change": False,
            },
            "error_category": None,
            "rollback": None,
        }


__all__ = ["DryRunResponseAdapter", "describe"]
