"""Detection rule registry (`docs/07` §2).

Four rules ship in Milestone 4. Each is a separate module so a rule can be read
and tested on its own; the registry maps the canonical ``rule_key`` stored in
``detection_rules`` to its evaluator. A database rule without an evaluator is
skipped with a warning instead of guessing.
"""

from __future__ import annotations

from collections.abc import Callable

from app.models.detection import DetectionRule
from app.models.event import SecurityEvent
from app.services.rules import (
    auth_failures,
    outbound_volume,
    port_scan,
    suspicious_process,
)
from app.services.rules.base import RuleOutcome

RuleEvaluator = Callable[[DetectionRule, SecurityEvent], RuleOutcome | None]

RULE_EVALUATORS: dict[str, RuleEvaluator] = {
    "repeated_auth_failures": auth_failures.evaluate,
    "port_scan_pattern": port_scan.evaluate,
    "suspicious_process_metadata": suspicious_process.evaluate,
    "unusual_outbound_volume": outbound_volume.evaluate,
}

__all__ = ["RULE_EVALUATORS", "RuleEvaluator", "RuleOutcome"]
