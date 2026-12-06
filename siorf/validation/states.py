"""Lifecycle state machines and shared vocabularies for Phase 4C. Pure data + validators."""
from __future__ import annotations

from typing import Dict, FrozenSet

from siorf.intelligence.errors import IntelligenceError

# --- module VERSION lifecycle (published content is immutable; only these statuses move)
VERSION_STATES = ("registered", "reviewed", "approved", "active", "inactive", "deprecated", "rejected", "revoked")
VERSION_TRANSITIONS: Dict[str, FrozenSet[str]] = {
    "registered": frozenset({"reviewed", "rejected", "revoked"}),
    "reviewed": frozenset({"approved", "rejected", "revoked"}),
    "approved": frozenset({"active", "deprecated", "revoked"}),
    "active": frozenset({"inactive", "deprecated", "revoked"}),
    "inactive": frozenset({"active", "deprecated", "revoked"}),
    "deprecated": frozenset({"revoked"}),
    "rejected": frozenset(),
    "revoked": frozenset(),
}
EXECUTABLE_STATES = frozenset({"active"})          # the ONLY status a module version can run in

PLAN_STATES = ("draft", "validated", "submitted", "approved", "rejected", "completed", "cancelled", "invalid", "superseded")
PLAN_TRANSITIONS: Dict[str, FrozenSet[str]] = {
    "draft": frozenset({"validated", "cancelled", "invalid", "superseded"}),
    "validated": frozenset({"submitted", "draft", "cancelled", "invalid", "superseded"}),
    "submitted": frozenset({"approved", "rejected", "cancelled", "invalid", "superseded"}),
    "approved": frozenset({"completed", "cancelled", "invalid", "superseded"}),
    "rejected": frozenset({"superseded"}),
    "completed": frozenset(),
    "cancelled": frozenset(),
    "invalid": frozenset({"superseded"}),
    "superseded": frozenset(),
}

RESULT_STATUSES = ("VALIDATED", "NOT_REPRODUCED", "INCONCLUSIVE", "PRECONDITION_FAILED", "BLOCKED_BY_POLICY", "EXECUTION_FAILED", "CANCELLED")
VERIFICATION_LEVELS = ("potentially_vulnerable", "prerequisites_satisfied", "verified_non_destructive", "not_reproduced", "inconclusive", "not_applicable")
PRECONDITION_OUTCOMES = ("SATISFIED", "UNSATISFIED", "UNKNOWN", "CONDITIONAL", "NOT_EVALUATED")
CONFIDENCE = ("none", "low", "medium", "high")
RISK_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
ISOLATED_ONLY_RISKS = frozenset({"high", "critical"})


def check(table: Dict[str, FrozenSet[str]], kind: str, frm: str, to: str) -> None:
    if to not in table.get(frm, frozenset()):
        raise IntelligenceError(f"{kind} cannot move from {frm} to {to}", 409)
