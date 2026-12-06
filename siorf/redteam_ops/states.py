"""State machines for Phase 4B. Pure data + validators, no I/O, so they are unit-testable and shared by the services.

Requested vs observed: a controller's `status` is the lifecycle state the platform recorded (what an administrator asked for or the health worker concluded); its
`observed_state` is what a probe actually saw. STOPPING -> STOPPED is only allowed on an observation (or for platform-internal controllers, where the platform itself stops
the component), never by a plain database update."""
from __future__ import annotations

from typing import Dict, FrozenSet

from siorf.intelligence.errors import IntelligenceError

CONTROLLER_STATES = ("REGISTERED", "INITIALIZING", "READY", "DEGRADED", "MAINTENANCE", "STOPPING", "STOPPED", "FAILED", "REVOKED")
CONTROLLER_TRANSITIONS: Dict[str, FrozenSet[str]] = {
    "REGISTERED": frozenset({"INITIALIZING", "STOPPED", "FAILED", "REVOKED"}),
    "INITIALIZING": frozenset({"READY", "DEGRADED", "FAILED", "STOPPING", "REVOKED"}),
    "READY": frozenset({"DEGRADED", "MAINTENANCE", "STOPPING", "FAILED", "REVOKED"}),
    "DEGRADED": frozenset({"READY", "MAINTENANCE", "STOPPING", "FAILED", "REVOKED"}),
    "MAINTENANCE": frozenset({"READY", "DEGRADED", "STOPPING", "FAILED", "REVOKED"}),
    "STOPPING": frozenset({"STOPPED", "FAILED", "REVOKED"}),
    "STOPPED": frozenset({"INITIALIZING", "REVOKED"}),
    "FAILED": frozenset({"INITIALIZING", "STOPPING", "STOPPED", "REVOKED"}),
    "REVOKED": frozenset(),
}
# States in which a controller may accept new enrollments / sessions.
CONTROLLER_SERVING = frozenset({"READY", "DEGRADED"})

SESSION_STATES = ("REGISTERED", "CONNECTING", "CONNECTED", "IDLE", "DISCONNECTED", "EXPIRED", "REVOKED", "FAILED")
SESSION_LIVE = frozenset({"REGISTERED", "CONNECTING", "CONNECTED", "IDLE"})
SESSION_TRANSITIONS: Dict[str, FrozenSet[str]] = {
    "REGISTERED": frozenset({"CONNECTING", "FAILED", "EXPIRED", "REVOKED"}),
    "CONNECTING": frozenset({"CONNECTED", "FAILED", "EXPIRED", "REVOKED"}),
    "CONNECTED": frozenset({"IDLE", "DISCONNECTED", "EXPIRED", "REVOKED", "FAILED"}),
    "IDLE": frozenset({"CONNECTED", "DISCONNECTED", "EXPIRED", "REVOKED", "FAILED"}),
    "DISCONNECTED": frozenset({"EXPIRED", "REVOKED"}),
    "EXPIRED": frozenset(),
    "REVOKED": frozenset(),
    "FAILED": frozenset(),
}

ENDPOINT_STATES = ("registered", "active", "inactive", "expired", "revoked")
ENDPOINT_TRANSITIONS: Dict[str, FrozenSet[str]] = {
    "registered": frozenset({"active", "inactive", "revoked", "expired"}),
    "active": frozenset({"inactive", "expired", "revoked"}),
    "inactive": frozenset({"active", "revoked", "expired"}),
    "expired": frozenset({"active", "revoked"}),         # re-activation needs a new future expires_at (checked by the service)
    "revoked": frozenset(),
}

ENROLLMENT_STATES = ("pending", "enrolled", "expired", "revoked", "failed")
ENROLLMENT_TRANSITIONS: Dict[str, FrozenSet[str]] = {
    "pending": frozenset({"enrolled", "expired", "revoked", "failed"}),
    "enrolled": frozenset({"revoked"}),
    "expired": frozenset(),
    "revoked": frozenset(),
    "failed": frozenset(),
}

REVOCATION_STATES = ("REVOCATION_REQUESTED", "REVOCATION_PENDING", "REVOCATION_ENFORCED", "REVOCATION_FAILED")
REVOCATION_TRANSITIONS: Dict[str, FrozenSet[str]] = {
    "REVOCATION_REQUESTED": frozenset({"REVOCATION_ENFORCED", "REVOCATION_PENDING", "REVOCATION_FAILED"}),
    "REVOCATION_PENDING": frozenset({"REVOCATION_ENFORCED", "REVOCATION_PENDING", "REVOCATION_FAILED"}),
    "REVOCATION_FAILED": frozenset({"REVOCATION_ENFORCED", "REVOCATION_PENDING", "REVOCATION_FAILED"}),   # reconciliation may retry
    "REVOCATION_ENFORCED": frozenset(),
}
REVOCABLE = ("agent", "certificate", "session", "controller", "endpoint", "enrollment")

TASK_STATES = ("QUEUED", "DISPATCHED", "COMPLETED", "FAILED", "CANCELLED", "EXPIRED")
TASK_TRANSITIONS: Dict[str, FrozenSet[str]] = {
    "QUEUED": frozenset({"DISPATCHED", "CANCELLED", "EXPIRED"}),
    "DISPATCHED": frozenset({"COMPLETED", "FAILED", "CANCELLED", "EXPIRED"}),
    "COMPLETED": frozenset(),
    "FAILED": frozenset(),
    "CANCELLED": frozenset(),
    "EXPIRED": frozenset(),
}

AGENT_HEALTH = ("healthy", "degraded", "unhealthy")
HEALTH_STATES = ("healthy", "degraded", "unhealthy", "unknown")


def check(table: Dict[str, FrozenSet[str]], kind: str, frm: str, to: str) -> None:
    if to not in table.get(frm, frozenset()):
        raise IntelligenceError(f"{kind} cannot move from {frm} to {to}", 409)
