"""FleetService: Phase 5 control plane for the agent framework, layered on the Phase 4B OpsService (identity, enrollment, sessions, revocation, audit) and 4A governance."""
from __future__ import annotations

from typing import Any, Optional

from siorf.agentfleet.capabilities import CapabilityMixin
from siorf.agentfleet.fleet import FleetMixin
from siorf.agentfleet.gateway import GatewayMixin
from siorf.agentfleet.policies import PolicyMixin
from siorf.agentfleet.tasks import TaskMixin
from siorf.agentfleet.updates import UpdateMixin

_cache: dict = {}


class FleetService(CapabilityMixin, PolicyMixin, TaskMixin, UpdateMixin, GatewayMixin, FleetMixin):
    pass


def fleet_signer(path: Optional[str] = None):
    """The control-plane Ed25519 key that signs policies, tasks and update offers. Agents pin its public half at enrollment. Use FLEET_SIGNING_KEY_FILE to mount it from a secret store."""
    import os
    from siorf.campaigns.store import Signer
    return Signer.load(path or os.getenv("FLEET_SIGNING_KEY_FILE") or os.path.join("storage", "keys", "fleet_ed25519.pem"))


def fleet_for(db: Any, ops: Any = None, signer: Any = None) -> FleetService:
    s = _cache.get(id(db))
    if s is None or s.db is not db:
        from siorf.redteam_ops.service import ops_for
        s = _cache[id(db)] = FleetService(ops or ops_for(db), signer or fleet_signer())
    return s
