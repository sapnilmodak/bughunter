"""CampaignService: composes evidence store/custody, campaign governance, replay, identity integration, agent administration and executive reporting."""
from __future__ import annotations

import time
from typing import Any, Callable, Optional

from siorf.campaigns import schema as sch
from siorf.campaigns.agents import AgentCA, AgentMixin
from siorf.campaigns.evidence import EvidenceMixin
from siorf.campaigns.governance import GovernanceMixin
from siorf.campaigns.identity import IdentityMixin
from siorf.campaigns.replay import ReplayMixin
from siorf.campaigns.reporting import ReportMixin
from siorf.campaigns.store import Signer, default_store


_cache: dict = {}


def service_for(db: Any) -> "CampaignService":
    """One service (and so one schema check) per database handle."""
    s = _cache.get(id(db))
    if s is None or s.db is not db:
        s = _cache[id(db)] = CampaignService(db)

        async def sign_manifest(ws: str, actor: Any, artifact_id: str, version: int, svc: "CampaignService" = s) -> None:
            from siorf.evidence_intel.service import evidence_intel_for          # lazy: evidence_intel is built on top of this package
            await evidence_intel_for(db, svc)._on_ingest(ws, actor, artifact_id, version)

        s._ingest_hooks = {"evidence_intel": sign_manifest}      # every ingestion path signs a manifest, even before any evidence-intelligence request was made
    return s


class CampaignService(GovernanceMixin, EvidenceMixin, ReplayMixin, IdentityMixin, AgentMixin, ReportMixin):
    def __init__(self, db: Any, store: Any = None, signer: Optional[Signer] = None, ca: Optional[AgentCA] = None, audit: Optional[Any] = None, clock: Callable[[], float] = time.time):
        self.db, self._audit, self.clock = db, audit, clock
        self._store, self._signer, self._ca = store, signer, ca
        self._ready = False

    # heavy/side-effecting resources are created lazily (key generation touches the filesystem)
    @property
    def store(self):
        if self._store is None:
            self._store = default_store()
        return self._store

    @property
    def signer(self) -> Signer:
        if self._signer is None:
            self._signer = Signer.load()
        return self._signer

    @property
    def ca(self) -> AgentCA:
        if self._ca is None:
            self._ca = AgentCA.load()
        return self._ca

    async def ensure_schema(self) -> None:
        if self._ready:
            return
        for stmt in sch.DDL:
            await self.db.execute(stmt)
        postgres = type(self.db).__name__ == "PostgreSQLDatabase"
        for stmt in sch.trigger_ddl(postgres):
            await self.db.execute(stmt)
        self._ready = True

    async def _audit_log(self, actor: str, action: str, detail: dict) -> None:
        if self._audit is None:
            from siorf.api.services.audit_service import AuditService   # lazy: keeps this package importable without the API stack
            self._audit = AuditService(self.db)
        await self._audit.add_audit(actor, action, detail)

    async def workspace_exists(self, ws: str) -> bool:
        try:
            return bool(await self.db.fetchone("SELECT 1 AS x FROM workspaces WHERE workspace_id=?", (ws,)))
        except Exception:
            return False
