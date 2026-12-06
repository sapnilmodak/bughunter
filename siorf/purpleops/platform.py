"""Composition of the Phase 6 services over one database handle, reusing the platform's campaign, evidence, intelligence and reasoning services."""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from siorf.campaigns.governance import Actor
from siorf.purpleops.ai import AIDetectionAssistant
from siorf.purpleops.attack.service import AttackIntelligenceService
from siorf.purpleops.base import PXBase
from siorf.purpleops.connectors.service import ConnectorService
from siorf.purpleops.controls import ControlService
from siorf.purpleops.coverage import CoverageService
from siorf.purpleops.gaps import GapService
from siorf.purpleops.graph_overlay import GraphOverlay
from siorf.purpleops.mapping import MappingService
from siorf.purpleops.reporting import ReportService
from siorf.purpleops.rules.service import RuleService
from siorf.purpleops.schedules import ScheduleService
from siorf.purpleops.telemetry.service import TelemetryService
from siorf.purpleops.threats import ThreatProfileService
from siorf.purpleops.validation.service import ValidationRunService
from siorf.utils.logger import Logger

_log = Logger.get_logger("siorf.purpleops")


class PurplePlatform(PXBase):
    def __init__(self, db: Any, campaigns: Any = None, intelligence: Any = None, reasoning: Any = None, attack: Any = None, ai_provider: Any = None, actor_for: Any = None, clock: Any = None, engines: Any = None):
        kw: Dict[str, Any] = {"clock": clock} if clock else {}
        super().__init__(db, **kw)
        if campaigns is None:
            from siorf.campaigns.service import service_for
            campaigns = service_for(db)
        if intelligence is None:
            from siorf.intelligence.service import IntelligenceService
            intelligence = IntelligenceService(db)
        if reasoning is None:
            from siorf.reasoning.service import ReasoningService
            reasoning = ReasoningService(db)
        self.cg = campaigns
        self.attack = attack or AttackIntelligenceService(db, **kw)
        self.mappings = MappingService(db, self.attack, **kw)
        self.threats = ThreatProfileService(db, self.attack, **kw)
        self.controls = ControlService(db, **kw)
        self.telemetry = TelemetryService(db, **kw)
        self.rules = RuleService(db, self.attack, self.mappings, engines, **kw)
        self.connectors = ConnectorService(db, self.telemetry, self.controls, **kw)
        # Phase 4C's own module registry/runner (siorf.validation.service.ValidationService) and the Phase 6/4D sandboxed execution engine, both wired into
        # the validation service so a scenario that links an approved 4C module (`module_ref`) can actually execute it - see
        # siorf.purpleops.validation.service.ValidationRunService._run_linked_module and docs/phase6/PHASE_6_4D_EXECUTION_ENGINE.md.
        from siorf.purpleops.execution.engine import ExecutionEngine
        from siorf.validation.service import validation_for
        self.validation4c = validation_for(db, campaigns)
        self.execution = ExecutionEngine()
        self.validations = ValidationRunService(db, campaigns, self.controls, self.telemetry, self.rules, validation4c=self.validation4c, engine=self.execution, **kw)
        self.coverage = CoverageService(db, self.attack, **kw)
        self.gaps = GapService(db, self.validations, campaigns, **kw)
        self.schedules = ScheduleService(db, self.validations, actor_for or self.actor_for, self.notify_schedule, **kw)
        self.reports = ReportService(db, self, **kw)
        self.graph = GraphOverlay(db, reasoning, self.coverage, **kw)
        self.ai = AIDetectionAssistant(db, intelligence, self.gaps, self.rules, self.reports, self.attack, ai_provider, **kw)
        self.validations.on_final.append(self._after_validation)
        self.rules.query_runner = self.connectors.count_matches

    async def ensure_schema(self) -> None:
        if self._ready:
            return
        await super().ensure_schema()
        await self.ai.intel.ensure_schema()                           # assets and identifiers: ingestion and coverage read them
        # Phase 4E signs a manifest at ingestion through a hook on the campaign service that stores the evidence: register it on OURS
        from siorf.evidence_intel.service import EvidenceIntelService
        try:
            await EvidenceIntelService(self.cg).ensure_schema()
        except Exception as exc:                                      # evidence is still stored and hashed; the integrity verifier reports the missing manifest
            _log.warning("purple.evidence_manifest_unavailable", error=str(exc)[:300])

    async def actor_for(self, user_id: str) -> Actor:
        """The CURRENT permissions of a user (background runs re-check authorization): an inactive user or a non-member gets none."""
        from siorf.api.auth.rbac import ROLE_PERMISSIONS, Role
        u = await self.db.fetchone("SELECT role, active, username FROM users WHERE user_id=?", (user_id,))
        if not u or not u["active"]:
            return Actor(user_id, False, frozenset())
        try:
            perms = frozenset(p.value for p in ROLE_PERMISSIONS[Role(u["role"])])
        except (ValueError, KeyError):
            perms = frozenset()
        return Actor(user_id, str(u["role"]).lower() == "admin", perms, u["username"])

    async def notify_schedule(self, schedule: Dict[str, Any], outcome: str, detail: str) -> None:
        """In-app notification to the schedule's author and approver."""
        from siorf.api.services.notification_service import NotificationService
        n = NotificationService(self.db)
        for user in sorted({u for u in (schedule["created_by"], schedule["approved_by"]) if u}):
            await n.log_notification(user, "purple_schedule", f"Scheduled validation {schedule['name']}: {outcome.replace('_', ' ')}", detail[:500], {"schedule_id": schedule["schedule_id"], "workspace_id": schedule["workspace_id"]})

    async def maintenance(self) -> None:
        """Periodic upkeep for every workspace that has results: expired exceptions reopen, stale validations become gaps, retention runs."""
        await self.ensure_schema()
        system = Actor("system:purple-scheduler", True)
        for r in await self.db.fetchall("SELECT DISTINCT workspace_id FROM px_validations"):
            await self.gaps.maintenance(r["workspace_id"], system)
        await self.telemetry.purge_expired()

    async def _after_validation(self, ws: str, actor: Actor, v: Dict[str, Any]) -> None:
        """Gap detection is part of finishing a validation; measurement history is best effort."""
        await self.gaps.from_validation(ws, actor, v)
        for c in v["control_ids"]:
            try:
                await self.coverage.record_measurement(ws, c)
            except Exception as exc:                                  # pragma: no cover
                _log.warning("purple.measurement_failed", error=str(exc)[:200])

    async def finish_early(self, ws: str, actor: Actor, validation_id: str, outcome: str, reason: str) -> Dict[str, Any]:
        v = await self.validations.finish_early(ws, actor, validation_id, outcome, reason)
        await self.gaps.abandon_retest(ws, actor, validation_id)
        return v

    async def overview(self, ws: str) -> Dict[str, Any]:
        await self.ensure_schema()

        async def one(sql: str, *p: Any) -> int:
            return int((await self.db.fetchone(sql, p))["n"])
        eff = await self.coverage.effectiveness(ws)
        try:
            m = await self.coverage.matrix(ws)
            attack: Dict[str, Any] = {"dataset_version": m["dataset_version"], "total": m["total"], **m["summary"]}
        except Exception as exc:
            attack = {"unavailable": str(exc)[:200]}
        health = await self.db.fetchall("SELECT health_status, COUNT(*) AS n FROM px_connectors WHERE workspace_id=? AND enabled=1 GROUP BY health_status", (ws,))
        return {
            "active_campaigns": await one("SELECT COUNT(*) AS n FROM px_campaign_profiles p JOIN cg_campaigns c ON c.campaign_id=p.campaign_id WHERE p.workspace_id=? AND c.status='active'", ws),
            "registered_controls": await one("SELECT COUNT(*) AS n FROM px_controls WHERE workspace_id=? AND active=1", ws),
            "validated_controls": await one("SELECT COUNT(*) AS n FROM px_controls WHERE workspace_id=? AND active=1 AND last_validation_at IS NOT NULL", ws),
            "completed_validations": await one("SELECT COUNT(*) AS n FROM px_validations WHERE workspace_id=? AND execution_status='COMPLETED'", ws),
            "running_validations": await one("SELECT COUNT(*) AS n FROM px_validations WHERE workspace_id=? AND execution_status='RUNNING'", ws),
            "detection": eff["detection"], "prevention": eff["prevention"], "latency": eff["latency"], "attack_coverage": attack,
            "open_gaps": await one("SELECT COUNT(*) AS n FROM px_gaps WHERE workspace_id=? AND status NOT IN ('verified_fixed','closed','dismissed','candidate')", ws),
            "candidate_gaps": await one("SELECT COUNT(*) AS n FROM px_gaps WHERE workspace_id=? AND status='candidate'", ws),
            "pending_retests": await one("SELECT COUNT(*) AS n FROM px_gaps WHERE workspace_id=? AND status IN ('ready_for_retest','retest_running')", ws),
            "connector_health": {r["health_status"]: r["n"] for r in health},
            "telemetry_events": await one("SELECT COUNT(*) AS n FROM px_events WHERE workspace_id=?", ws),
            "note": "a null rate means there is no conclusive result yet",
        }


async def scheduler_loop(db: Any, interval: float = 60.0) -> None:                      # pragma: no cover (thin loop around tested methods)
    import asyncio
    p = PurplePlatform(db)
    upkeep_at = 0.0
    while True:
        try:
            await p.schedules.run_due()
            if p.clock() >= upkeep_at:
                upkeep_at = p.clock() + 3600
                await p.maintenance()
        except Exception as exc:
            _log.warning("purple.scheduler_failed", error=str(exc)[:300])
        await asyncio.sleep(max(interval, 10.0))
