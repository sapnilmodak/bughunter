"""Continuous validation. A schedule creates validations of an approved scenario inside an approved campaign. Authorization is re-checked at every run with the APPROVER's current permissions.
Only `passive_observation` scenarios start and evaluate by themselves; every other method creates a NOT_STARTED validation that waits for an analyst. Nothing offensive runs unattended."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

from siorf.campaigns.governance import Actor, _err
from siorf.intelligence.errors import IntelligenceError
from siorf.purpleops.base import PXBase
from siorf.purpleops.metrics import PMET

FREQUENCY = {"daily": 86400, "weekly": 7 * 86400, "monthly": 30 * 86400, "on_change": None}
TRIGGERS = ("rule_change", "connector_change", "policy_change")


class ScheduleService(PXBase):
    def __init__(self, db: Any, validations: Any, actor_for: Callable[[str], Any], notify: Optional[Callable] = None, **kw: Any):
        super().__init__(db, **kw)
        self.validations, self.actor_for, self.notify = validations, actor_for, notify

    def _out(self, r: Dict[str, Any]) -> Dict[str, Any]:
        out = {k: v for k, v in r.items() if k != "workspace_id"}
        for k, d in (("control_ids", []), ("triggers", []), ("context", {})):
            out[k] = self.jl(r[k], d)
        return out

    async def create(self, ws: str, actor: Actor, name: str, campaign_id: str, scenario_id: str, target: str, frequency: str, control_ids: Optional[List[str]] = None, asset_id: Optional[str] = None,
                     context: Optional[Dict[str, str]] = None, triggers: Optional[List[str]] = None, window_start_hour: int = 0, window_end_hour: int = 24) -> Dict[str, Any]:
        await self.ensure_schema()
        if frequency not in FREQUENCY:
            raise _err(f"frequency must be one of {list(FREQUENCY)}", 422)
        trig = sorted(set(triggers or []))
        if set(trig) - set(TRIGGERS) or (frequency == "on_change" and not trig):
            raise _err(f"triggers must be from {list(TRIGGERS)} (required for on_change)", 422)
        if not (0 <= window_start_hour < 24 and 0 < window_end_hour <= 24 and window_start_hour != window_end_hour):
            raise _err("execution window hours are UTC, start 0-23, end 1-24", 422)
        if not (name or "").strip():
            raise _err("name is required", 422)
        s = await self.validations.get_scenario(ws, scenario_id)
        if s["status"] != "approved":
            raise _err("only an approved scenario version can be scheduled", 409)
        await self.validations.cg.get_campaign(ws, campaign_id)
        if not actor.admin:
            await self.validations.cg._authorize(ws, campaign_id, actor, "write")
        for c in control_ids or []:
            await self.validations.controls.row(ws, c)
        if (await self.db.fetchone("SELECT COUNT(*) AS n FROM px_schedules WHERE workspace_id=?", (ws,)))["n"] >= 200:
            raise _err("at most 200 schedules per workspace", 422)
        sid = str(uuid.uuid4())
        await self.db.execute("INSERT INTO px_schedules (schedule_id,workspace_id,name,campaign_id,scenario_id,target,control_ids,asset_id,context,frequency,triggers,window_start_hour,window_end_hour,status,created_by,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                              (sid, ws, name.strip()[:200], campaign_id, scenario_id, target[:512], self.js(control_ids or []), asset_id, self.js(context or {}), frequency, self.js(trig), window_start_hour, window_end_hour, "pending_approval", actor.user_id, self._now()))
        return await self.get(ws, sid)

    async def row(self, ws: str, schedule_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        r = await self.db.fetchone("SELECT * FROM px_schedules WHERE workspace_id=? AND schedule_id=?", (ws, schedule_id))
        if not r:
            raise _err("schedule not found", 404)
        return r

    async def get(self, ws: str, schedule_id: str) -> Dict[str, Any]:
        out = self._out(await self.row(ws, schedule_id))
        out["runs"] = await self.db.fetchall("SELECT run_id, outcome, detail, validation_id, ran_at FROM px_schedule_runs WHERE workspace_id=? AND schedule_id=? ORDER BY ran_at DESC LIMIT 100", (ws, schedule_id))
        return out

    async def list(self, ws: str, limit: int = 100, offset: int = 0) -> Dict[str, Any]:
        await self.ensure_schema()
        limit, offset = self.page(limit, offset)
        total = (await self.db.fetchone("SELECT COUNT(*) AS n FROM px_schedules WHERE workspace_id=?", (ws,)))["n"]
        rows = await self.db.fetchall(f"SELECT * FROM px_schedules WHERE workspace_id=? ORDER BY created_at DESC LIMIT {limit} OFFSET {offset}", (ws,))
        return {"items": [self._out(r) for r in rows], "total": total, "limit": limit, "offset": offset}

    async def approve(self, ws: str, actor: Actor, schedule_id: str) -> Dict[str, Any]:
        r = await self.row(ws, schedule_id)
        if r["status"] != "pending_approval":
            raise _err("only a pending schedule can be approved", 409)
        if actor.user_id == r["created_by"]:
            raise _err("the author of a schedule cannot approve it", 403)
        await self.db.execute("UPDATE px_schedules SET status='active', approved_by=?, approved_at=?, next_run_at=? WHERE schedule_id=?", (actor.user_id, self._now(), None if r["frequency"] == "on_change" else self._now(), schedule_id))
        return await self.get(ws, schedule_id)

    async def pause(self, ws: str, actor: Actor, schedule_id: str, paused: bool = True) -> Dict[str, Any]:
        r = await self.row(ws, schedule_id)
        if paused and r["status"] == "active":
            await self.db.execute("UPDATE px_schedules SET status='paused', paused_by=? WHERE schedule_id=?", (actor.user_id, schedule_id))
        elif not paused and r["status"] == "paused" and r["approved_by"]:
            await self.db.execute("UPDATE px_schedules SET status='active', paused_by=NULL, next_run_at=? WHERE schedule_id=?", (None if r["frequency"] == "on_change" else self._now(), schedule_id))
        else:
            raise _err(f"cannot {'pause' if paused else 'resume'} a schedule that is '{r['status']}'", 409)
        return await self.get(ws, schedule_id)

    async def trigger(self, ws: str, trigger: str) -> int:
        """A rule or connector changed: make matching active schedules due now (the run still passes every check)."""
        await self.ensure_schema()
        n = 0
        for r in await self.db.fetchall("SELECT schedule_id, triggers FROM px_schedules WHERE workspace_id=? AND status='active'", (ws,)):
            if trigger in self.jl(r["triggers"], []):
                await self.db.execute("UPDATE px_schedules SET next_run_at=? WHERE schedule_id=?", (self._now(), r["schedule_id"]))
                n += 1
        return n

    async def _record(self, r: Dict[str, Any], outcome: str, detail: str, validation_id: Optional[str] = None) -> Dict[str, Any]:
        await self.db.execute("INSERT INTO px_schedule_runs (run_id,workspace_id,schedule_id,outcome,detail,validation_id,ran_at) VALUES (?,?,?,?,?,?,?)",
                              (str(uuid.uuid4()), r["workspace_id"], r["schedule_id"], outcome, detail[:500], validation_id, self._now()))
        PMET.inc("schedules", outcome)
        if self.notify and outcome in ("awaiting_analyst", "denied", "evaluation_failed", "skipped_concurrency"):
            await self.notify(r, outcome, detail)
        return {"schedule_id": r["schedule_id"], "outcome": outcome, "detail": detail, "validation_id": validation_id}

    async def run_due(self) -> List[Dict[str, Any]]:
        """Called by the scheduler loop. Safe to run from several processes: a due schedule is claimed by moving next_run_at."""
        await self.ensure_schema()
        out: List[Dict[str, Any]] = []
        now = self._now()
        hour = datetime.fromtimestamp(now, timezone.utc).hour
        for r in await self.db.fetchall("SELECT * FROM px_validations WHERE execution_status='RUNNING' AND schedule_id IS NOT NULL AND window_end<=?", (now,)):
            s = await self.db.fetchone("SELECT * FROM px_schedules WHERE schedule_id=?", (r["schedule_id"],))
            try:
                await self.validations.evaluate(r["workspace_id"], await self.actor_for(s["approved_by"]), r["validation_id"])
                out.append(await self._record(s, "completed", "evaluated after the window closed", r["validation_id"]))
            except IntelligenceError as exc:
                out.append(await self._record(s, "evaluation_failed", str(exc), r["validation_id"]))
        for s in await self.db.fetchall("SELECT * FROM px_schedules WHERE status='active' AND next_run_at IS NOT NULL AND next_run_at<=? ORDER BY next_run_at LIMIT 50", (now,)):
            lo, hi = s["window_start_hour"], s["window_end_hour"]
            if not (lo <= hour < hi if lo < hi else hour >= lo or hour < hi):
                continue                                                   # outside the execution window: stays due
            period = FREQUENCY[s["frequency"]]
            claim = await self.db.execute("UPDATE px_schedules SET next_run_at=?, last_run_at=? WHERE schedule_id=? AND status='active' AND next_run_at=?", (None if period is None else now + period, now, s["schedule_id"], s["next_run_at"]))
            if claim.rowcount != 1:
                continue
            ws = s["workspace_id"]
            if await self.db.fetchone("SELECT 1 AS x FROM px_validations WHERE workspace_id=? AND schedule_id=? AND execution_status IN ('NOT_STARTED','RUNNING')", (ws, s["schedule_id"])):
                out.append(await self._record(s, "skipped_duplicate", "the previous validation of this schedule is still open"))
                continue
            if (await self.db.fetchone("SELECT COUNT(*) AS n FROM px_validations WHERE workspace_id=? AND execution_status='RUNNING'", (ws,)))["n"] >= 20:
                out.append(await self._record(s, "skipped_concurrency", "20 validations are already running in this workspace"))
                continue
            vid = None
            try:
                actor = await self.actor_for(s["approved_by"])
                v = await self.validations.create(ws, actor, s["campaign_id"], s["scenario_id"], s["target"], self.jl(s["control_ids"], []), s["asset_id"], self.jl(s["context"], {}), schedule_id=s["schedule_id"])
                vid = v["validation_id"]
                if v["definition"]["method"]["kind"] == "passive_observation":
                    await self.validations.start(ws, actor, vid)
                    out.append(await self._record(s, "started", "passive observation started", vid))
                else:
                    out.append(await self._record(s, "awaiting_analyst", "this method needs a person to perform and start it", vid))
            except IntelligenceError as exc:
                out.append(await self._record(s, "denied", str(exc), vid))
        return out
