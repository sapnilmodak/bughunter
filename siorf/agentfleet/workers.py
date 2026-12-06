"""Phase 5 background upkeep. Each pass is idempotent and bounded; a failing step never stops the others and is reported, never swallowed.

  expire_tasks           delivered tasks whose agent never reported by not_after (+grace) become `expired`: an agent that went offline is never recorded as having succeeded
  settle_queue           queued work that can no longer be authorized is closed instead of lingering: agent revoked/not enrolled -> cancelled; policy revoked or its version expired -> rejected
"""
from __future__ import annotations

import asyncio
import logging
import os
from typing import Any, Awaitable, Callable, Dict, List, Optional

logger = logging.getLogger(__name__)


async def settle_queue(fl: Any) -> int:
    now, n = fl._now(), 0
    rows = await fl.db.fetchall("SELECT t.task_id, t.campaign_id, t.workspace_id, t.correlation_id, t.agent_id, t.policy_id, t.policy_version FROM af_tasks t WHERE t.status='queued'")
    for t in rows:
        reason, status = None, None
        a = await fl.db.fetchone("SELECT enrollment_status, revoked_at FROM ro_agents WHERE agent_id=?", (t["agent_id"],))
        if not a or a["enrollment_status"] != "enrolled" or a["revoked_at"]:
            reason, status = "agent is no longer enrolled", "cancelled"
        else:
            p = await fl.db.fetchone("SELECT status FROM af_policies WHERE policy_id=?", (t["policy_id"],))
            v = await fl.db.fetchone("SELECT valid_until FROM af_policy_versions WHERE policy_id=? AND version=?", (t["policy_id"], t["policy_version"]))
            if not p or p["status"] != "active" or not v or v["valid_until"] <= now:
                reason, status = "the authorizing policy was revoked or expired before delivery", "rejected"
        if status:
            await fl.db.execute("UPDATE af_tasks SET status=?, ended_at=?, error=?, row_version=row_version+1 WHERE task_id=? AND status='queued'", (status, now, reason, t["task_id"]))
            await fl._audit(t["workspace_id"], t["campaign_id"], "system:fleet", f"diagnostic.{status}", "task", t["task_id"], "denied", {"stage": "queue upkeep", "reason": reason}, t["correlation_id"])
            n += 1
    return n


async def run_once(db: Any) -> Dict[str, Any]:
    from siorf.agentfleet.service import fleet_for
    fl = fleet_for(db)
    await fl.ensure_schema()
    out: Dict[str, Any] = {"errors": []}
    for name, fn in (("expire_tasks", fl.expire_tasks), ("settle_queue", lambda: settle_queue(fl))):
        try:
            out[name] = await fn()
        except Exception as exc:                                                    # noqa: BLE001 - reported, and the next step still runs
            out["errors"].append(f"{name}: {type(exc).__name__}")
            logger.error("fleet worker step %s failed: %s", name, exc)
    return out


class FleetMaintenance:
    def __init__(self, get_db: Callable[[], Awaitable[Any]], interval_s: Optional[float] = None):
        self.get_db = get_db
        self.interval = float(interval_s or os.getenv("AGENT_FLEET_WORKER_SECONDS", "30"))
        self._task: Optional[asyncio.Task] = None

    async def _loop(self) -> None:
        backoff = 0.0
        while True:
            try:
                res = await run_once(await self.get_db())
                backoff = min(300.0, (backoff or self.interval) * 2) if res["errors"] else 0.0
            except asyncio.CancelledError:
                raise
            except Exception as exc:                                                # noqa: BLE001
                backoff = min(300.0, (backoff or self.interval) * 2)
                logger.error("agent fleet worker pass failed: %s", exc)
            await asyncio.sleep(self.interval + backoff)

    def start(self) -> None:
        if self._task is None:
            self._task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except (asyncio.CancelledError, Exception):
                pass
            self._task = None
