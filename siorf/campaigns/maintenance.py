"""Background upkeep for campaigns: (1) expire campaigns whose time is up, (2) pause scans that belong to a campaign that is no longer 'active' (suspended, expired,
cancelled, completed), (3) run the evidence integrity job per workspace on a schedule. Every pause is written to the campaign event log; a failed integrity run is written
to the platform audit log by run_integrity_job. `run_once` is what the tests call; `start()` runs it in a loop inside the API process."""
from __future__ import annotations

import asyncio
import json
import os
import time
from typing import Any, Awaitable, Callable, Dict, List, Optional

from siorf.campaigns.governance import SYSTEM
from siorf.campaigns.service import service_for
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)
PauseFn = Callable[[str], Awaitable[Any]]


async def pause_campaign_scans(db: Any, pause: PauseFn, ws: Optional[str] = None, cid: Optional[str] = None, svc: Any = None) -> List[Dict[str, Any]]:
    """Pause every RUNNING scan bound to a campaign that is not active (or just the given campaign). Returns what was paused/failed."""
    svc = svc or service_for(db)
    await svc.ensure_schema()
    out: List[Dict[str, Any]] = []
    try:
        rows = await db.fetchall("SELECT job_id, config FROM scan_jobs WHERE state='running' AND CAST(config AS TEXT) LIKE '%campaign_id%'")
    except Exception as exc:                                    # scan_jobs absent (campaign-only deployment/tests)
        logger.warning("campaign maintenance: cannot read scan_jobs: %s", exc)
        return out
    for r in rows:
        try:
            cfg = r["config"] if isinstance(r["config"], dict) else json.loads(r["config"] or "{}")
        except Exception:
            continue
        job_cid, job_ws = cfg.get("campaign_id"), cfg.get("_workspace_id")
        if not job_cid or not job_ws or (cid and job_cid != cid) or (ws and job_ws != ws):
            continue
        c = await db.fetchone("SELECT status FROM cg_campaigns WHERE workspace_id=? AND campaign_id=?", (job_ws, job_cid))
        status = c["status"] if c else "missing"
        if status == "active":
            continue
        try:
            await pause(r["job_id"])
            ok, err = True, None
        except Exception as exc:
            ok, err = False, f"{type(exc).__name__}: {exc}"[:200]
        if c:
            await svc._emit(job_ws, job_cid, SYSTEM, "scan.paused" if ok else "scan.pause_failed", {"job_id": r["job_id"], "campaign_status": status, "error": err})
        out.append({"job_id": r["job_id"], "campaign_id": job_cid, "paused": ok, "error": err})
    return out


async def run_once(db: Any, pause: PauseFn, integrity_every_hours: float = 24.0, svc: Any = None) -> Dict[str, Any]:
    svc = svc or service_for(db)
    await svc.ensure_schema()
    workspaces = [r["workspace_id"] for r in await db.fetchall("SELECT DISTINCT workspace_id FROM cg_campaigns UNION SELECT DISTINCT workspace_id FROM cg_artifacts")]
    expired = 0
    integrity: List[Dict[str, Any]] = []
    for ws in workspaces:
        expired += await svc.sweep_expired(ws)
        last = await db.fetchone("SELECT MAX(started_at) AS t FROM cg_integrity_runs WHERE workspace_id=?", (ws,))
        has_art = await db.fetchone("SELECT 1 AS x FROM cg_artifacts WHERE workspace_id=?", (ws,))
        if has_art and (not last or not last["t"] or time.time() - last["t"] >= integrity_every_hours * 3600):
            r = await svc.run_integrity_job(ws, SYSTEM)
            integrity.append({"workspace_id": ws, "status": r["status"], "checked": r["checked"], "failed": r["failed"]})
    paused = await pause_campaign_scans(db, pause, svc=svc)
    return {"workspaces": len(workspaces), "expired": expired, "scans": paused, "integrity": integrity}


class CampaignMaintenance:
    def __init__(self, get_db: Callable[[], Awaitable[Any]], pause: PauseFn, interval_s: Optional[float] = None, integrity_hours: Optional[float] = None):
        self.get_db, self.pause = get_db, pause
        self.interval = float(interval_s or os.getenv("CAMPAIGN_MAINTENANCE_SECONDS", "60"))
        self.integrity_hours = float(integrity_hours or os.getenv("CAMPAIGN_INTEGRITY_HOURS", "24"))
        self._task: Optional[asyncio.Task] = None

    async def _loop(self) -> None:
        while True:
            try:
                res = await run_once(await self.get_db(), self.pause, self.integrity_hours)
                if res["expired"] or res["scans"] or any(i["status"] != "passed" for i in res["integrity"]):
                    logger.warning("campaign maintenance: %s", res)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.error("campaign maintenance failed: %s", exc)
            await asyncio.sleep(self.interval)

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
