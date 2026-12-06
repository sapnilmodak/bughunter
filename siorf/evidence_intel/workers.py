"""Background upkeep for Phase 4E. Each step is idempotent (re-reads state), isolated (one failing step or workspace does not stop the rest), logged with a correlation id, retried with
backoff by the loop, and dead-lettered into the append-only reconcile log after repeated failures. A worker restart loses nothing: exports are claimed by compare-and-swap and
stuck ones are re-queued, checkpoints are idempotent, verification and reconciliation just run again."""
from __future__ import annotations

import asyncio
import os
import uuid
from typing import Any, Awaitable, Callable, Dict, Optional

from siorf.campaigns.governance import Actor
from siorf.evidence_intel.service import EvidenceIntelService, evidence_intel_for
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)
MAX_STEP_FAILURES = 5
SYSTEM = Actor("system:evidence", True, frozenset({"system:admin"}))
_failures: Dict[str, int] = {}


async def run_once(db: Any, svc: Optional[EvidenceIntelService] = None, verify: bool = True, max_artifacts: int = 500) -> Dict[str, Any]:
    svc = svc or evidence_intel_for(db)
    await svc.ensure_schema()
    corr = str(uuid.uuid4())
    out: Dict[str, Any] = {"correlation_id": corr, "errors": [], "dead_lettered": [], "workspaces": 0, "checkpoints_created": 0, "verified": 0, "not_verified": 0, "reconciled": 0, "exports_built": 0}

    async def step(name: str, ws: Optional[str], coro: Awaitable[Any]) -> Any:
        key = f"{name}:{ws or '*'}"
        try:
            r = await coro
            _failures[key] = 0
            return r
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            out["errors"].append(f"{key}: {type(exc).__name__}: {str(exc)[:160]}")
            logger.error("evidence worker step %s failed (corr=%s): %s", key, corr, exc)
            n = _failures.get(key, 0) + 1
            _failures[key] = n
            if n == MAX_STEP_FAILURES:
                out["dead_lettered"].append(key)
                try:
                    await svc._log(ws or "-", "dead_letter", None, "failed", {"step": name, "failures": n, "error": str(exc)[:200]}, corr)
                except Exception:
                    pass
        return None

    await step("requeue_exports", None, svc.requeue_stuck_exports())
    for r in await db.fetchall("SELECT DISTINCT workspace_id FROM cg_artifacts"):
        ws = r["workspace_id"]
        out["workspaces"] += 1
        cp = await step("checkpoint", ws, svc.create_checkpoint(ws, SYSTEM))
        if cp and cp.get("created"):
            out["checkpoints_created"] += 1
        if verify:
            max_age = float(os.getenv("EVIDENCE_VERIFY_INTERVAL_HOURS", "24")) * 3600
            v = await step("verify", ws, svc.verify_all(ws, SYSTEM, max_artifacts, corr, max_age=max_age))
            if v:
                out["verified"] += v["by_status"].get("VERIFIED", 0)
                out["not_verified"] += len(v["not_verified"])
        rc = await step("reconcile", ws, svc.reconcile(ws, SYSTEM, corr))
        if rc:
            out["reconciled"] += rc.get("checked", 0)
    # attack-graph correlation, journal consistency and replay snapshots (per workspace, bounded per pass)
    every = int(os.getenv("EVIDENCE_SNAPSHOT_EVERY", "500"))
    for r in await db.fetchall("SELECT DISTINCT workspace_id FROM cg_campaigns"):
        ws = r["workspace_id"]
        try:
            pairs = await db.fetchall("SELECT DISTINCT analysis_id, path_id FROM vm_edge_validations WHERE workspace_id=? LIMIT 200", (ws,))
        except Exception:
            pairs = []
        for p in pairs:
            res = await step("graph_sync", ws, svc.sync_from_validation(ws, SYSTEM, p["analysis_id"], p["path_id"]))
            out["graph_links_created"] = out.get("graph_links_created", 0) + (res or {}).get("linked", 0)
        for c in await db.fetchall("SELECT campaign_id FROM cg_campaigns WHERE workspace_id=? ORDER BY created_at DESC LIMIT 100", (ws,)):
            cid = c["campaign_id"]
            cons = await step("journal", ws, svc.journal_consistency(ws, SYSTEM, cid))
            if not cons or cons["events"] == 0:
                continue
            if not cons["ok"]:
                out["journal_problems"] = out.get("journal_problems", 0) + 1
                await svc._log(ws, "journal_inconsistent", None, "reported", {"campaign_id": cid, "problems": cons["problems"][:5]}, corr)
                continue
            last = await db.fetchone("SELECT MAX(position) AS p FROM ei_snapshots WHERE workspace_id=? AND campaign_id=?", (ws, cid))
            if cons["events"] - (last["p"] or 0) >= every:
                snap = await step("snapshot", ws, svc.create_snapshot(ws, SYSTEM, cid))
                out["snapshots_created"] = out.get("snapshots_created", 0) + (1 if snap else 0)
    built = await step("exports", None, svc.run_queued_exports(5))
    out["exports_built"] = len([b for b in (built or []) if b.get("status") == "done"])
    await step("expire_exports", None, svc.expire_exports())
    return out


class EvidenceIntelMaintenance:
    def __init__(self, get_db: Callable[[], Awaitable[Any]], interval_s: Optional[float] = None):
        self.get_db = get_db
        self.interval = float(interval_s or os.getenv("EVIDENCE_WORKER_SECONDS", "300"))
        self._task: Optional[asyncio.Task] = None

    async def _loop(self) -> None:
        backoff = 0.0
        while True:
            try:
                res = await run_once(await self.get_db())
                backoff = min(1800.0, (backoff or self.interval) * 2) if res["errors"] else 0.0
                if res["errors"]:
                    logger.warning("evidence worker: %s", res["errors"])
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                backoff = min(1800.0, (backoff or self.interval) * 2)
                logger.error("evidence worker pass failed: %s", exc)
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
