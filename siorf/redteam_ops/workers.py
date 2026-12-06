"""Background upkeep for Phase 4B. Every step is idempotent (it re-reads current state, so running twice or after a crash is safe), bounded (limits per pass, per-check timeouts,
retries with backoff in reconcile_revocations) and logged with a per-pass correlation id. `run_once` is what tests call; `OpsMaintenance.start()` loops it inside the API process.

Steps: expire enrollments; sweep sessions (CONNECTED->IDLE->DISCONNECTED, expiry, certificate expiry, campaign no longer active); expire endpoints; controller + endpoint health
checks; certificate expiry warnings (deduplicated per certificate per day); revocation reconciliation; metric gauges."""
from __future__ import annotations

import asyncio
import os
import uuid
from typing import Any, Awaitable, Callable, Dict, Optional

from siorf.campaigns.governance import SYSTEM
from siorf.redteam_ops.agents import DISCONNECT_AFTER, IDLE_AFTER
from siorf.redteam_ops.service import OpsService, ops_for
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)
PER_PASS = 200


async def run_once(db: Any, svc: Optional[OpsService] = None, health: bool = True) -> Dict[str, Any]:
    svc = svc or ops_for(db)
    await svc.ensure_schema()
    corr, now = str(uuid.uuid4()), svc._now()
    out: Dict[str, Any] = {"correlation_id": corr, "enrollments_expired": 0, "sessions": {"idle": 0, "disconnected": 0, "expired": 0, "ended_campaign": 0, "ended_cert": 0},
                           "endpoints_expired": 0, "controllers_checked": 0, "endpoints_checked": 0, "cert_warnings": 0, "errors": []}

    async def step(name: str, coro: Awaitable[Any]) -> Any:
        try:
            return await coro
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            out["errors"].append(f"{name}: {type(exc).__name__}: {str(exc)[:160]}")
            logger.error("redteam ops worker step %s failed (corr=%s): %s", name, corr, exc)

    # ---- enrollments
    async def expire_enrollments() -> None:
        for e in await db.fetchall("SELECT * FROM ro_enrollments WHERE status='pending' AND expires_at<=? LIMIT ?", (now, PER_PASS)):
            await db.execute("UPDATE ro_enrollments SET status='expired' WHERE enrollment_id=? AND status='pending'", (e["enrollment_id"],))
            await svc._cancel_pending_agent(e["workspace_id"], e["agent_id"], "enrollment expired", SYSTEM.user_id)
            await svc._event(e["workspace_id"], e["campaign_id"], SYSTEM.user_id, "enrollment.expired", "enrollment", e["enrollment_id"], "success", {"agent_id": e["agent_id"]}, corr)
            out["enrollments_expired"] += 1
        # agents left 'pending' by an enrollment that already ended (rows written before this was enforced, or a crash between the two updates)
        for a in await db.fetchall("SELECT a.workspace_id, a.agent_id, e.status FROM ro_agents a JOIN ro_enrollments e ON e.enrollment_id=a.enrollment_id "
                                   "WHERE a.enrollment_status='pending' AND e.status IN ('expired','revoked','failed') LIMIT ?", (PER_PASS,)):
            await svc._cancel_pending_agent(a["workspace_id"], a["agent_id"], f"enrollment {a['status']}", SYSTEM.user_id)

    # ---- campaigns that are no longer active invalidate pending enrollments and live sessions
    async def campaign_gate() -> None:
        for c in await db.fetchall("SELECT DISTINCT workspace_id, campaign_id FROM ro_enrollments WHERE status='pending' UNION SELECT DISTINCT workspace_id, campaign_id FROM ro_sessions "
                                   "WHERE connection_status IN ('REGISTERED','CONNECTING','CONNECTED','IDLE') LIMIT ?", (PER_PASS,)):
            try:
                camp = await svc.cg._load(c["workspace_id"], c["campaign_id"])
                status = camp["status"]
            except Exception:
                status = "missing"
            if status == "active":
                continue
            for e in await svc._revoke_pending_enrollments(c["workspace_id"], "campaign_id", c["campaign_id"], f"campaign is {status}", SYSTEM.user_id):
                await svc._event(e["workspace_id"], c["campaign_id"], SYSTEM.user_id, "enrollment.invalidated", "enrollment", e["enrollment_id"], "success", {"reason": f"campaign is {status}"}, corr)
            n = await svc._end_sessions(c["workspace_id"], "campaign_id", c["campaign_id"], "REVOKED", f"campaign is {status}", SYSTEM.user_id, corr)
            out["sessions"]["ended_campaign"] += n

    async def sweep_sessions() -> None:
        for s in await db.fetchall("SELECT * FROM ro_sessions WHERE connection_status IN ('CONNECTED','IDLE','DISCONNECTED') LIMIT ?", (PER_PASS * 5,)):
            ws, state = s["workspace_id"], s["connection_status"]
            cert = await db.fetchone("SELECT status,not_after FROM cg_agent_certs WHERE workspace_id=? AND serial=?", (ws, s["cert_serial"]))
            if not cert or cert["status"] == "revoked":
                out["sessions"]["ended_cert"] += int(await svc._set_session(ws, s, "REVOKED", "certificate revoked", SYSTEM.user_id, corr)); continue
            if cert["not_after"] <= now:
                out["sessions"]["ended_cert"] += int(await svc._set_session(ws, s, "EXPIRED", "certificate expired", SYSTEM.user_id, corr)); continue
            if s["expiration_time"] <= now:
                out["sessions"]["expired"] += int(await svc._set_session(ws, s, "EXPIRED", "session expired", SYSTEM.user_id, corr)); continue
            age = now - (s["last_seen_at"] or s["created_at"])
            if state == "CONNECTED" and age > IDLE_AFTER:
                out["sessions"]["idle"] += int(await svc._set_session(ws, s, "IDLE", f"no heartbeat for {int(age)}s", SYSTEM.user_id, corr))
            elif state == "IDLE" and age > DISCONNECT_AFTER:
                out["sessions"]["disconnected"] += int(await svc._set_session(ws, s, "DISCONNECTED", f"no heartbeat for {int(age)}s", SYSTEM.user_id, corr))

    async def expire_endpoints() -> None:
        for e in await db.fetchall("SELECT * FROM ro_endpoints WHERE status IN ('registered','active','inactive') AND expires_at IS NOT NULL AND expires_at<=? LIMIT ?", (now, PER_PASS)):
            await db.execute("UPDATE ro_endpoints SET status='expired', updated_at=?, row_version=row_version+1 WHERE endpoint_id=? AND status IN ('registered','active','inactive')", (now, e["endpoint_id"]))
            await svc._end_sessions(e["workspace_id"], "endpoint_id", e["endpoint_id"], "EXPIRED", "endpoint expired", SYSTEM.user_id, corr)
            await svc._event(e["workspace_id"], e["campaign_id"], SYSTEM.user_id, "endpoint.expired", "endpoint", e["endpoint_id"], "success", {}, corr)
            out["endpoints_expired"] += 1

    async def health_checks() -> None:
        for c in await db.fetchall("SELECT workspace_id, controller_id FROM ro_controllers WHERE status NOT IN ('REVOKED','STOPPED','REGISTERED','MAINTENANCE') LIMIT ?", (PER_PASS,)):
            await svc.check_controller(c["workspace_id"], c["controller_id"], corr=corr)
            out["controllers_checked"] += 1
        for e in await db.fetchall("SELECT workspace_id, endpoint_id FROM ro_endpoints WHERE status='active' LIMIT ?", (PER_PASS,)):
            await svc.check_endpoint(e["workspace_id"], e["endpoint_id"])
            out["endpoints_checked"] += 1

    async def cert_warnings() -> None:
        day = int(now // 86400)
        for c in await db.fetchall("SELECT * FROM ro_certificates WHERE status='active' AND not_after<=? LIMIT ?", (now + 14 * 86400, PER_PASS)):
            state = "expired" if c["not_after"] <= now else "expiring"
            if await db.fetchone("SELECT 1 AS x FROM ro_events WHERE workspace_id=? AND resource_id=? AND event_type=? AND correlation_id=?", (c["workspace_id"], c["cert_id"], f"certificate.{state}", f"cert-{c['cert_id']}-{day}")):
                continue                                                  # one warning per certificate per day
            await svc._event(c["workspace_id"], None, SYSTEM.user_id, f"certificate.{state}", "certificate", c["cert_id"], "failure" if state == "expired" else "success",
                             {"subject": c["subject"], "not_after": c["not_after"], "bound_to": c["bound_to_id"]}, f"cert-{c['cert_id']}-{day}")
            out["cert_warnings"] += 1

    await step("expire_enrollments", expire_enrollments())
    await step("campaign_gate", campaign_gate())
    await step("sweep_sessions", sweep_sessions())
    await step("expire_endpoints", expire_endpoints())
    if health:
        await step("health_checks", health_checks())
    await step("cert_warnings", cert_warnings())
    out["revocations"] = await step("reconcile_revocations", svc.reconcile_revocations())
    await step("metrics", svc.refresh_metrics())
    return out


class OpsMaintenance:
    def __init__(self, get_db: Callable[[], Awaitable[Any]], interval_s: Optional[float] = None):
        self.get_db = get_db
        self.interval = float(interval_s or os.getenv("REDTEAM_OPS_WORKER_SECONDS", "30"))
        self._task: Optional[asyncio.Task] = None

    async def _loop(self) -> None:
        backoff = 0.0
        while True:
            try:
                res = await run_once(await self.get_db())
                if res["errors"]:
                    backoff = min(300.0, (backoff or self.interval) * 2)               # bounded backoff while steps keep failing
                    logger.warning("redteam ops worker: %s", res["errors"])
                else:
                    backoff = 0.0
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                backoff = min(300.0, (backoff or self.interval) * 2)
                logger.error("redteam ops worker pass failed: %s", exc)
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
