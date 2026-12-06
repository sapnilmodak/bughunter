"""CVE/NVD/OSV-derived template library API.

Search/browse the DB-backed CVE template corpus (Tier 1 metadata rows +
Tier 2 active YAML verification templates) and trigger/poll background
generation runs. See siorf/intel/cve_template_generator.py for how rows are
produced and siorf/storage/cve_template_repository.py for persistence.
"""

import asyncio
import time
import uuid
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Query

from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission
from siorf.durable_queue.authz import actor
from siorf.durable_queue.runtime import get_queue, launch
from siorf.intel.cve_template_generator import CveTemplateGenerator
from siorf.storage.cve_template_repository import CveTemplateRepository
from siorf.storage.shared_db import shared_database
from siorf.utils.logger import Logger

router = APIRouter(prefix="/api/v1/cve-templates", tags=["cve-templates"])
logger = Logger.get_logger(__name__)

_db = None
_repo: Optional[CveTemplateRepository] = None


async def _get_db():
    global _db, _repo
    if _db is None:
        db = shared_database()
        await db.connect()                      # safe to call from several requests at once
        # publish _db last: a concurrent request treats a set _db as "everything is ready"
        _repo = CveTemplateRepository(db)
        _db = db
    return _db


@router.get("")
async def search_cve_templates(
    q: Optional[str] = Query(None, description="Free-text search over CVE ID/title/description"),
    cve_id: Optional[str] = Query(None, description="Exact CVE ID, e.g. CVE-2021-41773"),
    severity: Optional[str] = Query(None),
    source: Optional[str] = Query(None, description="nvd_recent, osv_all, cisa_kev, custom_json"),
    tier: Optional[str] = Query(None, description="metadata or active"),
    status: Optional[str] = Query(None, description="candidate, active, or rejected"),
    limit: int = Query(50, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CVE_TEMPLATES_READ)),
):
    await _get_db()
    try:
        items, total = await _repo.search(
            q=q, cve_id=cve_id, severity=severity, source=source, tier=tier, status=status,
            limit=limit, offset=offset,
        )
        return {"items": items, "total": total, "limit": limit, "offset": offset}
    except Exception as exc:  # noqa: BLE001
        logger.error(f"CVE template search failed: {exc}", exc_info=True)
        raise HTTPException(status_code=500, detail="CVE template search failed. Please check logs.")


@router.get("/stats")
async def get_cve_template_stats(
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CVE_TEMPLATES_READ)),
):
    await _get_db()
    try:
        return await _repo.stats()
    except Exception as exc:  # noqa: BLE001
        logger.error(f"CVE template stats failed: {exc}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to load CVE template stats. Please check logs.")


@router.get("/sync/runs")
async def list_cve_template_sync_runs(
    limit: int = Query(20, ge=1, le=100),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CVE_TEMPLATES_READ)),
):
    await _get_db()
    try:
        return {"items": await _repo.list_sync_runs(limit=limit)}
    except Exception as exc:  # noqa: BLE001
        logger.error(f"CVE template sync run history failed: {exc}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to load sync run history. Please check logs.")


@router.get("/sync/{run_id}/status")
async def get_cve_template_sync_status(
    run_id: str,
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CVE_TEMPLATES_READ)),
):
    await _get_db()
    try:
        run = await _repo.get_sync_run(run_id)
        if not run:
            raise HTTPException(status_code=404, detail=f"Sync run {run_id} not found")
        return run
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001
        logger.error(f"CVE template sync status failed for {run_id}: {exc}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to load sync status. Please check logs.")


@router.post("/sync", status_code=202)
async def sync_cve_templates(
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CVE_TEMPLATES_SYNC)),
):
    """Starts a background generation run (feed download+normalize, then
    Tier 1/Tier 2 template generation). Progress is tracked in the
    cve_template_sync_runs table, not in memory, so status survives a
    restart and works across workers - poll GET /sync/{run_id}/status."""
    await _get_db()
    run_id = f"cve-tpl-{uuid.uuid4().hex[:12]}"
    generator = CveTemplateGenerator(_db)

    async def _run():
        try:
            await generator.run(run_id=run_id, trigger_source=f"api:{current_user.get('user_id', 'unknown')}")
        except Exception:
            pass  # already logged + recorded on the sync run row by generator.run()

    trigger = f"api:{current_user.get('user_id', 'unknown')}"
    if get_queue() is not None:
        await _repo.create_sync_run(run_id, trigger)  # visible to status polls while it waits
    await launch(
        "cve_templates", run_id, _run,
        {"run_id": run_id, "trigger": trigger,
         "who": actor(current_user, Permission.CVE_TEMPLATES_SYNC.value)},
        owner_id=current_user.get("user_id"), spawn=asyncio.create_task,
    )
    return {
        "run_id": run_id,
        "status": "running",
        "started_at": time.time(),
        "status_url": f"/api/v1/cve-templates/sync/{run_id}/status",
    }


@router.get("/{cve_id}")
async def get_cve_template(
    cve_id: str,
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CVE_TEMPLATES_READ)),
):
    await _get_db()
    try:
        record = await _repo.get(cve_id)
        if not record:
            raise HTTPException(status_code=404, detail=f"CVE template {cve_id} not found")
        return record
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001
        logger.error(f"Failed to get CVE template {cve_id}: {exc}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get CVE template. Please check logs.")
