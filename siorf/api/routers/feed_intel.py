"""Feed intelligence API.

Builds a local CVE/KEV/OSV/custom feed store for scan-time enrichment. These
endpoints only sync metadata and never execute exploit code.
"""

import asyncio
import uuid
from pathlib import Path
from typing import Any, Dict, List

from fastapi import APIRouter, Body, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission
from siorf.config import get_config
from siorf.intel import FeedIntelManager, FeedIntelStore
from siorf.intel.version_matcher import match_product_version_bulk, nvd_cpe_range_evidence
from siorf.utils.logger import Logger

router = APIRouter(prefix="/api/v1/feed-intel", tags=["feed-intel"])
logger = Logger.get_logger(__name__)


class FeedIntelSyncRequest(BaseModel):
    sources: Dict[str, Dict[str, Any]] = Field(default_factory=dict)
    custom_json_urls: List[str] = Field(default_factory=list)
    max_records: int = Field(50000, ge=1, le=1000000)


class FeedIntelLookupRequest(BaseModel):
    ids: List[str] = Field(default_factory=list, description="CVE/GHSA/advisory IDs to look up")


class VersionMatchRequest(BaseModel):
    product: str
    version: str
    cve_ids: List[str] = Field(default_factory=list)


class AdvisoryRangeRequest(BaseModel):
    cve_id: str = Field(pattern=r"^CVE-[0-9]{4}-[0-9]{4,}$", max_length=32)
    product_cpe: str = Field(pattern=r"^cpe:2\.3:[aho]:[a-z0-9_.-]+:[a-z0-9_.-]+$", max_length=180)
    version: str = Field(pattern=r"^[0-9]{1,12}(\.[0-9]{1,12}){0,7}$", max_length=103)


@router.post("/advisory-range-check")
async def advisory_range_check(
    body: AdvisoryRangeRequest,
    user: Dict[str, Any] = Depends(require_permission(Permission.EXPLOITDB_READ)),
):
    store = FeedIntelStore(normalized_path=str(FeedIntelManager(_feed_config()).normalized_path))
    records = await asyncio.to_thread(store.lookup_many, [body.cve_id])
    return nvd_cpe_range_evidence(records[0] if records else {}, body.product_cpe, body.version)


def _feed_config(overrides: Dict[str, Any] | None = None) -> Dict[str, Any]:
    base = dict(get_config().get("feed_intel", {}) or {})
    if overrides:
        base.update({key: value for key, value in overrides.items() if value not in (None, [], {})})
    return base


@router.get("/status")
async def get_feed_intel_status(
    current_user: Dict[str, Any] = Depends(require_permission(Permission.EXPLOITDB_READ)),
):
    try:
        config = _feed_config()
        manager = FeedIntelManager(config=config)
        normalized_path = Path(config.get("normalized_path") or manager.normalized_path)
        manifest_path = Path(config.get("manifest_path") or manager.manifest_path)
        record_count = 0
        generated_at = None
        if normalized_path.exists():
            import json

            data = json.loads(normalized_path.read_text(encoding="utf-8"))
            record_count = int(data.get("record_count", len(data.get("records", {}) or {})))
            generated_at = data.get("generated_at")
        return {
            "enabled": manager.enabled(),
            "auto_sync": manager.auto_sync_enabled(),
            "normalized_path": str(normalized_path),
            "manifest_path": str(manifest_path),
            "record_count": record_count,
            "generated_at": generated_at,
            "sources": config.get("sources", {}),
        }
    except Exception as exc:  # noqa: BLE001
        logger.error(f"Feed intel status failed: {exc}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to load feed intel status")


@router.post("/sync")
async def sync_feed_intel(
    body: FeedIntelSyncRequest = Body(default_factory=FeedIntelSyncRequest),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.EXPLOITDB_SYNC)),
):
    if body.custom_json_urls:
        configured = FeedIntelManager(config=_feed_config()).configured_custom_urls()
        if not set(body.custom_json_urls).issubset(configured):
            raise HTTPException(status_code=422, detail="Custom feed URLs must be configured on the server")
    try:
        config = _feed_config({
            "sync_enabled": True,
            "sources": body.sources,
            "custom_json_urls": body.custom_json_urls,
            "max_records": body.max_records,
        })
        result = await FeedIntelManager(config=config).sync()

        result["reeval_triggered"] = False
        from siorf.config import get_config as get_global_config
        if "reason" not in result and get_global_config().get("reeval.post_sync_enabled", False):
            from siorf.intel.reeval_service import ReevalService
            from siorf.api.dependencies import get_database, get_scan_service

            async def _run_reeval():
                try:
                    db = await get_database()
                    scan_service = get_scan_service()
                    await ReevalService(db, scan_service).reevaluate_after_sync("feed_intel_sync")
                except Exception as reeval_exc:  # noqa: BLE001
                    logger.error(f"Post-sync re-evaluation failed: {reeval_exc}", exc_info=True)

            from siorf.durable_queue.runtime import launch

            await launch(
                "reeval", f"feed_intel_sync-{uuid.uuid4().hex[:12]}", _run_reeval,
                {"trigger": "feed_intel_sync"}, owner_id=current_user.get("user_id"),
                spawn=asyncio.create_task,
            )
            result["reeval_triggered"] = True

        return result
    except Exception as exc:  # noqa: BLE001
        logger.error(f"Feed intel sync failed: {exc}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to sync feed intel")


@router.post("/lookup")
async def lookup_feed_intel(
    body: FeedIntelLookupRequest,
    current_user: Dict[str, Any] = Depends(require_permission(Permission.EXPLOITDB_READ)),
):
    if not body.ids:
        raise HTTPException(status_code=400, detail="Provide at least one ID")
    try:
        config = _feed_config()
        store = FeedIntelStore(normalized_path=str(FeedIntelManager(config).normalized_path))
        return {
            "records": await asyncio.to_thread(store.lookup_many, body.ids),
        }
    except Exception as exc:  # noqa: BLE001
        logger.error(f"Feed intel lookup failed: {exc}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to look up feed intel")


@router.get("/advisories")
async def list_public_advisories(
    limit: int = Query(10, ge=1, le=50),
    offset: int = Query(0, ge=0),
    kev_only: bool = False,
    current_user: Dict[str, Any] = Depends(require_permission(Permission.EXPLOITDB_READ)),
):
    config = _feed_config()
    store = FeedIntelStore(normalized_path=str(FeedIntelManager(config).normalized_path))
    return await asyncio.to_thread(store.public_advisories, limit, offset, kev_only)


@router.get("/reeval-runs")
async def list_reeval_runs(
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.EXPLOITDB_READ)),
):
    """History of post-sync re-evaluation runs (siorf/intel/reeval_service.py)."""
    from siorf.api.dependencies import get_database

    try:
        db = await get_database()
        rows = await db.fetchall(
            "SELECT * FROM reeval_runs ORDER BY started_at DESC LIMIT ? OFFSET ?",
            (limit, offset),
        )
        return rows
    except Exception as exc:  # noqa: BLE001
        logger.error(f"Failed to list reeval runs: {exc}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to list reeval runs")


@router.post("/version-match")
async def version_match(
    body: VersionMatchRequest,
    current_user: Dict[str, Any] = Depends(require_permission(Permission.EXPLOITDB_READ)),
):
    """Match a detected product+version against the affected-version ranges
    of the given CVE IDs (siorf/intel/version_matcher.py). Analyst-facing
    debug/context endpoint - explains why a candidate ExploitDB match was
    scored higher by exploitdb_guided_tester's version-boost logic."""
    if not body.product or not body.version:
        raise HTTPException(status_code=400, detail="Provide both product and version")
    try:
        config = _feed_config()
        records = FeedIntelStore(normalized_path=config.get("normalized_path")).lookup_many(body.cve_ids)
        return {"matches": match_product_version_bulk(body.product, body.version, records)}
    except Exception as exc:  # noqa: BLE001
        logger.error(f"Version match failed: {exc}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to compute version match")

