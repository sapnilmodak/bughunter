"""Command Center overview aggregator.

Fans out (in parallel) to each scan-engine module's own already-existing
list endpoint and normalizes the results into a compact per-zone summary
that the 3D Command Center UI (and its data-grid fallback view) renders
live status badges from.

Deliberately conservative about correctness: a zone the caller lacks
permission for, or whose backing service errors, comes back explicitly
marked `restricted`/`error` rather than silently reporting zero activity -
zero is a real answer ("nothing running"), not a stand-in for "you can't
see this" or "this failed to load".
"""

from __future__ import annotations

import asyncio
import time
from functools import partial
from typing import Any, Callable, Dict, List, Optional, Tuple

from fastapi import APIRouter, Depends, Header, Query

from siorf.api.auth.dependencies import get_current_user_dependency
from siorf.api.auth.rbac import Permission, TenantScope, check_permission, require_tenant_scope
from siorf.api.dependencies import get_database
from siorf.api.services.record_tenancy import RecordAccess
from siorf.api.services.scan_service import ScanService
from siorf.utils.logger import Logger

router = APIRouter(prefix="/api/v1/command-center", tags=["command-center"])
logger = Logger.get_logger(__name__)

# Injected the same way siorf.api.routers.dashboard wires the core scan
# engine - set once from server.py at startup.
_scan_service: Optional[ScanService] = None


def set_scan_service(service: ScanService) -> None:
    global _scan_service
    _scan_service = service


def _attr(item: Any, key: str, default: Any = None) -> Any:
    if isinstance(item, dict):
        return item.get(key, default)
    return getattr(item, key, default)


def _state_value(item: Any) -> str:
    state = _attr(item, "state")
    if hasattr(state, "value"):
        return str(state.value).lower()
    if state is not None:
        return str(state).lower()
    return str(_attr(item, "status", "")).lower()


ACTIVE_STATES = {"running", "pending", "queued", "in_progress", "active", "scanning"}
FAILED_STATES = {"failed", "error", "cancelled", "blocked", "denied"}


def _summarize(items: List[Any]) -> Dict[str, Any]:
    active = failed = completed = 0
    last_activity = 0.0
    for item in items:
        state = _state_value(item)
        if state in ACTIVE_STATES:
            active += 1
        elif state in FAILED_STATES:
            failed += 1
        else:
            completed += 1
        for ts_key in ("updated_at", "created_at", "started_at", "timestamp"):
            ts = _attr(item, ts_key)
            if ts:
                try:
                    last_activity = max(last_activity, float(ts))
                except (TypeError, ValueError):
                    pass
                break
    return {
        "active": active,
        "completed": completed,
        "failed": failed,
        "total": len(items),
        "last_activity_at": last_activity or None,
    }


def _ok(summary: Dict[str, Any]) -> Dict[str, Any]:
    return {"status": "ok", **summary}


def _restricted() -> Dict[str, Any]:
    return {"status": "restricted", "active": 0, "completed": 0, "failed": 0, "total": 0, "last_activity_at": None}


def _unavailable(error: str) -> Dict[str, Any]:
    return {"status": "unavailable", "active": 0, "completed": 0, "failed": 0, "total": 0, "last_activity_at": None, "error": error}


def _tenant_filters(user: Optional[Dict[str, Any]], scope: Optional[TenantScope]) -> Dict[str, Any]:
    """Listing filters of a tenant-owned module: the named workspace, else every workspace the
    caller belongs to (administrators: everything). With no user, nothing."""
    if scope is not None:
        return {"scope": scope}
    user = user or {}
    if str(user.get("role", "")).lower() == "admin":
        return {}
    return {"member_user_id": str(user.get("user_id") or "")}


def _instance_wide(summary: Dict[str, Any]) -> Dict[str, Any]:
    """A zone whose records carry no owner or workspace: its numbers cover the whole instance."""
    return {**_ok(summary), "scope": "instance"}


async def _zone_sast(user: Optional[Dict[str, Any]] = None, scope: Optional[TenantScope] = None) -> Dict[str, Any]:
    from siorf.api.routers.sast import get_sast_service

    items = await (await get_sast_service()).list_scans(limit=200, **_tenant_filters(user, scope))
    return _ok(_summarize(items))


async def _zone_dast(user: Optional[Dict[str, Any]] = None, workspace_id: Optional[str] = None) -> Dict[str, Any]:
    """Counts the scans `user` may list (in `workspace_id` when given)."""
    if not _scan_service:
        return _unavailable("scan service not initialized")
    # Never requesting_user=None: the scan service reads that as "no ownership filter".
    jobs, _total = await _scan_service.list_scans(
        limit=200, offset=0, requesting_user=user or {}, workspace_id=workspace_id
    )
    return _ok(_summarize(jobs))


async def _zone_sca(user: Optional[Dict[str, Any]] = None, scope: Optional[TenantScope] = None) -> Dict[str, Any]:
    from siorf.api.routers.sca import get_sca_service

    items = await (await get_sca_service()).list_scans(limit=200, **_tenant_filters(user, scope))
    return _ok(_summarize(items))


async def _zone_container(user: Optional[Dict[str, Any]] = None, scope: Optional[TenantScope] = None) -> Dict[str, Any]:
    from siorf.api.routers.container import get_container_service

    items = await (await get_container_service()).list_scans(limit=200, **_tenant_filters(user, scope))
    return _ok(_summarize(items))


async def _zone_secrets(user: Optional[Dict[str, Any]] = None, scope: Optional[TenantScope] = None) -> Dict[str, Any]:
    from siorf.api.routers.secrets import get_secrets_service

    items = await (await get_secrets_service()).list_scans(limit=200, **_tenant_filters(user, scope))
    return _ok(_summarize(items))


async def _zone_mobile(user: Optional[Dict[str, Any]] = None, scope: Optional[TenantScope] = None) -> Dict[str, Any]:
    """Counts the scans `user` may list; with no user, none. Without a `scope`, a
    non-administrator's own scans across the workspaces they still belong to."""
    from siorf.api.routers.mobile import _owner_scope, get_mobile_service

    owner_id = _owner_scope(user or {})
    member = owner_id if scope is None and str((user or {}).get("role", "")).lower() != "admin" else None
    items = await (await get_mobile_service()).list_scans(
        limit=200, owner_id=owner_id, scope=scope, member_user_id=member
    )
    return _ok(_summarize(items))


async def _zone_cspm(user: Optional[Dict[str, Any]] = None, scope: Optional[TenantScope] = None) -> Dict[str, Any]:
    from siorf.api.routers.cspm import get_cspm_service

    items = await (await get_cspm_service()).list_scans(limit=200, **_tenant_filters(user, scope))
    return _ok(_summarize(items))


async def _zone_binary(user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Counts the analyses `user` may list (the binary-analysis list route's own rule)."""
    from siorf.api.routers.binary_analysis import _is_admin, get_binary_analysis_service

    user = user or {}
    result = await (await get_binary_analysis_service()).list_analyses(
        limit=200,
        uploaded_by=None if _is_admin(user) else str(user.get("user_id") or ""),
        include_unowned=True,
    )
    items = result.get("items", result) if isinstance(result, dict) else result
    return _ok(_summarize(items))


async def _zone_codeaudit(user: Optional[Dict[str, Any]] = None, scope: Optional[TenantScope] = None) -> Dict[str, Any]:
    from siorf.api.routers.code_audit import get_code_audit_service

    items = await (await get_code_audit_service()).list_audits(limit=200, **_tenant_filters(user, scope))
    return _ok(_summarize(items))


def _record_access(user: Optional[Dict[str, Any]], scope: Optional[TenantScope]) -> RecordAccess:
    """What `user` may list of records owned by a workspace or a user (in `scope` when given)."""
    user = user or {}
    return RecordAccess(
        str(user.get("user_id") or ""), str(user.get("role", "")).lower() == "admin",
        workspace_id=scope.workspace_id if scope else None,
    )


async def _zone_scannerintel(
    user: Optional[Dict[str, Any]] = None, scope: Optional[TenantScope] = None
) -> Dict[str, Any]:
    from siorf.api.services.scanner_modules_service import get_scanner_modules_service

    items = await (await get_scanner_modules_service()).list_runs(limit=200, access=_record_access(user, scope))
    return _ok(_summarize(items))


async def _zone_exploit() -> Dict[str, Any]:
    from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository
    from siorf.storage.database_factory import create_database

    db = create_database()
    await db.connect()
    targets = await AuthorizedTargetsRepository(db).list_targets(active_only=True)
    return _instance_wide({"active": len(targets), "completed": 0, "failed": 0, "total": len(targets), "last_activity_at": None})


async def _zone_purple(user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Counts the runs `user` may list: own, or of a workspace they belong to."""
    from siorf.api.routers.purple_team import _is_admin
    from siorf.api.services.purple_team_service import get_purple_team_service

    user = user or {}
    viewer = None if _is_admin(user) else str(user.get("user_id") or "")
    items = await (await get_purple_team_service()).list_runs(limit=200, viewer=viewer)
    return _ok(_summarize(items))


async def _zone_asm(user: Optional[Dict[str, Any]] = None, scope: Optional[TenantScope] = None) -> Dict[str, Any]:
    from siorf.api.routers.asm import get_asm_service

    service = await get_asm_service()
    access = _record_access(user, scope)
    assets = await service.list_assets(limit=500, access=access)
    alerts = await service.list_alerts(status="open", limit=500, access=access)
    items = assets.get("items", assets) if isinstance(assets, dict) else assets
    open_alerts = alerts.get("items", alerts) if isinstance(alerts, dict) else alerts
    return _ok({"active": len(open_alerts), "completed": len(items) if isinstance(items, list) else 0, "failed": 0, "total": len(items) if isinstance(items, list) else 0, "last_activity_at": None})


ZoneFetcher = Callable[[], "asyncio.Future[Dict[str, Any]]"]

ZONE_FETCHERS: Dict[str, Tuple[ZoneFetcher, Permission]] = {
    "sast": (_zone_sast, Permission.SAST_READ),
    "dast": (_zone_dast, Permission.SCANS_READ),
    "sca": (_zone_sca, Permission.SCA_READ),
    "container": (_zone_container, Permission.CONTAINER_READ),
    "secrets": (_zone_secrets, Permission.SECRETS_READ),
    "mobile": (_zone_mobile, Permission.MOBILE_READ),
    "cspm": (_zone_cspm, Permission.CSPM_READ),
    "binary": (_zone_binary, Permission.SCANS_READ),
    "codeaudit": (_zone_codeaudit, Permission.CODE_AUDIT_READ),
    "scannerintel": (_zone_scannerintel, Permission.SCANS_READ),
    "exploit": (_zone_exploit, Permission.AUTHORIZED_TARGETS_READ),
    "purple": (_zone_purple, Permission.SCANS_READ),
}


async def _fetch_zone(zone_id: str, fetcher: ZoneFetcher, permission: Permission, user_permissions: List[str]) -> Tuple[str, Dict[str, Any]]:
    if not check_permission(user_permissions, permission):
        return zone_id, _restricted()
    try:
        return zone_id, await fetcher()
    except Exception as exc:  # noqa: BLE001 - one zone's failure must never break the overview
        logger.warning(f"Command center zone '{zone_id}' failed to load: {exc}")
        return zone_id, _unavailable(str(exc))


@router.get("/overview")
async def get_overview(
    current_user: Dict[str, Any] = Depends(get_current_user_dependency),
    x_workspace_id: Optional[str] = Header(None, alias="X-Workspace-Id"),
    workspace_id: Optional[str] = Query(None, max_length=128, description="Optional workspace scope; membership is enforced"),
    db: Any = Depends(get_database),
) -> Dict[str, Any]:
    """Per-zone live summary for every Command Center pod plus the ASM core.
    Per-zone failures/permission gaps are reported inline via each zone's
    `status` field; the only request-level refusal is naming a workspace the
    caller is not a member of (403).

    The sast, sca, container, secrets, cspm, codeaudit, dast, mobile, binary,
    purple and scannerintel zones and the asm core count only what the caller may
    list; a named workspace additionally narrows all of those but binary and
    purple. The exploit zone's records have no owner or workspace: it counts the
    whole instance and says so (``"scope": "instance"``)."""
    user_permissions = current_user.get("permissions", [])
    started = time.time()

    # Non-strings are the untouched Header()/Query() defaults of a direct call.
    named = [v.strip() for v in (x_workspace_id, workspace_id) if isinstance(v, str) and v.strip()]
    scope = await require_tenant_scope(current_user, named[0], None, db) if named else None

    fetchers = {
        **ZONE_FETCHERS,
        "dast": (partial(_zone_dast, current_user, scope.workspace_id if scope else None), Permission.SCANS_READ),
        "mobile": (partial(_zone_mobile, current_user, scope), Permission.MOBILE_READ),
        **{
            zone_id: (partial(ZONE_FETCHERS[zone_id][0], current_user, scope), ZONE_FETCHERS[zone_id][1])
            for zone_id in ("sast", "sca", "container", "secrets", "cspm", "codeaudit", "scannerintel")
        },
        "binary": (partial(_zone_binary, current_user), Permission.SCANS_READ),
        "purple": (partial(_zone_purple, current_user), Permission.SCANS_READ),
    }
    zone_results = await asyncio.gather(
        *(_fetch_zone(zone_id, fetcher, permission, user_permissions) for zone_id, (fetcher, permission) in fetchers.items())
    )
    core_zone_id, core_summary = await _fetch_zone(
        "asm", partial(_zone_asm, current_user, scope), Permission.ASM_READ, user_permissions
    )

    return {
        "zones": dict(zone_results),
        "core": {core_zone_id: core_summary},
        "generated_at": time.time(),
        "duration_seconds": round(time.time() - started, 3),
    }
