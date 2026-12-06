"""
Authz Diff Router - multi-role authorization matrix replay.

Replays the same endpoint set across multiple authenticated role sessions
(AuthzDiffEngine) to detect broken object/function-level authorization
(IDOR/BOLA), including write methods (POST/PUT/PATCH/DELETE) gated behind an
explicit safe_to_mutate marker per endpoint. Every run is checked against
ScopeEnforcementEngine and AuthorizedTargetsRepository before any request is
sent - the same two-gate pattern already used by the ExploitDB PoC execute
flow - so this never fires against an out-of-scope or unauthorized target.
"""

import time
import uuid
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from pydantic import BaseModel, Field

from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission
from siorf.api.services.record_tenancy import RecordAccess, named_workspace, record_access
from siorf.api.services.scan_tenancy import ensure_tenant_column
from siorf.attack_engine.authz_diff_engine import AuthzDiffEngine, RoleContext
from siorf.core.scope_enforcement_engine import ScopeEnforcementEngine
from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository
from siorf.utils.logger import Logger
from siorf.billing.entitlements import require_entitlement

router = APIRouter(prefix="/api/v1/authz-diff", tags=["authz-diff"])
logger = Logger.get_logger(__name__)

_scope_engine: Optional[ScopeEnforcementEngine] = None


async def get_authz_diff_engine() -> AuthzDiffEngine:
    """FastAPI DI provider, mirrors get_scan_diff_service()."""
    return AuthzDiffEngine()


def _get_scope_engine() -> ScopeEnforcementEngine:
    global _scope_engine
    if _scope_engine is None:
        _scope_engine = ScopeEnforcementEngine(config={"strict_scope": False, "auto_block": True})
    return _scope_engine


async def _get_authorized_targets_repo() -> AuthorizedTargetsRepository:
    from siorf.api.dependencies import get_database

    db = await get_database()
    return AuthorizedTargetsRepository(db)


class RoleCredential(BaseModel):
    name: str
    headers: Dict[str, str] = Field(default_factory=dict)


class EndpointInput(BaseModel):
    url: str
    method: str = "GET"
    safe_to_mutate: bool = False
    revert_body: Optional[Dict[str, Any]] = None
    allow_irreversible_delete: bool = False


class AuthzDiffRunRequest(BaseModel):
    target: str
    scan_id: Optional[str] = None
    endpoints: List[EndpointInput]
    roles: List[RoleCredential]
    similarity_threshold: float = Field(0.85, ge=0.0, le=1.0)
    max_endpoints: int = Field(25, ge=1, le=100)


@router.post("/run", dependencies=[Depends(require_entitlement("authz_diff"))])
async def run_authz_diff(
    body: AuthzDiffRunRequest,
    current_user: Dict[str, Any] = Depends(require_permission(Permission.AUTHZ_DIFF_CREATE)),
    engine: AuthzDiffEngine = Depends(get_authz_diff_engine),
    x_workspace_id: Optional[str] = Header(None, alias="X-Workspace-Id"),
    workspace_id: Optional[str] = Query(None, max_length=128, description="Optional workspace; membership is enforced"),
) -> Dict[str, Any]:
    # Checked before any request is sent to the target.
    tenant_workspace_id = await named_workspace(current_user, x_workspace_id, workspace_id)
    if not body.endpoints:
        raise HTTPException(status_code=400, detail="Provide at least one endpoint")
    if len(body.roles) < 2:
        raise HTTPException(status_code=400, detail="Provide at least two role credentials to diff")

    scope_engine = _get_scope_engine()
    allowed, reason = scope_engine.validate_and_block(body.target)
    if not allowed:
        raise HTTPException(status_code=403, detail=f"Target out of scope: {reason}")
    for endpoint in body.endpoints:
        endpoint_allowed, endpoint_reason = scope_engine.validate_and_block(endpoint.url)
        if not endpoint_allowed:
            raise HTTPException(status_code=403, detail=f"Endpoint out of scope: {endpoint.url} ({endpoint_reason})")

    authorized_targets_repo = await _get_authorized_targets_repo()
    is_authorized, _ = await authorized_targets_repo.is_authorized(body.target)
    if not is_authorized:
        raise HTTPException(status_code=403, detail=f"Target not in authorized_targets: {body.target}")

    engine.config["similarity_threshold"] = body.similarity_threshold
    engine.config["max_endpoints"] = body.max_endpoints

    roles = [RoleContext(name=role.name, headers=role.headers) for role in body.roles]
    endpoints = [endpoint.model_dump() for endpoint in body.endpoints]

    try:
        result = await engine.run(endpoints, roles)
    except Exception as exc:  # noqa: BLE001
        logger.error(f"Authz diff run failed: {exc}", exc_info=True)
        raise HTTPException(status_code=500, detail="Authz diff run failed. Please check logs.")
    finally:
        await engine.close()

    run_id = f"authz-diff-{uuid.uuid4().hex[:12]}"
    now = time.time()
    response = {
        "run_id": run_id,
        "scan_id": body.scan_id,
        "target": body.target,
        **result,
        "created_at": now,
    }

    try:
        from siorf.api.dependencies import get_database
        import json

        db = await get_database()
        await ensure_tenant_column(db, "authz_diff_runs")
        await db.execute(
            """
            INSERT INTO authz_diff_runs (
                run_id, scan_id, target, roles_json, endpoints_tested,
                methods_tested, finding_count, matrix_json, created_by, created_at, tenant_workspace_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                run_id,
                body.scan_id,
                body.target,
                json.dumps([role.name for role in body.roles]),
                result.get("statistics", {}).get("endpoints_tested", 0),
                json.dumps(result.get("statistics", {}).get("methods_tested", [])),
                result.get("statistics", {}).get("finding_count", 0),
                json.dumps(result.get("matrix", [])),
                current_user.get("user_id"),
                now,
                tenant_workspace_id,
            ),
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning(f"Failed to persist authz diff run (returning uncached result): {exc}")

    return response


@router.get("/runs")
async def list_authz_diff_runs(
    scan_id: Optional[str] = Query(None),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.AUTHZ_DIFF_READ)),
    access: RecordAccess = Depends(record_access),
) -> List[Dict[str, Any]]:
    from siorf.api.dependencies import get_database

    db = await get_database()
    await ensure_tenant_column(db, "authz_diff_runs")
    clauses, params = access.sql()
    if scan_id:
        clauses.append("scan_id = ?")
        params.append(scan_id)
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    return await db.fetchall(
        "SELECT run_id, scan_id, target, endpoints_tested, methods_tested, finding_count, created_at "
        f"FROM authz_diff_runs{where} ORDER BY created_at DESC LIMIT ? OFFSET ?",
        tuple(params + [limit, offset]),
    )


@router.get("/runs/{run_id}")
async def get_authz_diff_run(
    run_id: str,
    current_user: Dict[str, Any] = Depends(require_permission(Permission.AUTHZ_DIFF_READ)),
    access: RecordAccess = Depends(record_access),
) -> Dict[str, Any]:
    from siorf.api.dependencies import get_database
    import json

    db = await get_database()
    await ensure_tenant_column(db, "authz_diff_runs")
    row = await db.fetchone("SELECT * FROM authz_diff_runs WHERE run_id = ?", (run_id,))
    if not row or not access.allows(row["tenant_workspace_id"], row["created_by"]):
        raise HTTPException(status_code=404, detail=f"Authz diff run {run_id} not found")
    matrix = json.loads(row["matrix_json"]) if row.get("matrix_json") else []
    methods_tested = json.loads(row["methods_tested"]) if row.get("methods_tested") else []
    return {**row, "matrix": matrix, "methods_tested": methods_tested}
