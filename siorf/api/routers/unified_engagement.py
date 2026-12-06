"""Unified Engagement API - one place that combines already-run web (DAST),
recon, binary/APK and code-audit artifacts into a single cross-module
attack-path plan.

Read-only and compute-only: it reasons over findings the modules already
produced and NEVER runs an engine or fires an exploit. Every active step in
the returned plan carries an execution gate (admin role, authorized scope,
confirmed finding, operator trigger) and ``auto_executable: false`` - the plan
is a map, not a trigger. See siorf/unified_engagement/gates.py.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Path
from pydantic import BaseModel, Field

from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission, require_tenant_scope
from siorf.api.dependencies import get_database, get_scan_service
from siorf.api.services.record_tenancy import RecordAccess, record_access
from siorf.unified_engagement.execution import ExecutionRequestError, ExecutionRequestService
from siorf.unified_engagement.service import UnifiedEngagementService

router = APIRouter(prefix="/api/v1/unified-engagement", tags=["unified-engagement"])


class EngagementRequest(BaseModel):
    name: str = Field("Unified engagement", min_length=1, max_length=200)
    scan_ids: List[str] = Field(default_factory=list, description="Web/DAST scan ids to combine")
    recon_ids: List[str] = Field(default_factory=list, description="Recon run ids to combine")
    binary_ids: List[str] = Field(default_factory=list, description="Binary / APK analysis ids to combine")
    audit_ids: List[str] = Field(default_factory=list, description="Code-audit ids to combine")

    def source_count(self) -> int:
        return len(self.scan_ids) + len(self.recon_ids) + len(self.binary_ids) + len(self.audit_ids)


@router.get("/capabilities")
async def capabilities(
    current_user: Dict[str, Any] = Depends(require_permission(Permission.ATTACK_GRAPH_READ)),
) -> Dict[str, Any]:
    """Describe what a unified engagement does - and, explicitly, what it does
    not. Lets the UI state the execution policy without hardcoding it."""
    return {
        "combines": ["dast", "recon", "binary_analysis", "code_audit"],
        "produces": "one cross-module attack-path plan (graph + gated chains)",
        "execution_policy": {
            "auto_execute": False,
            "statement": (
                "This feature never generates or fires shellcode or exploits "
                "and never plans-and-executes on its own. It correlates "
                "findings into a plan; every active step must be triggered by "
                "an operator through its own gated endpoint, with admin role, "
                "authorized scope and a confirmed finding enforced server-side."
            ),
        },
    }


@router.post("/plan")
async def build_plan(
    body: EngagementRequest,
    current_user: Dict[str, Any] = Depends(require_permission(Permission.ATTACK_GRAPH_READ)),
    access: RecordAccess = Depends(record_access),
    scan_service: Any = Depends(get_scan_service),
    db: Any = Depends(get_database),
    x_workspace_id: Optional[str] = Header(None, alias="X-Workspace-Id"),
) -> Dict[str, Any]:
    """Assemble the chosen artifacts into one gated attack-path plan.

    An artifact the caller may not see simply contributes nothing and is
    listed as skipped in ``sources`` - so an empty plan is distinguishable
    from 'nothing selected'. 400 if no source is selected at all.
    """
    if body.source_count() == 0:
        raise HTTPException(status_code=400, detail="Select at least one artifact to combine.")

    # Code audits are workspace-scoped; only require a workspace when audits
    # are part of this engagement.
    scope = None
    if body.audit_ids:
        scope = await require_tenant_scope(current_user, x_workspace_id, None, db)

    svc = UnifiedEngagementService(db, scan_service=scan_service)
    engagement_id = f"eng-{current_user.get('user_id', 'anon')}-{abs(hash(body.name)) % (10**8)}"
    plan = await svc.assemble(
        engagement_id,
        {
            "scan_ids": body.scan_ids,
            "recon_ids": body.recon_ids,
            "binary_ids": body.binary_ids,
            "audit_ids": body.audit_ids,
        },
        requesting_user=current_user,
        access=access,
        scope=scope,
    )
    plan["name"] = body.name
    return plan


# ---------------------------------------------------------------------------
# Per-step execution REQUEST queue (non-firing).
#
# This queue never fires anything. An operator records a request to execute one
# active step; an admin fires it at the module's own Permission.POC_EXECUTE
# endpoint (not here), then records the outcome via mark-executed (itself
# POC_EXECUTE-gated, so only a real executor closes the loop). No auto-chain:
# one request = one step. See siorf/unified_engagement/execution.py.
# ---------------------------------------------------------------------------
class ExecutionRequestBody(BaseModel):
    engagement_id: str = Field(..., min_length=1, max_length=200)
    step: Dict[str, Any] = Field(..., description="The active plan step (finding) to request execution for")


class RejectBody(BaseModel):
    note: Optional[str] = Field(None, max_length=1000)


class MarkExecutedBody(BaseModel):
    result_ref: Optional[Dict[str, Any]] = Field(None, description="Reference to the outcome of the admin's fire (e.g. exploit id, verify id)")


def _map_err(e: ExecutionRequestError) -> HTTPException:
    status = {
        "not_found": 404,
        "forbidden": 403,
        "sod_violation": 403,
        "not_executable": 400,
        "bad_step": 400,
        "bad_state": 409,
    }.get(e.code, 400)
    return HTTPException(status_code=status, detail=str(e))


@router.post("/execution/request")
async def create_execution_request(
    body: ExecutionRequestBody,
    current_user: Dict[str, Any] = Depends(require_permission(Permission.ATTACK_GRAPH_READ)),
    db: Any = Depends(get_database),
    x_workspace_id: Optional[str] = Header(None, alias="X-Workspace-Id"),
) -> Dict[str, Any]:
    """Operator records intent to execute ONE active step. Fires nothing; a
    review-only step is refused (400). The response's ``handoff`` says which
    admin-only (poc:execute) endpoint actually fires it."""
    svc = ExecutionRequestService(db)
    try:
        return await svc.create_request(
            body.engagement_id, body.step,
            requested_by=current_user.get("user_id"),
            workspace_id=(x_workspace_id or "").strip() or None,
        )
    except ExecutionRequestError as e:
        raise _map_err(e)


@router.get("/execution/requests")
async def list_execution_requests(
    engagement_id: Optional[str] = None,
    status: Optional[str] = None,
    current_user: Dict[str, Any] = Depends(require_permission(Permission.ATTACK_GRAPH_READ)),
    db: Any = Depends(get_database),
) -> Dict[str, Any]:
    svc = ExecutionRequestService(db)
    items = await svc.list_requests(engagement_id=engagement_id, status=status)
    return {"requests": items}


@router.post("/execution/requests/{request_id}/cancel")
async def cancel_execution_request(
    request_id: str = Path(..., min_length=1),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.ATTACK_GRAPH_READ)),
    db: Any = Depends(get_database),
) -> Dict[str, Any]:
    """The requester (or an admin) withdraws a still-open request."""
    svc = ExecutionRequestService(db)
    try:
        return await svc.cancel_request(
            request_id,
            actor=current_user.get("user_id"),
            is_admin=(current_user.get("role") == "admin"),
        )
    except ExecutionRequestError as e:
        raise _map_err(e)


@router.post("/execution/requests/{request_id}/reject")
async def reject_execution_request(
    body: RejectBody,
    request_id: str = Path(..., min_length=1),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.POC_EXECUTE)),
    db: Any = Depends(get_database),
) -> Dict[str, Any]:
    """Admin (poc:execute) declines a request."""
    svc = ExecutionRequestService(db)
    try:
        return await svc.reject_request(request_id, actor=current_user.get("user_id"), note=body.note)
    except ExecutionRequestError as e:
        raise _map_err(e)


@router.post("/execution/requests/{request_id}/mark-executed")
async def mark_execution_request_executed(
    body: MarkExecutedBody,
    request_id: str = Path(..., min_length=1),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.POC_EXECUTE)),
    db: Any = Depends(get_database),
) -> Dict[str, Any]:
    """Admin records the outcome AFTER firing the step at the module's own
    poc:execute endpoint. Records audit linkage only - fires nothing. Refuses
    if the executor is the original requester (separation of duties)."""
    svc = ExecutionRequestService(db)
    try:
        return await svc.mark_executed(
            request_id, actor=current_user.get("user_id"), result_ref=body.result_ref
        )
    except ExecutionRequestError as e:
        raise _map_err(e)
