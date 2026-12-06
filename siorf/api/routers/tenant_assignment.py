"""Assign records that have no workspace yet (created before tenant isolation) to one."""

from __future__ import annotations

from typing import Any, Dict, List, Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from siorf.api.auth.dependencies import get_current_user_dependency
from siorf.api.auth.rbac import TenantScope
from siorf.api.routers.saas_intake import intake_scope
from siorf.api.services.tenant_assignment_service import (
    AssignmentError,
    TenantAssignmentService,
    get_tenant_assignment_service,
)

router = APIRouter(prefix="/api/v1/tenant-assignments", tags=["tenant-assignments"])


class RecordRef(BaseModel):
    type: Literal["intake", "ssdlc", "discovery_job", "threat_model", "mobile_scan", "sast_scan", "sca_scan",
                  "secrets_scan", "container_scan", "cspm_scan", "code_audit", "network_discovery",
                  "platform_audit"]
    id: str = Field(..., min_length=1, max_length=200)


class AssignRequest(BaseModel):
    records: List[RecordRef] = Field(..., min_length=1, max_length=500)


# Who may assign what is decided per record by the service (creator, workspace manager or
# platform administrator, plus the record type's write permission).
@router.get("")
async def list_unassigned(
    service: TenantAssignmentService = Depends(get_tenant_assignment_service),
    current_user: Dict[str, Any] = Depends(get_current_user_dependency),
    scope: TenantScope = Depends(intake_scope),
) -> Dict[str, Any]:
    try:
        return await service.unassigned(current_user, scope.workspace_id)
    except AssignmentError as exc:
        raise HTTPException(exc.status_code, str(exc)) from exc


@router.post("")
async def assign(
    payload: AssignRequest,
    service: TenantAssignmentService = Depends(get_tenant_assignment_service),
    current_user: Dict[str, Any] = Depends(get_current_user_dependency),
    scope: TenantScope = Depends(intake_scope),
) -> Dict[str, Any]:
    try:
        return await service.assign(current_user, scope.workspace_id, [(r.type, r.id) for r in payload.records])
    except AssignmentError as exc:
        raise HTTPException(exc.status_code, str(exc)) from exc
