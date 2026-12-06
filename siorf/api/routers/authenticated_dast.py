"""Authenticated DAST login profile and replay export API."""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Response
from pydantic import BaseModel, Field

from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission
from siorf.api.services.authenticated_dast_service import (
    AuthenticatedDastProfileService,
    get_authenticated_dast_profile_service,
)
from siorf.api.services.record_tenancy import RecordAccess, named_workspace, record_access
from siorf.api.services.scanner_modules_service import ScannerModulesService, get_scanner_modules_service
from siorf.discovery.authenticated_dast import build_authenticated_dast_export

router = APIRouter(prefix="/api/v1/authenticated-dast", tags=["authenticated-dast"])


class LoginProfileCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    login_url: str = Field(..., min_length=1)
    username_selector: str = Field(..., min_length=1)
    password_selector: str = Field(..., min_length=1)
    submit_selector: Optional[str] = None
    success_indicator: Optional[str] = None
    username_secret_ref: str = Field(..., min_length=1)
    password_secret_ref: str = Field(..., min_length=1)
    target_scope: Optional[str] = None
    notes: Optional[str] = Field(None, max_length=1000)


@router.get("/profiles")
async def list_profiles(
    service: AuthenticatedDastProfileService = Depends(get_authenticated_dast_profile_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.AUTH_DAST_PROFILE_READ)),
    access: RecordAccess = Depends(record_access),
) -> List[Dict[str, Any]]:
    return await service.list_profiles(access)


@router.post("/profiles")
async def create_profile(
    payload: LoginProfileCreate,
    service: AuthenticatedDastProfileService = Depends(get_authenticated_dast_profile_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.AUTH_DAST_PROFILE_CREATE)),
    x_workspace_id: Optional[str] = Header(None, alias="X-Workspace-Id"),
    workspace_id: Optional[str] = Query(None, max_length=128, description="Optional workspace; membership is enforced"),
) -> Dict[str, Any]:
    tenant_workspace_id = await named_workspace(current_user, x_workspace_id, workspace_id)
    try:
        data = payload.model_dump(exclude_none=True) if hasattr(payload, "model_dump") else payload.dict(exclude_none=True)
        return await service.create_profile(
            data, user_id=current_user.get("user_id"), tenant_workspace_id=tenant_workspace_id
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/profiles/{profile_id}")
async def get_profile(
    profile_id: str,
    service: AuthenticatedDastProfileService = Depends(get_authenticated_dast_profile_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.AUTH_DAST_PROFILE_READ)),
    access: RecordAccess = Depends(record_access),
) -> Dict[str, Any]:
    profile = await service.get_profile(profile_id, access)
    if not profile:
        raise HTTPException(status_code=404, detail="Authenticated DAST profile not found")
    return profile


@router.delete("/profiles/{profile_id}")
async def delete_profile(
    profile_id: str,
    service: AuthenticatedDastProfileService = Depends(get_authenticated_dast_profile_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.AUTH_DAST_PROFILE_DELETE)),
    access: RecordAccess = Depends(record_access),
) -> Dict[str, Any]:
    if not await service.delete_profile(profile_id, access):
        raise HTTPException(status_code=404, detail="Authenticated DAST profile not found")
    return {"status": "deleted", "profile_id": profile_id}


@router.get("/profiles/{profile_id}/replay-bundle")
async def export_profile_replay_bundle(
    profile_id: str,
    service: AuthenticatedDastProfileService = Depends(get_authenticated_dast_profile_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.AUTH_DAST_REPLAY_EXPORT)),
    access: RecordAccess = Depends(record_access),
) -> Response:
    bundle = await service.build_profile_replay_bundle(profile_id, access)
    if not bundle:
        raise HTTPException(status_code=404, detail="Authenticated DAST profile not found")
    return Response(
        content=json.dumps(bundle, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="authenticated-dast-profile-{profile_id}.replay.json"'},
    )


@router.get("/runs/{run_id}/replay-export")
async def export_run_replay_bundle(
    run_id: str,
    service: ScannerModulesService = Depends(get_scanner_modules_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.AUTH_DAST_REPLAY_EXPORT)),
    access: RecordAccess = Depends(record_access),
) -> Response:
    run = await service.get_run(run_id, access)
    if not run:
        raise HTTPException(status_code=404, detail="Scanner module run not found")
    if run.get("module_id") != "authenticated-browser-dast":
        raise HTTPException(status_code=409, detail="Run is not an authenticated browser DAST run")
    results = run.get("results") or {}
    summary = results.get("execution_summary") or {}
    login = summary.get("login_evidence") or {}
    metadata = login.get("metadata") or {}
    replay_bundle = metadata.get("session_replay_bundle") or metadata.get("session_replay") or {}
    role_bundles = summary.get("role_sessions") or ([replay_bundle] if replay_bundle else [])
    export = build_authenticated_dast_export(
        scan_id=run_id,
        target=run.get("target", ""),
        role_bundles=role_bundles,
        role_diff_evidence=summary.get("role_diff_evidence") or [],
    )
    export["crawl_coverage"] = summary.get("crawl_coverage") or {}
    export["attack_coverage"] = summary.get("attack_coverage") or {}
    export["attack_coverage_matrix"] = summary.get("attack_coverage_matrix") or []
    return Response(
        content=json.dumps(export, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="authenticated-dast-run-{run_id}.replay.json"'},
    )
