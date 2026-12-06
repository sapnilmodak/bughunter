"""SaaS threat modeling API."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission, TenantScope
from siorf.api.routers.saas_intake import intake_scope
from siorf.api.services.record_tenancy import RecordAccess, record_access
from siorf.api.services.saas_intake_service import SaaSIntakeService, get_saas_intake_service
from siorf.api.services.saas_threat_model_service import (
    SaaSThreatModelService,
    get_saas_threat_model_service,
)
from siorf.threat_intel import AttackSyncManager, get_technique_catalog

router = APIRouter(prefix="/api/v1/saas-threat-models", tags=["saas-threat-models"])


class ThreatModelGenerate(BaseModel):
    intake_id: str = Field(..., min_length=1)
    name: Optional[str] = Field(None, max_length=180)
    status: str = Field("draft", pattern="^(draft|review|approved|archived)$")
    use_evidence: bool = Field(
        False,
        description="When true, build the DFD and per-element STRIDE from recorded ASM assets for the intake's domains, not just the intake template.",
    )


@router.get("")
async def list_models(
    intake_id: Optional[str] = Query(None),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    service: SaaSThreatModelService = Depends(get_saas_threat_model_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SAAS_THREAT_MODEL_READ)),
    scope: TenantScope = Depends(intake_scope),
) -> List[Dict[str, Any]]:
    return await service.list_models(intake_id=intake_id, limit=limit, offset=offset, scope=scope)


@router.post("/generate")
async def generate_model(
    payload: ThreatModelGenerate,
    service: SaaSThreatModelService = Depends(get_saas_threat_model_service),
    intake_service: SaaSIntakeService = Depends(get_saas_intake_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SAAS_THREAT_MODEL_CREATE)),
    scope: TenantScope = Depends(intake_scope),
    access: RecordAccess = Depends(record_access),
) -> Dict[str, Any]:
    data =payload.model_dump(exclude_none=True) if hasattr(payload, "model_dump") else payload.dict(exclude_none=True)
    data.pop("use_evidence", None)  # generation flag, not a stored model field
    asm_service = None
    if payload.use_evidence:
        from siorf.api.services.asm_service import get_asm_service
        asm_service = await get_asm_service()
    try:
        return await service.generate_from_intake(
            intake_service=intake_service,
            intake_id=payload.intake_id,
            payload=data,
            user_id=current_user.get("user_id"),
            scope=scope,
            use_evidence=payload.use_evidence,
            asm_service=asm_service,
            access=access,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/{model_id}")
async def get_model(
    model_id: str,
    service: SaaSThreatModelService = Depends(get_saas_threat_model_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SAAS_THREAT_MODEL_READ)),
    scope: TenantScope = Depends(intake_scope),
) -> Dict[str, Any]:
    model = await service.get_model(model_id, scope=scope)
    if not model:
        raise HTTPException(status_code=404, detail="SaaS threat model not found")
    return model

@router.get("/{model_id}/history")
async def get_model_history(
    model_id: str,
    service: SaaSThreatModelService = Depends(get_saas_threat_model_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SAAS_THREAT_MODEL_READ)),
    scope: TenantScope = Depends(intake_scope),
) -> List[Dict[str, Any]]:
    history = await service.get_history(model_id, scope=scope)
    if not history:
        raise HTTPException(status_code=404, detail="SaaS threat model not found")
    return history


@router.get("/{model_id}/freshness")
async def get_model_freshness(
    model_id: str,
    service: SaaSThreatModelService = Depends(get_saas_threat_model_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SAAS_THREAT_MODEL_READ)),
    scope: TenantScope = Depends(intake_scope),
    access: RecordAccess = Depends(record_access),
) -> Dict[str, Any]:
    from siorf.api.services.asm_service import get_asm_service
    asm_service = await get_asm_service()
    try:
        return await service.model_freshness(model_id, asm_service, scope=scope, access=access)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


class ThreatStatusUpdate(BaseModel):
    status: str = Field(..., pattern="^(candidate|validated|refuted|false_positive)$")
    note: Optional[str] = Field(None, max_length=2000)


@router.post("/{model_id}/threats/{threat_id}/status")
async def set_threat_status(
    model_id: str,
    threat_id: str,
    body: ThreatStatusUpdate,
    service: SaaSThreatModelService = Depends(get_saas_threat_model_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SAAS_THREAT_MODEL_CREATE)),
    scope: TenantScope = Depends(intake_scope),
) -> Dict[str, Any]:
    try:
        return await service.set_threat_status(
            model_id, threat_id, body.status, note=body.note,
            actor=current_user.get("user_id"), scope=scope,
        )
    except ValueError as exc:
        detail = str(exc)
        code = 404 if "not found" in detail.lower() else 400
        raise HTTPException(status_code=code, detail=detail) from exc


@router.post("/{model_id}/threats/{threat_id}/validate")
async def validate_threat_live(
    model_id: str,
    threat_id: str,
    service: SaaSThreatModelService = Depends(get_saas_threat_model_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SAAS_THREAT_MODEL_CREATE)),
    scope: TenantScope = Depends(intake_scope),
) -> Dict[str, Any]:
    """Live-validate a threat against its real target. Hard authorized-targets
    gate: an unauthorized target is never contacted. Only generically-runnable
    classes execute; others return a manual-gate outcome."""
    from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository
    from siorf.api.dependencies import get_database
    repo = AuthorizedTargetsRepository(await get_database())
    try:
        return await service.run_threat_validation(
            model_id, threat_id, repo, actor=current_user.get("user_id"), scope=scope,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/mitre-catalog/status")
async def mitre_catalog_status(
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SAAS_THREAT_MODEL_READ)),
) -> Dict[str, Any]:
    catalog = get_technique_catalog()
    return {"source": catalog.source, "technique_count": len(catalog.techniques), "catalog_version": catalog.version}


@router.post("/mitre-catalog/sync")
async def mitre_catalog_sync(
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SAAS_THREAT_MODEL_CREATE)),
) -> Dict[str, Any]:
    """Fetch the full official MITRE ATT&CK Enterprise technique set and cache
    it locally, superseding the small curated fallback catalog for future
    threat-model generation. Safe to call repeatedly; on failure (offline,
    upstream unreachable) the existing cache/curated fallback keeps serving
    requests unaffected."""
    return await AttackSyncManager().sync()


@router.delete("/{model_id}")
async def delete_model(
    model_id: str,
    service: SaaSThreatModelService = Depends(get_saas_threat_model_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SAAS_THREAT_MODEL_DELETE)),
    scope: TenantScope = Depends(intake_scope),
) -> Dict[str, Any]:
    if not await service.delete_model(model_id, scope=scope):
        raise HTTPException(status_code=404, detail="SaaS threat model not found")
    return {"status": "deleted", "model_id": model_id}
