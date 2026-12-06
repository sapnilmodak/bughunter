"""SaaS scope and asset intake API."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from pydantic import BaseModel, Field

from siorf.api.auth.dependencies import get_current_user_dependency, require_permission
from siorf.api.auth.rbac import Permission, TenantScope, require_tenant_scope
from siorf.api.dependencies import get_database
from siorf.api.services.saas_intake_service import SaaSIntakeService, get_saas_intake_service

router = APIRouter(prefix="/api/v1/saas-intake", tags=["saas-intake"])


async def intake_scope(
    x_workspace_id: Optional[str] = Header(None, alias="X-Workspace-Id"),
    workspace_id: Optional[str] = Query(None, max_length=128, description="Tenant workspace; membership is enforced"),
    current_user: Dict[str, Any] = Depends(get_current_user_dependency),
    db: Any = Depends(get_database),
) -> TenantScope:
    """Tenant isolation for intake and discovery routes: membership is always checked. A profile
    or job of another tenant gets the same 404 as one that does not exist."""
    return await require_tenant_scope(current_user, x_workspace_id, workspace_id, db)


class TenantRole(BaseModel):
    name: str = Field(..., min_length=1, max_length=80)
    account_label: Optional[str] = Field(None, max_length=120)
    permissions: List[str] = Field(default_factory=list)
    auth_profile_id: Optional[str] = None


class EnvironmentScope(BaseModel):
    name: str = Field(..., min_length=1, max_length=80)
    base_url: Optional[str] = Field(None, max_length=300)
    data_sensitivity: Optional[str] = Field(None, max_length=80)
    owner: Optional[str] = Field(None, max_length=160)


class TenantScope(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    tenant_id: Optional[str] = Field(None, max_length=160)
    plan: Optional[str] = Field(None, max_length=80)
    data_region: Optional[str] = Field(None, max_length=80)


class DataAsset(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    classification: Optional[str] = Field(None, max_length=80)
    location: Optional[str] = Field(None, max_length=240)
    owner: Optional[str] = Field(None, max_length=160)


class ThirdPartyIntegration(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    type: Optional[str] = Field(None, max_length=80)
    auth_type: Optional[str] = Field(None, max_length=80)
    callback_urls: Optional[str] = Field(None, max_length=1000)


class TrustBoundary(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    source: Optional[str] = Field(None, max_length=160)
    destination: Optional[str] = Field(None, max_length=160)
    controls: Optional[str] = Field(None, max_length=1000)


class AuthMethods(BaseModel):
    password: bool = False
    oauth2: bool = False
    saml_sso: bool = False
    oidc: bool = False
    magic_link: bool = False
    mfa: bool = False
    providers: List[str] = Field(default_factory=list)
    notes: Optional[str] = Field(None, max_length=1000)

class TechStack(BaseModel):
    languages: List[str] = Field(default_factory=list)
    frameworks: List[str] = Field(default_factory=list)
    cloud_providers: List[str] = Field(default_factory=list)
    deployment_models: List[str] = Field(default_factory=list)
    api_styles: List[str] = Field(default_factory=list)
    database_engines: List[str] = Field(default_factory=list)
    messaging: List[str] = Field(default_factory=list)
    storage: List[str] = Field(default_factory=list)
    ci_cd_tools: List[str] = Field(default_factory=list)


class TestingBoundaries(BaseModel):
    in_scope: List[str] = Field(default_factory=list)
    out_of_scope: List[str] = Field(default_factory=list)
    allowed_test_types: List[str] = Field(default_factory=list)
    blocked_test_types: List[str] = Field(default_factory=list)
    safe_words: List[str] = Field(default_factory=list)
    contact: Optional[str] = Field(None, max_length=240)


class RateLimits(BaseModel):
    max_requests_per_second: float = Field(0, ge=0)
    max_concurrency: int = Field(1, ge=1)
    test_window: Optional[str] = Field(None, max_length=160)
    notes: Optional[str] = Field(None, max_length=1000)


class ApprovalGates(BaseModel):
    written_authorization: bool = False
    production_testing_allowed: bool = False
    manual_poc_required: bool = True
    destructive_testing_allowed: bool = False
    approval_ticket: Optional[str] = Field(None, max_length=160)
    approvers: List[str] = Field(default_factory=list)


class EvidenceRequirements(BaseModel):
    request_response: bool = True
    screenshots: bool = True
    role_matrix: bool = True
    audit_log_correlation: bool = False
    manual_reproduction_steps: bool = True
    required_fields: List[str] = Field(default_factory=list)


class SaaSIntakeCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=160)
    status: str = Field("draft", pattern="^(draft|ready|active|paused|completed)$")
    domains: List[str] = Field(default_factory=list)
    subdomains: List[str] = Field(default_factory=list)
    api_endpoints: List[str] = Field(default_factory=list)
    mobile_api_endpoints: List[str] = Field(default_factory=list)
    cloud_assets: List[str] = Field(default_factory=list)
    tech_stack: TechStack = Field(default_factory=TechStack)
    environments: List[EnvironmentScope] = Field(default_factory=list)
    tenants: List[TenantScope] = Field(default_factory=list)
    data_assets: List[DataAsset] = Field(default_factory=list)
    third_party_integrations: List[ThirdPartyIntegration] = Field(default_factory=list)
    trust_boundaries: List[TrustBoundary] = Field(default_factory=list)
    tenant_roles: List[TenantRole] = Field(default_factory=list)
    auth_methods: AuthMethods = Field(default_factory=AuthMethods)
    testing_boundaries: TestingBoundaries = Field(default_factory=TestingBoundaries)
    rate_limits: RateLimits = Field(default_factory=RateLimits)
    approval_gates: ApprovalGates = Field(default_factory=ApprovalGates)
    evidence_requirements: EvidenceRequirements = Field(default_factory=EvidenceRequirements)
    notes: Optional[str] = Field(None, max_length=4000)


class SaaSIntakeUpdate(SaaSIntakeCreate):
    name: Optional[str] = Field(None, min_length=1, max_length=160)


def _dump_model(payload: BaseModel) -> Dict[str, Any]:
    # Only what the caller sent: model defaults (empty lists, "draft") must not overwrite stored values.
    options = {"exclude_unset": True, "exclude_none": True}
    return payload.model_dump(**options) if hasattr(payload, "model_dump") else payload.dict(**options)


@router.get("")
async def list_intakes(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    service: SaaSIntakeService = Depends(get_saas_intake_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SAAS_INTAKE_READ)),
    scope: TenantScope = Depends(intake_scope),
) -> List[Dict[str, Any]]:
    return await service.list_profiles(limit=limit, offset=offset, scope=scope)


@router.post("")
async def create_intake(
    payload: SaaSIntakeCreate,
    service: SaaSIntakeService = Depends(get_saas_intake_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SAAS_INTAKE_CREATE)),
    scope: TenantScope = Depends(intake_scope),
) -> Dict[str, Any]:
    return await service.create_profile(_dump_model(payload), user_id=current_user.get("user_id"), scope=scope)


@router.get("/{intake_id}")
async def get_intake(
    intake_id: str,
    service: SaaSIntakeService = Depends(get_saas_intake_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SAAS_INTAKE_READ)),
    scope: TenantScope = Depends(intake_scope),
) -> Dict[str, Any]:
    intake = await service.get_profile(intake_id, scope=scope)
    if not intake:
        raise HTTPException(status_code=404, detail="SaaS intake profile not found")
    return intake


@router.put("/{intake_id}")
async def update_intake(
    intake_id: str,
    payload: SaaSIntakeUpdate,
    service: SaaSIntakeService = Depends(get_saas_intake_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SAAS_INTAKE_UPDATE)),
    scope: TenantScope = Depends(intake_scope),
) -> Dict[str, Any]:
    intake = await service.update_profile(
        intake_id, _dump_model(payload), user_id=current_user.get("user_id"), scope=scope
    )
    if not intake:
        raise HTTPException(status_code=404, detail="SaaS intake profile not found")
    return intake


@router.delete("/{intake_id}")
async def delete_intake(
    intake_id: str,
    service: SaaSIntakeService = Depends(get_saas_intake_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SAAS_INTAKE_DELETE)),
    scope: TenantScope = Depends(intake_scope),
) -> Dict[str, Any]:
    if not await service.delete_profile(intake_id, scope=scope):
        raise HTTPException(status_code=404, detail="SaaS intake profile not found")
    return {"status": "deleted", "intake_id": intake_id}
