"""Phase 4C API: /api/v1/redteam/validation/* - signed validation module registry, compatibility/prerequisite analysis, validation plans, results and evidence.

Every route: authenticate -> platform permission (validation:read / validation:manage / validation:review) -> workspace membership (`workspace_id` required) -> service, which applies campaign
RBAC and state, tenant-scoped queries and writes a hash-chained audit event. Module review/approval/revocation and trusted publishers are `validation:review` (admin) with segregation of
duties enforced inside the service (the registrant cannot review or approve their own module)."""
from typing import Any, Dict, List, Literal, Optional

import functools

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission
from siorf.api.routers.campaigns import A, Corr, DB, WS, _scope, rate_gate
from siorf.billing.entitlements import require_entitlement
from siorf.campaigns import chain
from siorf.intelligence.errors import IntelligenceError
from siorf.validation.service import ValidationService, validation_for

router = APIRouter(prefix="/api/v1/redteam/validation", tags=["security-validation"], dependencies=[Depends(rate_gate)])
R_V, M_V, A_V = (Depends(require_permission(p)) for p in (Permission.VALIDATION_READ, Permission.VALIDATION_MANAGE, Permission.VALIDATION_REVIEW))
PAGE = Query(50, ge=1, le=500)
OFF = Query(0, ge=0, le=1_000_000)
ENV = Literal["production", "staging", "development", "lab", "isolated_lab"]


def _guard(fn):
    @functools.wraps(fn)
    async def inner(*a, **kw):
        try:
            return await fn(*a, **kw)
        except IntelligenceError as exc:
            raise HTTPException(status_code=exc.status_code, detail=str(exc))
        except chain.ChainConflict as exc:
            raise HTTPException(status_code=409, detail=str(exc))
    return inner


async def get_vs(db=DB) -> ValidationService:
    return validation_for(db)


Vs = Depends(get_vs)


class RegisterBody(BaseModel):
    manifest: Dict[str, Any]
    signature: str = Field(..., min_length=20, max_length=500)
    artifact: str = Field(..., min_length=2, max_length=70_000)


class PublisherBody(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    public_key_pem: str = Field(..., min_length=50, max_length=4000)


class ReviewBody(BaseModel):
    version: str = Field(..., max_length=40)
    verdict: Literal["approve", "reject"]
    comment: str = Field("", max_length=1000)


class ApproveBody(BaseModel):
    version: str = Field(..., max_length=40)
    comment: str = Field("", max_length=1000)


class LifecycleBody(BaseModel):
    version: str = Field(..., max_length=40)
    action: Literal["activate", "deactivate", "deprecate"]
    reason: str = Field("", max_length=500)


class RevokeBody(BaseModel):
    reason: str = Field(..., min_length=1, max_length=500)
    version: Optional[str] = Field(None, max_length=40)


class CompatBody(BaseModel):
    asset_id: str = Field(..., min_length=1, max_length=128)
    finding_id: Optional[str] = Field(None, max_length=128)
    campaign_id: Optional[str] = Field(None, max_length=64)
    environment: ENV = "lab"
    category: Optional[str] = Field(None, max_length=64)
    include_incompatible: bool = False


class PrecondBody(BaseModel):
    module_id: str = Field(..., max_length=64)
    version: Optional[str] = Field(None, max_length=40)
    asset_id: str = Field(..., max_length=128)
    finding_id: Optional[str] = Field(None, max_length=128)
    campaign_id: Optional[str] = Field(None, max_length=64)
    environment: ENV = "lab"
    input: Optional[Dict[str, Any]] = None


class InputBody(BaseModel):
    module_id: str = Field(..., max_length=64)
    version: Optional[str] = Field(None, max_length=40)
    input: Any


class PlanItemBody(BaseModel):
    asset_id: str = Field(..., max_length=128)
    module_id: str = Field(..., max_length=64)
    module_version: Optional[str] = Field(None, max_length=40)
    finding_id: Optional[str] = Field(None, max_length=128)
    input: Dict[str, Any] = Field(default_factory=dict)
    update_finding: bool = False


class PlanBody(BaseModel):
    campaign_id: str = Field(..., max_length=64)
    name: str = Field(..., min_length=1, max_length=150)
    environment: ENV = "lab"
    assessment_id: Optional[str] = Field(None, max_length=64)
    items: List[PlanItemBody] = Field(..., min_length=1, max_length=100)


class DecideBody(BaseModel):
    approve: bool
    comment: str = Field("", max_length=1000)


class ReasonBody(BaseModel):
    reason: str = Field("", max_length=500)


class PathPlanBody(BaseModel):
    campaign_id: str = Field(..., max_length=64)
    analysis_id: str = Field(..., max_length=64)
    path_id: str = Field(..., max_length=128)
    environment: ENV = "lab"
    name: Optional[str] = Field(None, max_length=150)


# ------------------------------------------------------------------ overview + publishers
@router.get("/overview")
@_guard
async def overview(workspace_id: str = WS, user=R_V, db=DB, vs: ValidationService = Vs):
    return await vs.overview(await _scope(user, workspace_id, db), A(user))


@router.get("/publishers")
@_guard
async def publishers(workspace_id: str = WS, user=R_V, db=DB, vs: ValidationService = Vs):
    return {"items": await vs.list_publishers(await _scope(user, workspace_id, db))}


@router.post("/publishers", status_code=201)
@_guard
async def add_publisher(body: PublisherBody, workspace_id: str = WS, user=A_V, db=DB, vs: ValidationService = Vs, corr: str = Corr):
    return await vs.add_publisher(await _scope(user, workspace_id, db), A(user), body.name, body.public_key_pem, corr)


@router.post("/publishers/{publisher_id}/revoke")
@_guard
async def revoke_publisher(publisher_id: str, body: RevokeBody, workspace_id: str = WS, user=A_V, db=DB, vs: ValidationService = Vs, corr: str = Corr):
    return await vs.revoke_publisher(await _scope(user, workspace_id, db), A(user), publisher_id, body.reason, corr)


# ------------------------------------------------------------------ modules
@router.get("/modules")
@_guard
async def list_modules(workspace_id: str = WS, q: Optional[str] = Query(None, max_length=100), category: Optional[str] = None, status: Optional[str] = None, risk: Optional[str] = None,
                       platform: Optional[str] = None, asset_type: Optional[str] = None, publisher: Optional[str] = None, limit: int = PAGE, offset: int = OFF, user=R_V, db=DB, vs: ValidationService = Vs):
    return await vs.list_modules(await _scope(user, workspace_id, db), q, category, status, risk, platform, asset_type, publisher, limit, offset)


@router.post("/modules", status_code=201)
@_guard
async def register_module(body: RegisterBody, workspace_id: str = WS, user=M_V, db=DB, vs: ValidationService = Vs, corr: str = Corr):
    return await vs.register_module(await _scope(user, workspace_id, db), A(user), body.manifest, body.signature, body.artifact, corr)


@router.get("/modules/{module_id}")
@_guard
async def get_module(module_id: str, workspace_id: str = WS, user=R_V, db=DB, vs: ValidationService = Vs):
    return await vs.get_module(await _scope(user, workspace_id, db), module_id)


@router.get("/modules/{module_id}/versions")
@_guard
async def module_versions(module_id: str, workspace_id: str = WS, user=R_V, db=DB, vs: ValidationService = Vs):
    return await vs.list_versions(await _scope(user, workspace_id, db), module_id)


@router.get("/modules/{module_id}/versions/{version}")
@_guard
async def module_version(module_id: str, version: str, workspace_id: str = WS, user=R_V, db=DB, vs: ValidationService = Vs):
    return await vs.get_version(await _scope(user, workspace_id, db), module_id, version)


@router.post("/modules/{module_id}/versions/{version}/verify")
@_guard
async def verify_version(module_id: str, version: str, workspace_id: str = WS, user=R_V, db=DB, vs: ValidationService = Vs, corr: str = Corr):
    return await vs.verify_version(await _scope(user, workspace_id, db), module_id, version, A(user).user_id, corr)


@router.post("/modules/{module_id}/review")
@_guard
async def review_module(module_id: str, body: ReviewBody, workspace_id: str = WS, user=A_V, db=DB, vs: ValidationService = Vs, corr: str = Corr):
    return await vs.review(await _scope(user, workspace_id, db), A(user), module_id, body.version, body.verdict, body.comment, corr)


@router.post("/modules/{module_id}/approve")
@_guard
async def approve_module(module_id: str, body: ApproveBody, workspace_id: str = WS, user=A_V, db=DB, vs: ValidationService = Vs, corr: str = Corr):
    return await vs.approve(await _scope(user, workspace_id, db), A(user), module_id, body.version, body.comment, corr)


@router.post("/modules/{module_id}/lifecycle")
@_guard
async def module_lifecycle(module_id: str, body: LifecycleBody, workspace_id: str = WS, user=A_V, db=DB, vs: ValidationService = Vs, corr: str = Corr):
    ws, a = await _scope(user, workspace_id, db), A(user)
    fn = {"activate": lambda: vs.activate(ws, a, module_id, body.version, corr), "deactivate": lambda: vs.deactivate(ws, a, module_id, body.version, body.reason, corr),
          "deprecate": lambda: vs.deprecate(ws, a, module_id, body.version, body.reason, corr)}[body.action]
    return await fn()


@router.post("/modules/{module_id}/revoke")
@_guard
async def revoke_module(module_id: str, body: RevokeBody, workspace_id: str = WS, user=A_V, db=DB, vs: ValidationService = Vs, corr: str = Corr):
    return await vs.revoke(await _scope(user, workspace_id, db), A(user), module_id, body.reason, body.version, corr)


# ------------------------------------------------------------------ compatibility / preconditions / input
@router.post("/compatibility")
@_guard
async def compatibility(body: CompatBody, workspace_id: str = WS, user=R_V, db=DB, vs: ValidationService = Vs):
    return await vs.compatibility(await _scope(user, workspace_id, db), A(user), body.asset_id, body.finding_id, body.environment, body.campaign_id, body.category, body.include_incompatible)


@router.post("/preconditions")
@_guard
async def preconditions(body: PrecondBody, workspace_id: str = WS, user=R_V, db=DB, vs: ValidationService = Vs):
    return await vs.analyze_preconditions(await _scope(user, workspace_id, db), A(user), body.module_id, body.version, body.asset_id, body.finding_id, body.campaign_id, body.environment, body.input)


@router.post("/validate-input")
@_guard
async def validate_input_route(body: InputBody, workspace_id: str = WS, user=R_V, db=DB, vs: ValidationService = Vs):
    return await vs.validate_module_input(await _scope(user, workspace_id, db), body.module_id, body.version, body.input)


# ------------------------------------------------------------------ plans
@router.post("/plans", status_code=201)
@_guard
async def create_plan(body: PlanBody, workspace_id: str = WS, user=M_V, db=DB, vs: ValidationService = Vs, corr: str = Corr):
    return await vs.create_plan(await _scope(user, workspace_id, db), A(user), body.campaign_id, body.name, [i.model_dump() for i in body.items], body.environment, body.assessment_id, corr)


@router.get("/plans")
@_guard
async def list_plans(workspace_id: str = WS, status: Optional[str] = None, campaign_id: Optional[str] = None, limit: int = PAGE, offset: int = OFF, user=R_V, db=DB, vs: ValidationService = Vs):
    return await vs.list_plans(await _scope(user, workspace_id, db), A(user), status, campaign_id, limit, offset)


@router.get("/plans/{plan_id}")
@_guard
async def get_plan(plan_id: str, workspace_id: str = WS, user=R_V, db=DB, vs: ValidationService = Vs):
    return await vs.get_plan(await _scope(user, workspace_id, db), A(user), plan_id)


@router.post("/plans/{plan_id}/validate")
@_guard
async def validate_plan(plan_id: str, workspace_id: str = WS, user=M_V, db=DB, vs: ValidationService = Vs, corr: str = Corr):
    return await vs.validate_plan(await _scope(user, workspace_id, db), A(user), plan_id, corr)


@router.post("/plans/{plan_id}/submit")
@_guard
async def submit_plan(plan_id: str, workspace_id: str = WS, user=M_V, db=DB, vs: ValidationService = Vs, corr: str = Corr):
    return await vs.submit_plan(await _scope(user, workspace_id, db), A(user), plan_id, corr)


@router.post("/plans/{plan_id}/decide")
@_guard
async def decide_plan(plan_id: str, body: DecideBody, workspace_id: str = WS, user=A_V, db=DB, vs: ValidationService = Vs, corr: str = Corr):
    return await vs.decide_plan(await _scope(user, workspace_id, db), A(user), plan_id, body.approve, body.comment, corr)


@router.post("/plans/{plan_id}/cancel")
@_guard
async def cancel_plan(plan_id: str, body: ReasonBody, workspace_id: str = WS, user=M_V, db=DB, vs: ValidationService = Vs, corr: str = Corr):
    return await vs.cancel_plan(await _scope(user, workspace_id, db), A(user), plan_id, body.reason, corr)


@router.post("/plans/{plan_id}/revise", status_code=201)
@_guard
async def revise_plan(plan_id: str, workspace_id: str = WS, user=M_V, db=DB, vs: ValidationService = Vs, corr: str = Corr):
    return await vs.revise_plan(await _scope(user, workspace_id, db), A(user), plan_id, corr)


@router.post("/plans/{plan_id}/execute", dependencies=[Depends(require_entitlement("validation"))])
@_guard
async def execute_plan(plan_id: str, workspace_id: str = WS, user=M_V, db=DB, vs: ValidationService = Vs, corr: str = Corr):
    return await vs.execute_plan(await _scope(user, workspace_id, db), A(user), plan_id, corr)


@router.post("/graph/plan", status_code=201)
@_guard
async def plan_from_path(body: PathPlanBody, workspace_id: str = WS, user=M_V, db=DB, vs: ValidationService = Vs, corr: str = Corr):
    return await vs.plan_from_path(await _scope(user, workspace_id, db), A(user), body.campaign_id, body.analysis_id, body.path_id, body.environment, body.name, corr)


@router.get("/graph/paths/{analysis_id}/{path_id}")
@_guard
async def path_validation(analysis_id: str, path_id: str, workspace_id: str = WS, user=R_V, db=DB, vs: ValidationService = Vs):
    return await vs.path_validation(await _scope(user, workspace_id, db), A(user), analysis_id, path_id)


# ------------------------------------------------------------------ results / evidence / audit
@router.get("/results")
@_guard
async def list_results(workspace_id: str = WS, status: Optional[str] = None, campaign_id: Optional[str] = None, module_id: Optional[str] = None, finding_id: Optional[str] = None,
                       asset_id: Optional[str] = None, limit: int = PAGE, offset: int = OFF, user=R_V, db=DB, vs: ValidationService = Vs):
    return await vs.list_results(await _scope(user, workspace_id, db), A(user), status, campaign_id, module_id, finding_id, asset_id, limit, offset)


@router.get("/results/{result_id}")
@_guard
async def get_result(result_id: str, workspace_id: str = WS, user=R_V, db=DB, vs: ValidationService = Vs):
    return await vs.get_result(await _scope(user, workspace_id, db), A(user), result_id)


@router.get("/results/{result_id}/evidence")
@_guard
async def result_evidence(result_id: str, workspace_id: str = WS, user=R_V, db=DB, vs: ValidationService = Vs):
    return await vs.result_evidence(await _scope(user, workspace_id, db), A(user), result_id)


@router.get("/audit")
@_guard
async def audit(workspace_id: str = WS, event_type: Optional[str] = Query(None, max_length=64), resource_kind: Optional[str] = None, resource_id: Optional[str] = Query(None, max_length=128),
                result: Optional[Literal["success", "failure", "denied"]] = None, actor: Optional[str] = Query(None, max_length=128), q: Optional[str] = Query(None, max_length=100),
                limit: int = Query(100, ge=1, le=500), offset: int = OFF, user=R_V, db=DB, vs: ValidationService = Vs):
    return await vs.audit(await _scope(user, workspace_id, db), A(user), event_type, resource_kind, resource_id, result, actor, q, limit, offset)


@router.get("/audit/verify")
@_guard
async def verify_audit(workspace_id: str = WS, user=R_V, db=DB, vs: ValidationService = Vs):
    return await vs.verify_audit(await _scope(user, workspace_id, db), A(user))
