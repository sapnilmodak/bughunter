"""Phase 6 API: /api/v1/attack-intelligence (global ATT&CK reference data) and /api/v1/purple-team/{mappings,threat-profiles} (tenant data)."""
from __future__ import annotations

import functools
from typing import Any, Dict, List, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission
from siorf.api.routers.campaigns import A, DB, WS, _scope, rate_gate
from siorf.intelligence.errors import IntelligenceError
from siorf.purpleops.attack.service import AttackIntelligenceService
from siorf.purpleops.mapping import MappingService
from siorf.purpleops.threats import ThreatProfileService

R, W, AD = (Depends(require_permission(p)) for p in (Permission.PURPLE_READ, Permission.PURPLE_WRITE, Permission.PURPLE_ADMIN))
router = APIRouter(prefix="/api/v1/attack-intelligence", tags=["attack-intelligence"], dependencies=[Depends(rate_gate)])
tenant = APIRouter(prefix="/api/v1/purple-team", tags=["purple-team-intelligence"], dependencies=[Depends(rate_gate)])
Domain = Literal["enterprise-attack", "mobile-attack", "ics-attack"]
DOMAIN = Query("enterprise-attack")
VER = Query(None, max_length=20)
_cache: Dict[int, tuple] = {}


def services(db: Any) -> tuple:
    s = _cache.get(id(db))
    if s is None or s[0].db is not db:
        attack = AttackIntelligenceService(db)
        s = _cache[id(db)] = (attack, MappingService(db, attack), ThreatProfileService(db, attack))
    return s


def _guard(fn):
    @functools.wraps(fn)
    async def inner(*a, **kw):
        try:
            return await fn(*a, **kw)
        except IntelligenceError as exc:
            raise HTTPException(status_code=exc.status_code, detail=str(exc))
    return inner


class SyncBody(BaseModel):
    domain: Domain = "enterprise-attack"
    version: Optional[str] = Field(None, pattern=r"^\d{1,3}\.\d{1,3}$")


class MappingBody(BaseModel):
    subject_kind: str = Field(..., max_length=40)
    subject_id: str = Field(..., min_length=1, max_length=200)
    technique_id: str = Field(..., pattern=r"^T\d{4}(\.\d{3})?$")
    domain: Domain = "enterprise-attack"
    source: Literal["manual", "ai_suggestion", "imported", "rule_metadata"] = "manual"
    methodology: Optional[str] = Field(None, max_length=2000)
    confidence: Literal["low", "medium", "high"] = "low"
    evidence: Optional[List[Dict[str, str]]] = Field(None, max_length=20)


class ReviewBody(BaseModel):
    decision: Literal["verify", "reject"]
    reason: Optional[str] = Field(None, max_length=500)
    methodology: Optional[str] = Field(None, max_length=2000)
    evidence: Optional[List[Dict[str, str]]] = Field(None, max_length=20)
    confidence: Optional[Literal["low", "medium", "high"]] = None


class ProfileBody(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    description: Optional[str] = Field(None, max_length=4000)
    domain: Domain = "enterprise-attack"
    industry: Optional[str] = Field(None, max_length=120)
    technology_categories: List[str] = Field(default_factory=list, max_length=30)
    group_ids: List[str] = Field(default_factory=list, max_length=20)
    campaign_ids: List[str] = Field(default_factory=list, max_length=20)
    manual_techniques: List[Dict[str, str]] = Field(default_factory=list, max_length=100)
    references: List[str] = Field(default_factory=list, max_length=50)


# ====================================================================== ATT&CK reference data
@router.get("/datasets")
@_guard
async def datasets(domain: Optional[Domain] = None, user=R, db=DB):
    return await services(db)[0].datasets(domain)


@router.post("/sync")
@_guard
async def sync(body: SyncBody, user=AD, db=DB):
    attack, mapping, _ = services(db)
    result = await attack.sync(A(user), body.domain, body.version)
    if result["outcome"] in ("imported", "reactivated"):
        result["mapping_revalidation"] = await mapping.revalidate(body.domain)
    return result


@router.get("/tactics")
@_guard
async def tactics(domain: Domain = DOMAIN, version: Optional[str] = VER, user=R, db=DB):
    return await services(db)[0].tactics(domain, version)


@router.get("/techniques")
@_guard
async def techniques(domain: Domain = DOMAIN, version: Optional[str] = VER, q: Optional[str] = Query(None, max_length=100), tactic: Optional[str] = Query(None, max_length=60),
                     platform: Optional[str] = Query(None, max_length=60), subtechniques: Optional[bool] = None, include_inactive: bool = False, limit: int = Query(100, ge=1, le=2000),
                     offset: int = Query(0, ge=0, le=100000), user=R, db=DB):
    return await services(db)[0].techniques(domain, version, q, tactic, platform, subtechniques, include_inactive, limit, offset)


@router.get("/techniques/{technique_id}")
@_guard
async def technique(technique_id: str, domain: Domain = DOMAIN, version: Optional[str] = VER, user=R, db=DB):
    return await services(db)[0].technique(technique_id, domain, version)


@router.get("/groups")
@_guard
async def groups(domain: Domain = DOMAIN, version: Optional[str] = VER, q: Optional[str] = Query(None, max_length=100), limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0), user=R, db=DB):
    return await services(db)[0].entities("intrusion-set", domain, version, q, limit, offset)


@router.get("/campaigns")
@_guard
async def campaigns(domain: Domain = DOMAIN, version: Optional[str] = VER, q: Optional[str] = Query(None, max_length=100), limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0), user=R, db=DB):
    return await services(db)[0].entities("campaign", domain, version, q, limit, offset)


@router.get("/entities/{external_id}")
@_guard
async def entity(external_id: str, domain: Domain = DOMAIN, version: Optional[str] = VER, user=R, db=DB):
    return await services(db)[0].entity(external_id, domain, version)


@router.get("/diff")
@_guard
async def diff(from_version: str = Query(..., max_length=20), to_version: str = Query(..., max_length=20), domain: Domain = DOMAIN, user=R, db=DB):
    return await services(db)[0].diff(domain, from_version, to_version)


# ====================================================================== tenant data
@tenant.get("/mappings")
@_guard
async def list_mappings(workspace_id: str = WS, subject_kind: Optional[str] = None, subject_id: Optional[str] = None, technique_id: Optional[str] = None, status: Optional[str] = None,
                        source: Optional[str] = None, limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0), user=R, db=DB):
    return await services(db)[1].list(await _scope(user, workspace_id, db), subject_kind, subject_id, technique_id, status, source, limit, offset)


@tenant.post("/mappings", status_code=201)
@_guard
async def create_mapping(body: MappingBody, workspace_id: str = WS, user=W, db=DB):
    return await services(db)[1].create(await _scope(user, workspace_id, db), A(user), body.subject_kind, body.subject_id, body.technique_id, body.domain, body.source, body.methodology, body.confidence, body.evidence)


@tenant.get("/mappings/{mapping_id}")
@_guard
async def get_mapping(mapping_id: str, workspace_id: str = WS, user=R, db=DB):
    return await services(db)[1].get(await _scope(user, workspace_id, db), mapping_id)


@tenant.post("/mappings/{mapping_id}/review")
@_guard
async def review_mapping(mapping_id: str, body: ReviewBody, workspace_id: str = WS, user=W, db=DB):
    return await services(db)[1].review(await _scope(user, workspace_id, db), A(user), mapping_id, body.decision, body.reason, body.methodology, body.evidence, body.confidence)


@tenant.get("/threat-profiles")
@_guard
async def list_profiles(workspace_id: str = WS, limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0), user=R, db=DB):
    return await services(db)[2].list(await _scope(user, workspace_id, db), limit, offset)


@tenant.post("/threat-profiles", status_code=201)
@_guard
async def create_profile(body: ProfileBody, workspace_id: str = WS, user=W, db=DB):
    return await services(db)[2].create(await _scope(user, workspace_id, db), A(user), body.model_dump())


@tenant.get("/threat-profiles/{profile_id}")
@_guard
async def get_profile(profile_id: str, workspace_id: str = WS, user=R, db=DB):
    return await services(db)[2].get(await _scope(user, workspace_id, db), profile_id)


@tenant.get("/threat-profiles/{profile_id}/assessment")
@_guard
async def assess_profile(profile_id: str, workspace_id: str = WS, user=R, db=DB):
    return await services(db)[2].assessment(await _scope(user, workspace_id, db), profile_id)
