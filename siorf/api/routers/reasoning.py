"""Attack-path reasoning API (/api/v1/reasoning). Every route: authenticate -> RBAC -> workspace membership (`workspace_id` required) -> service (every statement scoped by
workspace). Reads need reasoning:read, analyses/simulations/AI need reasoning:analyze, rule approval needs reasoning:review. All POSTs are rate limited per user on top of the
platform limits. AI output is labelled and never written into analysis data."""
from typing import Any, Dict, List, Literal, Optional

import base64
import os
import time
from collections import defaultdict, deque

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, Field

from siorf.api.auth.dependencies import get_current_user_dependency, require_permission
from siorf.api.auth.rbac import Permission, enforce_workspace
from siorf.api.dependencies import get_database
from siorf.intelligence.errors import IntelligenceError
from siorf.reasoning.ai import ReasoningAI, ToolRunner
from siorf.reasoning.service import ReasoningService

_hits: Dict[str, deque] = defaultdict(deque)


async def rate_gate(request: Request, user: Dict[str, Any] = Depends(get_current_user_dependency)) -> None:
    if request.method != "POST":
        return
    limit = int(os.getenv("REASONING_EXPENSIVE_PER_MIN", "20"))
    key, now = str(user.get("user_id") or user.get("username") or "anon"), time.monotonic()
    q = _hits[key]
    while q and now - q[0] > 60:
        q.popleft()
    if len(q) >= limit:
        raise HTTPException(status_code=429, detail=f"reasoning rate limit reached ({limit} per minute per user)", headers={"Retry-After": str(max(1, int(60 - (now - q[0]))))})
    q.append(now)


router = APIRouter(prefix="/api/v1/reasoning", tags=["reasoning"], dependencies=[Depends(rate_gate)])
READ = Depends(require_permission(Permission.REASONING_READ))
ANALYZE = Depends(require_permission(Permission.REASONING_ANALYZE))
REVIEW = Depends(require_permission(Permission.REASONING_REVIEW))
WS = Query(..., min_length=1, max_length=128, description="Workspace (tenant) scope; membership is enforced")
DB = Depends(get_database)
_services: Dict[int, ReasoningService] = {}


async def get_service(db=DB) -> ReasoningService:
    s = _services.get(id(db))
    if s is None:
        s = _services[id(db)] = ReasoningService(db)
    return s


Svc = Depends(get_service)


def _guard(fn):
    async def inner(*a, **kw):
        try:
            return await fn(*a, **kw)
        except IntelligenceError as exc:
            raise HTTPException(status_code=exc.status_code, detail=str(exc))
    inner.__name__ = getattr(fn, "__name__", "inner")
    return inner


def _actor(user: Dict[str, Any]) -> str:
    return str(user.get("user_id") or user.get("username") or "unknown")


def _perms(user: Dict[str, Any]) -> set:
    return {getattr(p, "value", p) for p in user.get("permissions", [])}


async def _scope(user: Dict[str, Any], workspace_id: str, db: Any) -> str:
    ws = await enforce_workspace(user, workspace_id, db)
    if not ws:
        raise HTTPException(status_code=422, detail="workspace_id is required")
    return ws


class Entry(BaseModel):
    type: Literal["external", "asset", "identity"] = "external"
    id: Optional[str] = Field(None, max_length=128, description="asset id (type=asset)")
    key: Optional[str] = Field(None, max_length=512, description="identity key (type=identity)")


class Goal(BaseModel):
    type: Literal["privileged_identity", "critical_asset", "capability", "asset"]
    name: Optional[str] = Field(None, max_length=64)
    id: Optional[str] = Field(None, max_length=128)


class Limits(BaseModel):
    max_depth: Optional[int] = Field(None, ge=1, le=16)
    max_nodes_visited: Optional[int] = Field(None, ge=1000, le=1000000)
    max_paths: Optional[int] = Field(None, ge=1, le=500)
    k_per_goal: Optional[int] = Field(None, ge=1, le=20)
    timeout_s: Optional[float] = Field(None, gt=0, le=120)


class AnalyzeBody(BaseModel):
    entry: Entry = Field(default_factory=Entry)
    goals: Optional[List[Goal]] = Field(None, max_length=20)
    limits: Optional[Limits] = None
    graph_id: Optional[str] = Field(None, max_length=64)
    background: bool = Field(False, description="run as a background task and return the task")
    idempotency_key: Optional[str] = Field(None, max_length=128)


class ReviewBody(BaseModel):
    status: Literal["new", "confirmed", "dismissed", "accepted_risk", "needs_evidence"]
    comment: Optional[str] = Field(None, max_length=1000)


class SimBody(BaseModel):
    changes: List[Dict[str, Any]] = Field(..., min_length=1, max_length=50)
    background: bool = False


class RuleBody(BaseModel):
    definition: Dict[str, Any]


class RuleReviewBody(BaseModel):
    decision: Literal["approve", "reject", "retire"]
    comment: str = Field(..., min_length=1, max_length=1000)


class ToolBody(BaseModel):
    tool: str = Field(..., max_length=64)
    args: Dict[str, Any] = Field(default_factory=dict)


class DraftRuleBody(BaseModel):
    description: str = Field(..., min_length=1, max_length=1500)


@router.get("/overview")
async def overview(workspace_id: str = WS, user=READ, db=DB, svc: ReasoningService = Svc):
    return await _guard(svc.overview)(await _scope(user, workspace_id, db))


@router.post("/graph-snapshots")
async def graph_snapshot(workspace_id: str = WS, user=ANALYZE, db=DB, svc: ReasoningService = Svc):
    ws = await _scope(user, workspace_id, db)
    gid, g, reused = await _guard(svc.graph_snapshot)(ws, _actor(user))
    return {"graph_id": gid, "reused": reused, "counts": g.stats(), "truncated": g.truncated}


@router.post("/analyses")
async def analyze(body: AnalyzeBody, workspace_id: str = WS, user=ANALYZE, db=DB, svc: ReasoningService = Svc):
    ws = await _scope(user, workspace_id, db)
    entry = body.entry.model_dump(exclude_none=True)
    goals = [g.model_dump(exclude_none=True) for g in body.goals] if body.goals else None
    limits = body.limits.model_dump(exclude_none=True) if body.limits else None
    if body.background:
        return await _guard(svc.submit_task)(ws, "reason_analyze", {"entry": entry, "goals": goals, "limits": limits, "graph_id": body.graph_id}, _actor(user), body.idempotency_key)
    return await _guard(svc.analyze_attack_paths)(ws, entry, goals, limits, _actor(user), body.graph_id)


@router.get("/analyses")
async def analyses(workspace_id: str = WS, limit: int = Query(25, ge=1, le=100), user=READ, db=DB, svc: ReasoningService = Svc):
    return {"items": await _guard(svc.list_analyses)(await _scope(user, workspace_id, db), limit)}


@router.get("/analyses/{analysis_id}")
async def analysis(analysis_id: str, workspace_id: str = WS, user=READ, db=DB, svc: ReasoningService = Svc):
    return await _guard(svc.get_analysis)(await _scope(user, workspace_id, db), analysis_id)


@router.get("/analyses/{analysis_id}/paths")
async def paths(analysis_id: str, workspace_id: str = WS, status: Optional[str] = Query(None, max_length=32), level: Optional[str] = Query(None, max_length=16),
                review_status: Optional[str] = Query(None, max_length=32), limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0), user=READ, db=DB, svc: ReasoningService = Svc):
    return await _guard(svc.list_paths)(await _scope(user, workspace_id, db), analysis_id, status, level, review_status, limit, offset)


@router.get("/analyses/{analysis_id}/paths/{path_id}")
async def path(analysis_id: str, path_id: str, workspace_id: str = WS, user=READ, db=DB, svc: ReasoningService = Svc):
    return await _guard(svc.get_path)(await _scope(user, workspace_id, db), analysis_id, path_id)


@router.get("/analyses/{analysis_id}/paths/{path_id}/evidence")
async def path_evidence(analysis_id: str, path_id: str, workspace_id: str = WS, user=READ, db=DB, svc: ReasoningService = Svc):
    """Download recorded path evidence and review events as JSON."""
    ws = await _scope(user, workspace_id, db)
    content, digest = await _guard(svc.export_path)(ws, analysis_id, path_id, _actor(user), "evidence")
    return _json_download(content, digest, "path-evidence.json")


@router.get("/analyses/{analysis_id}/paths/{path_id}/report")
async def path_report(analysis_id: str, path_id: str, workspace_id: str = WS, user=READ, db=DB, svc: ReasoningService = Svc):
    """Download executive and technical findings for a recorded attack path."""
    ws = await _scope(user, workspace_id, db)
    content, digest = await _guard(svc.export_path)(ws, analysis_id, path_id, _actor(user), "report")
    return _json_download(content, digest, "path-report.json")


def _json_download(content: bytes, digest: bytes, filename: str) -> Response:
    encoded_digest = base64.b64encode(digest).decode("ascii")
    return Response(content, media_type="application/json", headers={
        "Cache-Control": "no-store",
        "Content-Disposition": f'attachment; filename="{filename}"',
        "Content-Digest": f"sha-256=:{encoded_digest}:",
    })


@router.post("/analyses/{analysis_id}/paths/{path_id}/review")
async def review_path(analysis_id: str, path_id: str, body: ReviewBody, workspace_id: str = WS, user=ANALYZE, db=DB, svc: ReasoningService = Svc):
    return await _guard(svc.review_path)(await _scope(user, workspace_id, db), analysis_id, path_id, body.status, body.comment, _actor(user))


@router.post("/analyses/{analysis_id}/reproduce")
async def reproduce(analysis_id: str, workspace_id: str = WS, user=ANALYZE, db=DB, svc: ReasoningService = Svc):
    return await _guard(svc.reproduce)(await _scope(user, workspace_id, db), analysis_id, _actor(user))


@router.post("/analyses/{analysis_id}/reverify")
async def reverify(analysis_id: str, workspace_id: str = WS, user=ANALYZE, db=DB, svc: ReasoningService = Svc):
    return await _guard(svc.reverify)(await _scope(user, workspace_id, db), analysis_id, _actor(user))


@router.post("/analyses/{analysis_id}/simulate")
async def simulate(analysis_id: str, body: SimBody, workspace_id: str = WS, user=ANALYZE, db=DB, svc: ReasoningService = Svc):
    ws = await _scope(user, workspace_id, db)
    if body.background:
        return await _guard(svc.submit_task)(ws, "reason_simulate", {"analysis_id": analysis_id, "changes": body.changes}, _actor(user))
    return await _guard(svc.simulate_whatif)(ws, analysis_id, body.changes, _actor(user))


@router.post("/analyses/{analysis_id}/plan")
async def plan(analysis_id: str, background: bool = False, workspace_id: str = WS, user=ANALYZE, db=DB, svc: ReasoningService = Svc):
    ws = await _scope(user, workspace_id, db)
    if background:
        return await _guard(svc.submit_task)(ws, "reason_plan", {"analysis_id": analysis_id}, _actor(user))
    return await _guard(svc.remediation_plan)(ws, analysis_id, _actor(user))


@router.post("/analyses/{analysis_id}/investigate")
async def investigate(analysis_id: str, workspace_id: str = WS, top: int = Query(3, ge=1, le=10), user=READ, db=DB, svc: ReasoningService = Svc):
    ws = await _scope(user, workspace_id, db)
    return await _guard(ToolRunner(svc).investigate)(ws, _actor(user), _perms(user), analysis_id, top)


@router.post("/analyses/{analysis_id}/paths/{path_id}/explain")
async def explain(analysis_id: str, path_id: str, workspace_id: str = WS, user=ANALYZE, db=DB, svc: ReasoningService = Svc):
    return await _guard(ReasoningAI(svc).explain_path)(await _scope(user, workspace_id, db), _actor(user), analysis_id, path_id)


@router.get("/ai/status")
async def ai_status(workspace_id: str = WS, user=READ, db=DB, svc: ReasoningService = Svc):
    return await ReasoningAI(svc).status(await _scope(user, workspace_id, db))


@router.post("/tools/call")
async def tool_call(body: ToolBody, workspace_id: str = WS, user=READ, db=DB, svc: ReasoningService = Svc):
    ws = await _scope(user, workspace_id, db)
    return await _guard(ToolRunner(svc).call)(ws, _actor(user), _perms(user), body.tool, body.args)


# ---- rules ------------------------------------------------------------------------------------
@router.get("/rules")
async def rules(workspace_id: str = WS, user=READ, db=DB, svc: ReasoningService = Svc):
    return await _guard(svc.list_rules)(await _scope(user, workspace_id, db))


@router.post("/rules")
async def propose_rule(body: RuleBody, workspace_id: str = WS, user=ANALYZE, db=DB, svc: ReasoningService = Svc):
    return await _guard(svc.propose_rule)(await _scope(user, workspace_id, db), body.definition, "human", _actor(user))


@router.post("/rules/draft")
async def draft_rule(body: DraftRuleBody, workspace_id: str = WS, user=ANALYZE, db=DB, svc: ReasoningService = Svc):
    return await _guard(ReasoningAI(svc).draft_rule)(await _scope(user, workspace_id, db), _actor(user), body.description)


@router.post("/rules/{rule_id}/versions/{version}/review")
async def review_rule(rule_id: str, version: int, body: RuleReviewBody, workspace_id: str = WS, user=REVIEW, db=DB, svc: ReasoningService = Svc):
    return await _guard(svc.review_rule)(await _scope(user, workspace_id, db), rule_id, version, body.decision, body.comment, _actor(user))


# ---- tasks ------------------------------------------------------------------------------------
@router.get("/tasks")
async def tasks(workspace_id: str = WS, status: Optional[str] = Query(None, max_length=16), limit: int = Query(25, ge=1, le=100), user=READ, db=DB, svc: ReasoningService = Svc):
    return {"items": await _guard(svc.list_tasks)(await _scope(user, workspace_id, db), status, limit)}


@router.get("/tasks/{task_id}")
async def task(task_id: str, workspace_id: str = WS, user=READ, db=DB, svc: ReasoningService = Svc):
    return await _guard(svc.get_task)(await _scope(user, workspace_id, db), task_id)


@router.post("/tasks/{task_id}/cancel")
async def cancel_task(task_id: str, workspace_id: str = WS, user=ANALYZE, db=DB, svc: ReasoningService = Svc):
    return await _guard(svc.cancel_task)(await _scope(user, workspace_id, db), task_id, _actor(user))
