"""Phase 6 API: controls, telemetry, connectors, detection rules, validation, coverage, gaps, schedules, reports, graph overlay, AI assistance (all under /api/v1/purple-team, beside the older
lab-flow routes in purple_team.py) and the token-authenticated telemetry ingestion gateway under /api/v1/purple-ingest.

Every tenant route: authenticate -> RBAC -> workspace membership -> service (which adds campaign roles, separation of duties and workspace scoping)."""
from __future__ import annotations

import functools
import json
import zlib
from typing import Any, Dict, List, Literal, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission
from siorf.api.routers.campaigns import A, DB, WS, _limit, _scope, get_service as get_campaign_service, rate_gate
from siorf.billing.entitlements import require_entitlement
from siorf.campaigns import chain
from siorf.campaigns.evidence import VALIDATION_FIXTURE_KIND
from siorf.intelligence.errors import IntelligenceError
from siorf.purpleops.platform import PurplePlatform
from siorf.purpleops.validation.templates import TEMPLATES

R, W, AD = (Depends(require_permission(p)) for p in (Permission.PURPLE_READ, Permission.PURPLE_WRITE, Permission.PURPLE_ADMIN))
router = APIRouter(prefix="/api/v1/purple-team", tags=["purple-team-validation"], dependencies=[Depends(rate_gate)])
ingest = APIRouter(prefix="/api/v1/purple-ingest", tags=["purple-telemetry-ingest"])
MAX_BODY = 5 * 1024 * 1024
_cache: Dict[int, PurplePlatform] = {}
Page = Query(100, ge=1, le=500)
Off = Query(0, ge=0, le=1_000_000)


async def platform(db=DB) -> PurplePlatform:
    p = _cache.get(id(db))
    if p is None or p.db is not db:
        p = _cache[id(db)] = PurplePlatform(db, campaigns=await get_campaign_service(db))
    await p.ensure_schema()
    return p


P = Depends(platform)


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


def get(path: str, **kw):
    return lambda fn: router.get(path, **kw)(_guard(fn))


def post(path: str, **kw):
    return lambda fn: router.post(path, **kw)(_guard(fn))


class Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


# ====================================================================== overview and campaigns
@get("/overview")
async def overview(workspace_id: str = WS, user=R, db=DB, p: PurplePlatform = P):
    return await p.overview(await _scope(user, workspace_id, db))


class CampaignProfileBody(Body):
    campaign_id: str = Field(..., max_length=64)
    campaign_type: str = Field(..., max_length=60)
    config: Dict[str, Any] = Field(default_factory=dict)


@get("/campaigns")
async def campaigns(workspace_id: str = WS, user=R, db=DB, p: PurplePlatform = P):
    return await p.validations.campaigns(await _scope(user, workspace_id, db))


@post("/campaigns", status_code=201)
async def campaign_profile(body: CampaignProfileBody, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    """Attaches a purple team profile to a Phase 4A campaign (create, scope and approve it under /api/v1/campaigns)."""
    return await p.validations.set_campaign_profile(await _scope(user, workspace_id, db), A(user), body.campaign_id, body.campaign_type, body.config)


@get("/campaigns/{campaign_id}")
async def campaign(campaign_id: str, workspace_id: str = WS, user=R, db=DB, p: PurplePlatform = P):
    return await p.validations.campaign(await _scope(user, workspace_id, db), campaign_id)


# ====================================================================== controls
class ControlBody(Body):
    name: Optional[str] = Field(None, max_length=200)
    category: Optional[str] = Field(None, max_length=40)
    vendor: Optional[str] = Field(None, max_length=200)
    product: Optional[str] = Field(None, max_length=200)
    product_version: Optional[str] = Field(None, max_length=200)
    deployment_type: Optional[str] = Field(None, max_length=40)
    telemetry_capabilities: Optional[List[str]] = None
    detection_types: Optional[List[str]] = None
    prevention_types: Optional[List[str]] = None


class ControlPatch(ControlBody):
    row_version: int
    active: Optional[bool] = None


class AssetsBody(Body):
    add: List[str] = Field(default_factory=list, max_length=500)
    remove: List[str] = Field(default_factory=list, max_length=500)


@get("/controls")
async def controls(workspace_id: str = WS, category: Optional[str] = None, include_inactive: bool = False, limit: int = Page, offset: int = Off, user=R, db=DB, p: PurplePlatform = P):
    return await p.controls.list(await _scope(user, workspace_id, db), category, include_inactive, limit, offset)


@post("/controls", status_code=201)
async def create_control(body: ControlBody, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    return await p.controls.create(await _scope(user, workspace_id, db), A(user), body.model_dump(exclude_none=True))


@get("/controls/{control_id}")
async def control(control_id: str, workspace_id: str = WS, user=R, db=DB, p: PurplePlatform = P):
    return await p.controls.get(await _scope(user, workspace_id, db), control_id)


@router.patch("/controls/{control_id}")
@_guard
async def update_control(control_id: str, body: ControlPatch, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    data = body.model_dump(exclude_none=True, exclude={"row_version", "active"})
    return await p.controls.update(await _scope(user, workspace_id, db), A(user), control_id, data, body.row_version, body.active)


@post("/controls/{control_id}/assets")
async def control_assets(control_id: str, body: AssetsBody, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    return await p.controls.set_assets(await _scope(user, workspace_id, db), A(user), control_id, body.add, body.remove)


class PolicyChangeBody(Body):
    note: str = Field(..., min_length=1, max_length=500)


@post("/controls/{control_id}/policy-changed")
async def policy_changed(control_id: str, body: PolicyChangeBody, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    """Report that the control's security policy changed (in the product): recorded, and schedules with the policy_change trigger become due."""
    ws = await _scope(user, workspace_id, db)
    row = await p.controls.row(ws, control_id)
    await p.controls.record_health(ws, control_id, row["health_status"], body.note, f"policy change by {user.get('user_id')}")
    return {"control_id": control_id, "schedules_due": await p.schedules.trigger(ws, "policy_change")}


@get("/controls/{control_id}/effectiveness")
async def control_effectiveness(control_id: str, workspace_id: str = WS, since: Optional[float] = None, until: Optional[float] = None, user=R, db=DB, p: PurplePlatform = P):
    ws = await _scope(user, workspace_id, db)
    await p.controls.row(ws, control_id)
    return await p.coverage.effectiveness(ws, control_id, {"since": since, "until": until})


@get("/effectiveness")
async def effectiveness(workspace_id: str = WS, campaign_id: Optional[str] = None, since: Optional[float] = None, until: Optional[float] = None, user=R, db=DB, p: PurplePlatform = P):
    return await p.coverage.effectiveness(await _scope(user, workspace_id, db), None, {"campaign_id": campaign_id, "since": since, "until": until})


# ====================================================================== telemetry
class SourceBody(Body):
    name: str = Field(..., min_length=1, max_length=120)
    format: str = Field(..., max_length=30)
    control_id: Optional[str] = Field(None, max_length=64)
    retention_days: int = Field(90, ge=1, le=3650)
    rate_per_min: int = Field(6000, ge=1, le=600000)
    redact_fields: List[str] = Field(default_factory=list, max_length=50)
    require_signature: bool = False


class EnabledBody(Body):
    enabled: bool


class RecordsBody(Body):
    records: Any


@get("/telemetry/sources")
async def sources(workspace_id: str = WS, limit: int = Page, offset: int = Off, user=R, db=DB, p: PurplePlatform = P):
    return await p.telemetry.list_sources(await _scope(user, workspace_id, db), limit, offset)


@post("/telemetry/sources", status_code=201)
async def create_source(body: SourceBody, workspace_id: str = WS, user=AD, db=DB, p: PurplePlatform = P):
    return await p.telemetry.create_source(await _scope(user, workspace_id, db), A(user), body.name, body.format, body.control_id, body.retention_days, body.rate_per_min, body.redact_fields, require_signature=body.require_signature)


@post("/telemetry/sources/{source_id}/rotate-token")
async def rotate_token(source_id: str, workspace_id: str = WS, user=AD, db=DB, p: PurplePlatform = P):
    return await p.telemetry.rotate_token(await _scope(user, workspace_id, db), source_id)


@post("/telemetry/sources/{source_id}/enabled")
async def source_enabled(source_id: str, body: EnabledBody, workspace_id: str = WS, user=AD, db=DB, p: PurplePlatform = P):
    return await p.telemetry.set_enabled(await _scope(user, workspace_id, db), source_id, body.enabled)


@post("/telemetry/sources/{source_id}/import")
async def import_records(source_id: str, body: RecordsBody, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    """Analyst import of recorded telemetry from a controlled environment."""
    ws = await _scope(user, workspace_id, db)
    return await p.telemetry.ingest(await p.telemetry.source_row(ws, source_id), body.records)


class AgentImportBody(Body):
    campaign_id: str = Field(..., max_length=64)
    since: float = Field(0, ge=0)


@post("/telemetry/sources/{source_id}/import-agent-results")
async def import_agent_results(source_id: str, body: AgentImportBody, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    ws = await _scope(user, workspace_id, db)
    actor = A(user)
    await p.cg.get_campaign(ws, body.campaign_id)
    if not actor.admin:
        await p.cg._authorize(ws, body.campaign_id, actor, "write")
    return await p.telemetry.import_agent_results(ws, source_id, body.campaign_id, body.since)


@get("/telemetry/events")
async def events(workspace_id: str = WS, source_id: Optional[str] = None, control_id: Optional[str] = None, category: Optional[str] = None, asset_id: Optional[str] = None, severity: Optional[str] = None,
                 outcome: Optional[str] = None, rule_ref: Optional[str] = None, host: Optional[str] = None, user_name: Optional[str] = None, correlation_ref: Optional[str] = None, technique: Optional[str] = None,
                 q: Optional[str] = Query(None, max_length=200), since: Optional[float] = None, until: Optional[float] = None, limit: int = Page, offset: int = Off, user=R, db=DB, p: PurplePlatform = P):
    f = dict(source_id=source_id, control_id=control_id, category=category, asset_id=asset_id, severity=severity, outcome=outcome, rule_ref=rule_ref, host=host, user_name=user_name, correlation_ref=correlation_ref, technique=technique, q=q, since=since, until=until)
    return await p.telemetry.search(await _scope(user, workspace_id, db), f, limit, offset)


@get("/telemetry/events/{event_id}")
async def event(event_id: str, workspace_id: str = WS, user=R, db=DB, p: PurplePlatform = P):
    ws = await _scope(user, workspace_id, db)
    out = await p.telemetry.get_event(ws, event_id)
    out["related"] = await db.fetchall("SELECT c.validation_id, c.expected_id, c.confidence, c.review_status FROM px_correlations c WHERE c.workspace_id=? AND c.event_id=? LIMIT 100", (ws, event_id))
    out["related_rules"] = await db.fetchall("SELECT DISTINCT r.rule_id, r.name FROM px_rule_deployments d JOIN px_rules r ON r.rule_id=d.rule_id WHERE d.workspace_id=? AND d.external_rule_id=?", (ws, out["rule_ref"])) if out["rule_ref"] else []
    return out


@get("/telemetry/dead-letters")
async def dead_letters(workspace_id: str = WS, source_id: Optional[str] = None, status: Literal["open", "resolved", "discarded", "exhausted"] = "open", limit: int = Page, offset: int = Off, user=R, db=DB, p: PurplePlatform = P):
    return await p.telemetry.dead_letters(await _scope(user, workspace_id, db), source_id, status, limit, offset)


@post("/telemetry/dead-letters/{dl_id}/retry")
async def retry_dead_letter(dl_id: str, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    return await p.telemetry.retry_dead_letter(await _scope(user, workspace_id, db), dl_id)


@post("/telemetry/dead-letters/{dl_id}/discard")
async def discard_dead_letter(dl_id: str, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    return await p.telemetry.discard_dead_letter(await _scope(user, workspace_id, db), dl_id)


@post("/telemetry/retention/purge")
async def purge(workspace_id: str = WS, user=AD, db=DB, p: PurplePlatform = P):
    return await p.telemetry.purge_expired(await _scope(user, workspace_id, db))


def _gunzip(data: bytes) -> bytes:
    """Bounded decompression: a small body must not expand without limit."""
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        out = d.decompress(data, MAX_BODY + 1)
    except zlib.error:
        raise HTTPException(422, "body is not valid gzip")
    if len(out) > MAX_BODY or d.unconsumed_tail:
        raise HTTPException(413, "decompressed body larger than 5 MB")
    if not d.eof:
        raise HTTPException(422, "truncated gzip body")
    return out


@ingest.post("/{source_id}")
@_guard
async def push(source_id: str, request: Request, x_ingest_token: Optional[str] = Header(None), x_ingest_timestamp: Optional[str] = Header(None), x_ingest_signature: Optional[str] = Header(None), p: PurplePlatform = P):
    """Body: a JSON array, {"records": [...]}, an OTLP/JSON logs export, or text/plain lines for syslog sources; optionally gzip. Sources may require an HMAC signature."""
    _limit("ingest:" + (request.client.host if request.client else "?"), 1200)
    source = await p.telemetry.authenticate(source_id, x_ingest_token or "")
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > MAX_BODY:
        raise HTTPException(413, "body larger than 5 MB")
    raw = bytearray()
    async for chunk in request.stream():
        raw += chunk
        if len(raw) > MAX_BODY:
            raise HTTPException(413, "body larger than 5 MB")
    p.telemetry.verify_signature(source, x_ingest_timestamp, x_ingest_signature, bytes(raw))
    if request.headers.get("content-encoding", "").lower() == "gzip":
        raw = bytearray(_gunzip(bytes(raw)))
    if request.headers.get("content-type", "").startswith("text/plain"):
        records: Any = [line for line in bytes(raw).decode("utf-8", "replace").splitlines() if line.strip()]
    else:
        try:
            records = json.loads(bytes(raw))
        except ValueError:
            raise HTTPException(422, "body is not valid JSON")
        if isinstance(records, dict) and "records" in records:
            records = records["records"]
    out = await p.telemetry.ingest(source, records)
    del out["event_ids"]
    return out


# ====================================================================== connectors
class ConnectorBody(Body):
    name: str = Field(..., min_length=1, max_length=120)
    kind: str = Field(..., max_length=40)
    config: Dict[str, Any]
    secrets: Dict[str, str] = Field(default_factory=dict)
    control_id: Optional[str] = Field(None, max_length=64)
    record_format: str = Field("ecs", max_length=30)


class ConnectorPatch(Body):
    row_version: int
    config: Optional[Dict[str, Any]] = None
    secrets: Optional[Dict[str, str]] = None
    enabled: Optional[bool] = None


class QueryBody(Body):
    query: Optional[str] = Field(None, max_length=4000)
    since: float
    until: float
    size: int = Field(100, ge=1, le=500)
    after: Any = None


class ValidateQueryBody(Body):
    query: str = Field(..., min_length=1, max_length=20000)
    language: Literal["lucene", "esql", "eql", "spl", "kql"] = "lucene"
    schema_fields: Optional[List[str]] = Field(None, max_length=500, description="Known field names; for spl/kql (and esql/eql when the connector cannot execute them) this is a syntax/"
                                                                                  "compatibility check only, never an execution against a live backend.")


class FieldsBody(Body):
    fields: List[str] = Field(..., min_length=1, max_length=100)


class SyncBody(Body):
    since: Optional[float] = None
    until: Optional[float] = None


@get("/connectors/compatibility")
async def compatibility(user=R, p: PurplePlatform = P):
    return p.connectors.compatibility()


@get("/connectors")
async def connectors(workspace_id: str = WS, limit: int = Page, offset: int = Off, user=R, db=DB, p: PurplePlatform = P):
    return await p.connectors.list(await _scope(user, workspace_id, db), limit, offset)


@post("/connectors", status_code=201)
async def create_connector(body: ConnectorBody, workspace_id: str = WS, user=AD, db=DB, p: PurplePlatform = P):
    return await p.connectors.create(await _scope(user, workspace_id, db), A(user), body.name, body.kind, body.config, body.secrets, body.control_id, body.record_format)


@get("/connectors/{connector_id}")
async def connector(connector_id: str, workspace_id: str = WS, user=R, db=DB, p: PurplePlatform = P):
    return await p.connectors.get(await _scope(user, workspace_id, db), connector_id)


@router.patch("/connectors/{connector_id}")
@_guard
async def update_connector(connector_id: str, body: ConnectorPatch, workspace_id: str = WS, user=AD, db=DB, p: PurplePlatform = P):
    ws = await _scope(user, workspace_id, db)
    out = await p.connectors.update(ws, A(user), connector_id, body.row_version, body.config, body.secrets, body.enabled)
    await p.schedules.trigger(ws, "connector_change")
    return out


@post("/connectors/{connector_id}/test", dependencies=[Depends(require_entitlement("purple_team", charge=False))])
async def test_connector(connector_id: str, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    return await p.connectors.test(await _scope(user, workspace_id, db), A(user), connector_id)


@get("/connectors/{connector_id}/health")
async def connector_health(connector_id: str, workspace_id: str = WS, user=R, db=DB, p: PurplePlatform = P):
    return await p.connectors.health(await _scope(user, workspace_id, db), connector_id)


@post("/connectors/{connector_id}/query", dependencies=[Depends(require_entitlement("purple_team", charge=False))])
async def query(connector_id: str, body: QueryBody, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    return await p.connectors.query(await _scope(user, workspace_id, db), A(user), connector_id, body.query, body.since, body.until, body.size, body.after)


@post("/connectors/{connector_id}/validate-query", dependencies=[Depends(require_entitlement("purple_team", charge=False))])
async def validate_query(connector_id: str, body: ValidateQueryBody, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    return await p.connectors.validate_query(await _scope(user, workspace_id, db), A(user), connector_id, body.query, body.language, body.schema_fields)


@post("/connectors/{connector_id}/fields", dependencies=[Depends(require_entitlement("purple_team", charge=False))])
async def fields(connector_id: str, body: FieldsBody, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    # PURPLE_WRITE, like test/query/sync: this calls the external product with the connector's stored credentials.
    return await p.connectors.fields(await _scope(user, workspace_id, db), A(user), connector_id, body.fields)


@post("/connectors/{connector_id}/sync", dependencies=[Depends(require_entitlement("purple_team", charge=False))])
async def sync(connector_id: str, body: SyncBody, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    return await p.connectors.sync(await _scope(user, workspace_id, db), A(user), connector_id, body.since, body.until)


# ====================================================================== detection rules
class RuleBody(Body):
    name: str = Field(..., min_length=1, max_length=200)
    format: str = Field(..., max_length=20)
    content: str = Field(..., min_length=1, max_length=100_000)
    metadata: Dict[str, Any] = Field(default_factory=dict)


class MetadataBody(Body):
    row_version: int
    metadata: Dict[str, Any]


class RuleCveBody(Body):
    cve_id: str = Field(pattern=r"^CVE-[0-9]{4}-[0-9]{4,}$", max_length=32)
    linked: bool = True


@post("/rules/{rule_id}/cve-mappings")
async def rule_cve_mapping(rule_id: str, body: RuleCveBody, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    return await p.rules.record_cve_mapping(await _scope(user, workspace_id, db), A(user), rule_id, body.cve_id, body.linked)


@get("/intelligence/detection-mappings")
async def advisory_detection_mappings(
    workspace_id: str = WS,
    cve_id: str = Query(..., pattern=r"^CVE-[0-9]{4}-[0-9]{4,}$", max_length=32),
    limit: int = Query(20, ge=1, le=100),
    offset: int = Off,
    user=R, db=DB, p: PurplePlatform = P,
):
    ws = await _scope(user, workspace_id, db)
    items = await p.rules.cve_mappings(ws, cve_id, limit + 1, offset)
    return {"items": items[:limit], "has_more": len(items) > limit}


class VersionBody(Body):
    content: str = Field(..., min_length=1, max_length=100_000)
    note: str = Field("", max_length=500)
    row_version: int


class RollbackBody(Body):
    to_version: int = Field(..., ge=1)
    row_version: int


class ValidateRuleBody(Body):
    connector_id: Optional[str] = Field(None, max_length=64)


class DecisionBody(Body):
    decision: str = Field(..., max_length=20)
    note: str = Field("", max_length=1000)


class CaseBody(Body):
    name: str = Field(..., min_length=1, max_length=200)
    expect: Literal["match", "no_match"]
    kind: str = Field(..., max_length=20)
    data: Any


class FixtureCaseBody(Body):
    evidence_id: str = Field(min_length=1, max_length=128)


@post("/rules/{rule_id}/fixture-cases", status_code=201, dependencies=[
    Depends(require_permission(Permission.EVIDENCE_READ)),
])
async def attach_fixture_case(rule_id: str, body: FixtureCaseBody, workspace_id: str = WS, user=W, db=DB,
                              p: PurplePlatform = P, campaigns=Depends(get_campaign_service)):
    ws = await _scope(user, workspace_id, db)
    actor = A(user)
    rule = await p.rules.row(ws, rule_id)
    if rule["format"] != "sigma":
        raise HTTPException(status_code=422, detail="Synthetic event fixtures require a Sigma rule")
    artifact = await campaigns.get_artifact(ws, body.evidence_id, actor)
    if artifact["kind"] != VALIDATION_FIXTURE_KIND:
        raise HTTPException(status_code=422, detail="Select a generated validation fixture")
    stored = await campaigns.read_artifact(ws, actor, body.evidence_id, version=1)
    try:
        fixture = json.loads(stored["data"])
        event = fixture["event"]
        manifest = fixture["manifest"]
        expected = manifest["expected_detection"]
        if manifest["safety_classification"] != "INERT_SYNTHETIC" or event["synthetic"] is not True:
            raise ValueError
        if expected not in ("match", "no_match"):
            raise ValueError
    except (ValueError, UnicodeError, TypeError, KeyError):
        raise HTTPException(status_code=422, detail="Invalid synthetic fixture record")
    case = await p.rules.add_case(ws, actor, rule_id, f"Fixture {body.evidence_id} SHA-256 {stored['sha256']}",
                                  expected, "events", [event])
    return {**case, "evidence_id": body.evidence_id, "evidence_sha256": stored["sha256"]}


class ApproveDeployBody(Body):
    control_id: str = Field(..., max_length=64)
    note: str = Field("", max_length=1000)


class AttestBody(Body):
    external_rule_id: str = Field(..., min_length=1, max_length=200)
    note: str = Field(..., min_length=1, max_length=1000)


class RetireBody(Body):
    state: Literal["deprecated", "archived"]
    reason: str = Field(..., min_length=1, max_length=1000)


@get("/rules")
async def rules(workspace_id: str = WS, format: Optional[str] = None, lifecycle: Optional[str] = None, q: Optional[str] = Query(None, max_length=100), technique: Optional[str] = None, limit: int = Page, offset: int = Off, user=R, db=DB, p: PurplePlatform = P):
    return await p.rules.list(await _scope(user, workspace_id, db), format, lifecycle, q, technique, limit, offset)


@post("/rules", status_code=201)
async def create_rule(body: RuleBody, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    return await p.rules.create(await _scope(user, workspace_id, db), A(user), body.name, body.format, body.content, body.metadata)


@get("/rules/{rule_id}")
async def rule(rule_id: str, workspace_id: str = WS, user=R, db=DB, p: PurplePlatform = P):
    return await p.rules.get(await _scope(user, workspace_id, db), rule_id)


@router.patch("/rules/{rule_id}")
@_guard
async def rule_metadata(rule_id: str, body: MetadataBody, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    return await p.rules.update_metadata(await _scope(user, workspace_id, db), A(user), rule_id, body.metadata, body.row_version)


@get("/rules/{rule_id}/versions")
async def rule_versions(rule_id: str, workspace_id: str = WS, user=R, db=DB, p: PurplePlatform = P):
    return await p.rules.versions(await _scope(user, workspace_id, db), rule_id)


@post("/rules/{rule_id}/versions", status_code=201)
async def new_version(rule_id: str, body: VersionBody, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    ws = await _scope(user, workspace_id, db)
    out = await p.rules.new_version(ws, A(user), rule_id, body.content, body.note, body.row_version)
    await p.schedules.trigger(ws, "rule_change")
    return out


@get("/rules/{rule_id}/compare")
async def compare(rule_id: str, from_version: int = Query(..., ge=1), to_version: int = Query(..., ge=1), workspace_id: str = WS, user=R, db=DB, p: PurplePlatform = P):
    return await p.rules.compare(await _scope(user, workspace_id, db), rule_id, from_version, to_version)


@post("/rules/{rule_id}/rollback")
async def rollback(rule_id: str, body: RollbackBody, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    ws = await _scope(user, workspace_id, db)
    out = await p.rules.rollback(ws, A(user), rule_id, body.to_version, body.row_version)
    await p.schedules.trigger(ws, "rule_change")
    return out


async def _validate(rule_id: str, connector_id: Optional[str], ws: str, user: Dict[str, Any], p: PurplePlatform):
    check = None
    if connector_id:
        async def check(content: str) -> Dict[str, Any]:
            from siorf.purpleops.rules.engines import QUERY_LANGUAGE, RuleError
            language = QUERY_LANGUAGE[(await p.rules.row(ws, rule_id))["format"]]
            r = await p.connectors.validate_query(ws, A(user), connector_id, content, language)
            if not r["valid"]:
                raise RuleError("; ".join(r["errors"])[:600] or "the query is not valid")
            return {"engine": f"validated by the connected SIEM ({language})", "metadata": {"connector_id": connector_id, "language": language}}
    return await p.rules.validate(ws, A(user), rule_id, check)


@post("/rules/{rule_id}/validate", dependencies=[Depends(require_entitlement("purple_team", charge=False))])
async def validate_rule(rule_id: str, body: ValidateRuleBody, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    return await _validate(rule_id, body.connector_id, await _scope(user, workspace_id, db), user, p)


@post("/rules/{rule_id}/request-approval")
async def request_approval(rule_id: str, body: ValidateRuleBody, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    """A rule enters review only by passing validation; this validates the current version and leaves it waiting for a reviewer."""
    return await _validate(rule_id, body.connector_id, await _scope(user, workspace_id, db), user, p)


@post("/rules/{rule_id}/review")
async def review_rule(rule_id: str, body: DecisionBody, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    return await p.rules.review(await _scope(user, workspace_id, db), A(user), rule_id, body.decision, body.note)


@get("/rules/{rule_id}/cases")
async def cases(rule_id: str, workspace_id: str = WS, include_data: bool = False, user=R, db=DB, p: PurplePlatform = P):
    return await p.rules.cases(await _scope(user, workspace_id, db), rule_id, include_data)


@post("/rules/{rule_id}/cases", status_code=201)
async def add_case(rule_id: str, body: CaseBody, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    return await p.rules.add_case(await _scope(user, workspace_id, db), A(user), rule_id, body.name, body.expect, body.kind, body.data)


@router.delete("/rules/{rule_id}/cases/{case_id}")
@_guard
async def remove_case(rule_id: str, case_id: str, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    return await p.rules.remove_case(await _scope(user, workspace_id, db), A(user), rule_id, case_id)


@post("/rules/{rule_id}/test")
async def test_rule(rule_id: str, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    return await p.rules.run_tests(await _scope(user, workspace_id, db), A(user), rule_id)


@get("/rules/{rule_id}/test-runs")
async def test_runs(rule_id: str, workspace_id: str = WS, user=R, db=DB, p: PurplePlatform = P):
    return await p.rules.test_runs(await _scope(user, workspace_id, db), rule_id)


@post("/rules/{rule_id}/approve-deployment")
async def approve_deployment(rule_id: str, body: ApproveDeployBody, workspace_id: str = WS, user=AD, db=DB, p: PurplePlatform = P):
    return await p.rules.approve_deployment(await _scope(user, workspace_id, db), A(user), rule_id, body.control_id, body.note)


@post("/rules/{rule_id}/deployments/{deployment_id}/attest")
async def attest(rule_id: str, deployment_id: str, body: AttestBody, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    return await p.rules.attest_deployment(await _scope(user, workspace_id, db), A(user), rule_id, deployment_id, body.external_rule_id, body.note)


@post("/rules/{rule_id}/deployments/{deployment_id}/verify", dependencies=[Depends(require_entitlement("purple_team", charge=False))])
async def verify(rule_id: str, deployment_id: str, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    return await p.rules.verify_deployment(await _scope(user, workspace_id, db), A(user), rule_id, deployment_id)


@post("/rules/{rule_id}/retire")
async def retire(rule_id: str, body: RetireBody, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    return await p.rules.retire(await _scope(user, workspace_id, db), A(user), rule_id, body.state, body.reason)


# ====================================================================== scenarios and validations
class ScenarioBody(Body):
    key: str = Field(..., min_length=1, max_length=80)
    name: str = Field(..., min_length=1, max_length=200)
    category: str = Field(..., max_length=60)
    objective: str = Field(..., min_length=1, max_length=2000)
    definition: Dict[str, Any]


class ValidationBody(Body):
    campaign_id: str = Field(..., max_length=64)
    scenario_id: str = Field(..., max_length=64)
    target: str = Field(..., min_length=1, max_length=512)
    control_ids: List[str] = Field(default_factory=list, max_length=20)
    asset_id: Optional[str] = Field(None, max_length=64)
    context: Dict[str, str] = Field(default_factory=dict)
    clock_uncertainty_s: float = Field(5.0, ge=0, le=3600)
    module_result_id: Optional[str] = Field(None, max_length=64)


class StartBody(Body):
    started_at: Optional[float] = None


class FinishBody(Body):
    outcome: Literal["FAILED", "CANCELLED"]
    reason: str = Field(..., min_length=1, max_length=500)


class MarkBody(Body):
    kind: str = Field(..., max_length=30)
    occurred_at: float
    reference: str = Field(..., min_length=1, max_length=500)


class EvaluateBody(Body):
    close_window: bool = False


class ReviewBody(Body):
    decision: Literal["confirm", "reject"]
    reason: str = Field(..., min_length=1, max_length=500)


@get("/validation-scenarios")
async def scenarios(workspace_id: str = WS, status: Optional[str] = None, category: Optional[str] = None, technique: Optional[str] = None, limit: int = Page, offset: int = Off, user=R, db=DB, p: PurplePlatform = P):
    return await p.validations.list_scenarios(await _scope(user, workspace_id, db), status, category, technique, limit, offset)


@post("/validation-scenarios", status_code=201)
async def create_scenario(body: ScenarioBody, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    return await p.validations.create_scenario(await _scope(user, workspace_id, db), A(user), body.key, body.name, body.category, body.objective, body.definition)


@get("/validation-scenario-templates")
async def scenario_templates(user=R, p: PurplePlatform = P):
    return {"items": TEMPLATES, "note": "drafts to complete: approval is refused while a REPLACE_ value remains"}


@get("/validation-scenarios/{scenario_id}")
async def scenario(scenario_id: str, workspace_id: str = WS, user=R, db=DB, p: PurplePlatform = P):
    return await p.validations.get_scenario(await _scope(user, workspace_id, db), scenario_id)


@post("/validation-scenarios/{scenario_id}/decision")
async def decide_scenario(scenario_id: str, body: DecisionBody, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    return await p.validations.decide_scenario(await _scope(user, workspace_id, db), A(user), scenario_id, body.decision, body.note)


@get("/validations")
async def validations(workspace_id: str = WS, campaign_id: Optional[str] = None, execution_status: Optional[str] = None, detection_status: Optional[str] = None, scenario_key: Optional[str] = None, asset_id: Optional[str] = None,
                      limit: int = Page, offset: int = Off, user=R, db=DB, p: PurplePlatform = P):
    f = dict(campaign_id=campaign_id, execution_status=execution_status, detection_status=detection_status, scenario_key=scenario_key, asset_id=asset_id)
    return await p.validations.list(await _scope(user, workspace_id, db), f, limit, offset)


@post("/validations", status_code=201)
async def create_validation(body: ValidationBody, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    return await p.validations.create(await _scope(user, workspace_id, db), A(user), body.campaign_id, body.scenario_id, body.target, body.control_ids, body.asset_id, body.context, body.clock_uncertainty_s, module_result_id=body.module_result_id)


@get("/validations/{validation_id}")
async def validation(validation_id: str, workspace_id: str = WS, user=R, db=DB, p: PurplePlatform = P):
    return await p.validations.get(await _scope(user, workspace_id, db), validation_id)


@post("/validations/{validation_id}/start")
async def start(validation_id: str, body: StartBody, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    return await p.validations.start(await _scope(user, workspace_id, db), A(user), validation_id, body.started_at)


@post("/validations/{validation_id}/finish")
async def finish(validation_id: str, body: FinishBody, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    return await p.finish_early(await _scope(user, workspace_id, db), A(user), validation_id, body.outcome, body.reason)


@post("/validations/{validation_id}/marks", status_code=201)
async def mark(validation_id: str, body: MarkBody, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    return await p.validations.add_mark(await _scope(user, workspace_id, db), A(user), validation_id, body.kind, body.occurred_at, body.reference)


@post("/validations/{validation_id}/evaluate")
async def evaluate(validation_id: str, body: EvaluateBody, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    return await p.validations.evaluate(await _scope(user, workspace_id, db), A(user), validation_id, body.close_window)


@get("/validations/{validation_id}/outcomes")
async def validation_outcomes(validation_id: str, workspace_id: str = WS, user=R, db=DB, p: PurplePlatform = P):
    v = await p.validations.get(await _scope(user, workspace_id, db), validation_id)
    return {k: v[k] for k in ("validation_id", "execution_status", "telemetry_status", "detection_status", "prevention_status", "response_status", "result", "definition", "scenario_version", "marker")}


@get("/validations/{validation_id}/correlations")
async def correlations(validation_id: str, workspace_id: str = WS, user=R, db=DB, p: PurplePlatform = P):
    return {"items": await p.validations.correlations(await _scope(user, workspace_id, db), validation_id)}


@post("/validations/{validation_id}/correlations/{correlation_id}/review")
async def review_correlation(validation_id: str, correlation_id: str, body: ReviewBody, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    return await p.validations.review_correlation(await _scope(user, workspace_id, db), A(user), validation_id, correlation_id, body.decision, body.reason)


@get("/validations/{validation_id}/evidence")
async def validation_evidence(validation_id: str, workspace_id: str = WS, user=R, db=DB, p: PurplePlatform = P):
    return await p.validations.evidence(await _scope(user, workspace_id, db), A(user), validation_id)


# ====================================================================== coverage
Domain = Literal["enterprise-attack", "mobile-attack", "ics-attack"]


@get("/coverage/matrix")
async def matrix(workspace_id: str = WS, domain: Domain = "enterprise-attack", campaign_id: Optional[str] = None, control_id: Optional[str] = None, asset_id: Optional[str] = None, tactic: Optional[str] = Query(None, max_length=60),
                 status: Optional[str] = None, technique_id: Optional[str] = None, threat_profile_id: Optional[str] = None, evidence: Optional[Literal["with", "without"]] = None, since: Optional[float] = None, until: Optional[float] = None,
                 user=R, db=DB, p: PurplePlatform = P):
    ws = await _scope(user, workspace_id, db)
    ids = [technique_id] if technique_id else None
    if threat_profile_id:
        a = await p.threats.assessment(ws, threat_profile_id)
        ids = [t["technique_id"] for t in a["techniques"]]
    return await p.coverage.matrix(ws, domain, {"campaign_id": campaign_id, "control_id": control_id, "asset_id": asset_id, "evidence": evidence, "since": since, "until": until}, tactic, ids, status)


@get("/coverage/techniques/{technique_id}")
async def coverage_technique(technique_id: str, workspace_id: str = WS, user=R, db=DB, p: PurplePlatform = P):
    return await p.coverage.technique(await _scope(user, workspace_id, db), technique_id)


@get("/coverage/trends")
async def trends(workspace_id: str = WS, domain: Domain = "enterprise-attack", limit: int = Page, user=R, db=DB, p: PurplePlatform = P):
    return await p.coverage.trends(await _scope(user, workspace_id, db), domain, limit)


@post("/coverage/snapshots", status_code=201)
async def snapshot(workspace_id: str = WS, domain: Domain = "enterprise-attack", user=W, db=DB, p: PurplePlatform = P):
    return await p.coverage.snapshot(await _scope(user, workspace_id, db), A(user), domain)


@get("/coverage/navigator-layer")
async def navigator(workspace_id: str = WS, domain: Domain = "enterprise-attack", user=R, db=DB, p: PurplePlatform = P):
    return await p.coverage.navigator_layer(await _scope(user, workspace_id, db), domain)


# ====================================================================== gaps
class TransitionBody(Body):
    status: str = Field(..., max_length=40)
    note: str = Field("", max_length=2000)
    owner: Optional[str] = Field(None, max_length=128)
    rule_id: Optional[str] = Field(None, max_length=64)
    change_reference: Optional[str] = Field(None, max_length=200)
    artifact_id: Optional[str] = Field(None, max_length=64)


class AssignBody(Body):
    owner: str = Field(..., min_length=1, max_length=128)


class RemediationBody(Body):
    note: str = Field("", max_length=2000)
    ready_for_retest: bool = False
    rule_id: Optional[str] = Field(None, max_length=64)
    change_reference: Optional[str] = Field(None, max_length=200)
    artifact_id: Optional[str] = Field(None, max_length=64)


class RetestBody(Body):
    campaign_id: Optional[str] = Field(None, max_length=64)


class ExceptionBody(Body):
    justification: str = Field(..., min_length=1, max_length=2000)
    expires_at: float


class NoteBody(Body):
    note: str = Field(..., min_length=1, max_length=2000)


@get("/gaps")
async def gaps(workspace_id: str = WS, status: Optional[str] = None, severity: Optional[str] = None, category: Optional[str] = None, technique_id: Optional[str] = None, asset_id: Optional[str] = None, control_id: Optional[str] = None,
               campaign_id: Optional[str] = None, owner: Optional[str] = None, limit: int = Page, offset: int = Off, user=R, db=DB, p: PurplePlatform = P):
    f = dict(status=status, severity=severity, category=category, technique_id=technique_id, asset_id=asset_id, control_id=control_id, campaign_id=campaign_id, owner=owner)
    return await p.gaps.list(await _scope(user, workspace_id, db), f, limit, offset)


@post("/gaps/maintenance")
async def gap_maintenance(workspace_id: str = WS, user=AD, db=DB, p: PurplePlatform = P):
    return await p.gaps.maintenance(await _scope(user, workspace_id, db), A(user))


@get("/gaps/{gap_id}")
async def gap(gap_id: str, workspace_id: str = WS, user=R, db=DB, p: PurplePlatform = P):
    return await p.gaps.get(await _scope(user, workspace_id, db), gap_id)


@post("/gaps/{gap_id}/transition")
async def transition(gap_id: str, body: TransitionBody, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    return await p.gaps.transition(await _scope(user, workspace_id, db), A(user), gap_id, body.status, body.note, body.owner, body.rule_id, body.change_reference, body.artifact_id)


@post("/gaps/{gap_id}/assign")
async def assign(gap_id: str, body: AssignBody, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    return await p.gaps.transition(await _scope(user, workspace_id, db), A(user), gap_id, "assigned", owner=body.owner)


@post("/gaps/{gap_id}/remediation")
async def remediation(gap_id: str, body: RemediationBody, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    """Starts remediation of an assigned gap, or (ready_for_retest=true) records that it is ready to be retested."""
    return await p.gaps.transition(await _scope(user, workspace_id, db), A(user), gap_id, "ready_for_retest" if body.ready_for_retest else "remediation_in_progress", body.note, None, body.rule_id, body.change_reference, body.artifact_id)


@post("/gaps/{gap_id}/retest", status_code=201)
async def retest(gap_id: str, body: RetestBody, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    return await p.gaps.retest(await _scope(user, workspace_id, db), A(user), gap_id, body.campaign_id)


@post("/gaps/{gap_id}/exception")
async def request_exception(gap_id: str, body: ExceptionBody, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    return await p.gaps.request_exception(await _scope(user, workspace_id, db), A(user), gap_id, body.justification, body.expires_at)


@post("/gaps/{gap_id}/exception/approve")
async def approve_exception(gap_id: str, body: NoteBody, workspace_id: str = WS, user=AD, db=DB, p: PurplePlatform = P):
    return await p.gaps.approve_exception(await _scope(user, workspace_id, db), A(user), gap_id, body.note)


@post("/gaps/{gap_id}/reopen")
async def reopen(gap_id: str, body: NoteBody, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    return await p.gaps.reopen(await _scope(user, workspace_id, db), A(user), gap_id, body.note)


# ====================================================================== schedules
class ScheduleBody(Body):
    name: str = Field(..., min_length=1, max_length=200)
    campaign_id: str = Field(..., max_length=64)
    scenario_id: str = Field(..., max_length=64)
    target: str = Field(..., min_length=1, max_length=512)
    frequency: Literal["daily", "weekly", "monthly", "on_change"]
    control_ids: List[str] = Field(default_factory=list, max_length=20)
    asset_id: Optional[str] = Field(None, max_length=64)
    context: Dict[str, str] = Field(default_factory=dict)
    triggers: List[str] = Field(default_factory=list, max_length=3)
    window_start_hour: int = Field(0, ge=0, le=23)
    window_end_hour: int = Field(24, ge=1, le=24)


@get("/schedules")
async def schedules(workspace_id: str = WS, limit: int = Page, offset: int = Off, user=R, db=DB, p: PurplePlatform = P):
    return await p.schedules.list(await _scope(user, workspace_id, db), limit, offset)


@post("/schedules", status_code=201)
async def create_schedule(body: ScheduleBody, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    return await p.schedules.create(await _scope(user, workspace_id, db), A(user), body.name, body.campaign_id, body.scenario_id, body.target, body.frequency, body.control_ids, body.asset_id, body.context, body.triggers, body.window_start_hour, body.window_end_hour)


@get("/schedules/{schedule_id}")
async def schedule(schedule_id: str, workspace_id: str = WS, user=R, db=DB, p: PurplePlatform = P):
    return await p.schedules.get(await _scope(user, workspace_id, db), schedule_id)


@post("/schedules/{schedule_id}/approve")
async def approve_schedule(schedule_id: str, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    return await p.schedules.approve(await _scope(user, workspace_id, db), A(user), schedule_id)


@post("/schedules/{schedule_id}/pause")
async def pause_schedule(schedule_id: str, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    return await p.schedules.pause(await _scope(user, workspace_id, db), A(user), schedule_id, True)


@post("/schedules/{schedule_id}/resume")
async def resume_schedule(schedule_id: str, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    return await p.schedules.pause(await _scope(user, workspace_id, db), A(user), schedule_id, False)


# ====================================================================== reports
class ReportBody(Body):
    kind: str = Field(..., max_length=40)
    title: str = Field(..., min_length=1, max_length=200)
    campaign_id: Optional[str] = Field(None, max_length=64)
    since: Optional[float] = None
    until: Optional[float] = None
    domain: Domain = "enterprise-attack"


@get("/reports")
async def reports(workspace_id: str = WS, limit: int = Page, offset: int = Off, user=R, db=DB, p: PurplePlatform = P):
    return await p.reports.list(await _scope(user, workspace_id, db), limit, offset)


@post("/reports", status_code=201)
async def create_report(body: ReportBody, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    return await p.reports.build(await _scope(user, workspace_id, db), A(user), body.kind, body.title, body.campaign_id, body.since, body.until, body.domain)


@get("/reports/{report_id}")
async def report(report_id: str, workspace_id: str = WS, user=R, db=DB, p: PurplePlatform = P):
    return await p.reports.get(await _scope(user, workspace_id, db), report_id)


@get("/reports/{report_id}/export")
async def export(report_id: str, format: Literal["json", "csv", "pdf"] = "json", workspace_id: str = WS, user=R, db=DB, p: PurplePlatform = P):
    data, media = await p.reports.export(await _scope(user, workspace_id, db), report_id, format)
    return Response(content=data, media_type=media, headers={"Content-Disposition": f'attachment; filename="purple-report.{format}"', "X-Content-Type-Options": "nosniff"})


# ====================================================================== attack graph overlay and AI
@get("/graph/assets/{asset_id}")
async def graph_asset(asset_id: str, workspace_id: str = WS, user=R, db=DB, p: PurplePlatform = P):
    return await p.graph.asset(await _scope(user, workspace_id, db), asset_id)


@get("/graph/analyses/{analysis_id}")
async def graph_analysis(analysis_id: str, workspace_id: str = WS, limit: int = Query(50, ge=1, le=100), user=R, db=DB, p: PurplePlatform = P):
    return await p.graph.analysis(await _scope(user, workspace_id, db), analysis_id, limit)


@get("/graph/analyses/{analysis_id}/paths/{path_id}")
async def graph_path(analysis_id: str, path_id: str, workspace_id: str = WS, user=R, db=DB, p: PurplePlatform = P):
    return await p.graph.path(await _scope(user, workspace_id, db), analysis_id, path_id)


class AIBody(Body):
    entity_id: str = Field(..., min_length=1, max_length=64)


@get("/ai/status")
async def ai_status(workspace_id: str = WS, user=R, db=DB, p: PurplePlatform = P):
    return await p.ai.status(await _scope(user, workspace_id, db))


@post("/ai/{task}")
async def ai_task(task: str, body: AIBody, workspace_id: str = WS, user=W, db=DB, p: PurplePlatform = P):
    _limit("ai:" + str(user.get("user_id")), 20)
    return await p.ai.ask(await _scope(user, workspace_id, db), A(user), task, body.entity_id)
