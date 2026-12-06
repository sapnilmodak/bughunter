"""Platform audit (Phase 0) API. Every route enforces RBAC server-side."""
import base64
import os
import tempfile
from pathlib import Path
from typing import Any, Dict, Literal, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response
from pydantic import BaseModel, Field

from siorf.api.auth.dependencies import get_current_user_dependency, require_permission
from siorf.api.auth.rbac import Permission, check_permission
from siorf.api.dependencies import get_database
from siorf.api.services.record_tenancy import named_workspace, resolve_record_access
from siorf.billing.entitlements import require_entitlement
from siorf.platform_audit import result_reports as rr
from siorf.platform_audit import targets as tg
from siorf.platform_audit.service import AuditError, PlatformAuditService

router = APIRouter(prefix="/api/v1/platform-audit", tags=["platform-audit"])

READ = Depends(require_permission(Permission.PLATFORM_AUDIT_READ))
RUN = Depends(require_permission(Permission.PLATFORM_AUDIT_RUN))
MANAGE = Depends(require_permission(Permission.PLATFORM_AUDIT_MANAGE))

_service: Optional[PlatformAuditService] = None


async def get_service(
    user: Dict[str, Any] = Depends(get_current_user_dependency),
    x_workspace_id: Optional[str] = Header(None, alias="X-Workspace-Id"),
    workspace_id: Optional[str] = Query(None, max_length=128, description="Optional workspace; membership is enforced"),
    db=Depends(get_database),
) -> PlatformAuditService:
    """The service as this caller may use it: every route sees only the caller's runs (see record_tenancy)."""
    global _service
    if _service is None or _service.db is not db:
        _service = PlatformAuditService(db)
    access = await resolve_record_access(user, x_workspace_id, workspace_id, db)
    await _service.ensure_schema()
    return _service.scoped(access)


def _guard(fn):
    async def inner(*a, **kw):
        try:
            return await fn(*a, **kw)
        except AuditError as exc:
            raise HTTPException(status_code=exc.status_code, detail=str(exc))
    inner.__name__ = fn.__name__
    return inner


def _actor(user: Dict[str, Any]) -> Optional[str]:
    return str(user.get("user_id") or user.get("username") or "") or None


class PatchFinding(BaseModel):
    status: str = Field(..., description="open | accepted_risk | resolved | false_positive")
    note: Optional[str] = Field(None, max_length=2000)


class RunTarget(BaseModel):
    """What a run audits. Omitted/`self` = this platform's own repository (the original behaviour)."""
    type: Literal["self", "git", "path"] = "self"
    url: Optional[str] = Field(None, max_length=300, description="git: public https:// repository URL")
    ref: Optional[str] = Field(None, max_length=100, description="git: branch or tag (default: the repository's default branch)")
    path: Optional[str] = Field(None, max_length=500, description="path: folder under an operator-configured allowed root")


def _require_external_target_rights(user: Dict[str, Any]) -> None:
    """Auditing something other than this platform fetches data from outside (network / filesystem), so it needs `manage` as well as `run`."""
    if not check_permission(user.get("permissions", []), Permission.PLATFORM_AUDIT_MANAGE):
        raise HTTPException(status_code=403, detail=f"Permission denied: {Permission.PLATFORM_AUDIT_MANAGE.value} required to audit a target other than this platform")


async def _run_workspace(user: Dict[str, Any], header: Any, query: Any, svc: PlatformAuditService) -> Optional[str]:
    """The workspace a new run belongs to: the one the request names (403 for a non-member), else none."""
    return await named_workspace(user, header, query, svc.db) or user.get("workspace_id")


# ---- runs --------------------------------------------------------------
@router.post("/runs", status_code=201, dependencies=[Depends(require_entitlement("platform_audit", charge=False))])
async def create_run(body: Optional[RunTarget] = None, user=RUN, svc: PlatformAuditService = Depends(get_service),
                     x_workspace_id: Optional[str] = Header(None, alias="X-Workspace-Id"),
                     workspace_id: Optional[str] = Query(None, max_length=128)):
    target = body.model_dump() if body else None
    if target and target["type"] != "self":
        _require_external_target_rights(user)
    return await _guard(svc.create_run)(_actor(user), await _run_workspace(user, x_workspace_id, workspace_id, svc), target)


@router.post("/runs/upload", status_code=201, dependencies=[Depends(require_entitlement("platform_audit", charge=False))])
async def create_upload_run(request: Request, filename: str = Query(..., min_length=1, max_length=200), user=RUN,
                            svc: PlatformAuditService = Depends(get_service),
                            x_workspace_id: Optional[str] = Header(None, alias="X-Workspace-Id"),
                            workspace_id: Optional[str] = Query(None, max_length=128)):
    """Audit a ZIP of a project folder. The raw ZIP bytes are the request body (Content-Type: application/zip). The archive is unpacked
    safely (no traversal, no links, size caps) into a private directory; nothing in it is executed."""
    _require_external_target_rights(user)
    workspace = await _run_workspace(user, x_workspace_id, workspace_id, svc)
    if not filename.lower().endswith(".zip"):
        raise HTTPException(status_code=422, detail="Only .zip archives are supported")
    limit = tg.max_upload_bytes()
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > limit:
        raise HTTPException(status_code=413, detail=f"Archive is larger than the {limit // (1024 * 1024)} MB limit")
    tmp_dir = tg.workdir() / "uploads"
    tmp_dir.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=tmp_dir, suffix=".zip")
    size = 0
    try:
        with os.fdopen(fd, "wb") as fh:
            async for chunk in request.stream():
                size += len(chunk)
                if size > limit:
                    raise HTTPException(status_code=413, detail=f"Archive is larger than the {limit // (1024 * 1024)} MB limit")
                fh.write(chunk)
        if size == 0:
            raise HTTPException(status_code=422, detail="The request body is empty; send the ZIP file as the body")
        return await _guard(svc.create_upload_run)(_actor(user), workspace, filename, Path(tmp_name))
    finally:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass


@router.get("/runs")
async def list_runs(user=READ, svc: PlatformAuditService = Depends(get_service), status: Optional[str] = None,
                    limit: int = Query(25, ge=1, le=200), offset: int = Query(0, ge=0), sort: str = "created_at", desc: bool = True):
    return await svc.list_runs(limit, offset, status, sort, desc)


@router.get("/runs/{run_id}")
async def get_run(run_id: str, user=READ, svc: PlatformAuditService = Depends(get_service)):
    return await _guard(svc.get_run)(run_id)


@router.post("/runs/{run_id}/start", status_code=202, dependencies=[Depends(require_entitlement("platform_audit"))])
async def start_run(run_id: str, user=RUN, svc: PlatformAuditService = Depends(get_service)):
    return await _guard(svc.start_run)(run_id, _actor(user))


@router.post("/runs/{run_id}/cancel")
async def cancel_run(run_id: str, user=RUN, svc: PlatformAuditService = Depends(get_service)):
    return await _guard(svc.cancel_run)(run_id, _actor(user))


# ---- overview / graph --------------------------------------------------
@router.get("/summary")
async def summary(user=READ, svc: PlatformAuditService = Depends(get_service), run_id: Optional[str] = None):
    return await _guard(svc.summary)(run_id)


@router.get("/graph")
async def graph(user=READ, svc: PlatformAuditService = Depends(get_service), run_id: Optional[str] = None):
    return await _guard(svc.graph)(run_id)


# ---- inventories -------------------------------------------------------
# Routes are declared statically (not generated in a loop) so that the platform-audit scanner can discover them.
InventoryKind = Literal["repository", "backend_service", "frontend_module", "engine", "dependency", "test_file", "deployment",
                        "attack_graph", "purple_team", "migration", "assessment", "middleware", "worker", "agent",
                        "background_task_site", "error_handler", "module_library"]


class ItemQuery:
    """Shared list parameters (search, status filter, sort, pagination)."""

    def __init__(self, run_id: Optional[str] = None, q: Optional[str] = Query(None, max_length=200), status: Optional[str] = Query(None, max_length=80),
                 limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0), sort: str = "name", desc: bool = False):
        self.run_id, self.q, self.status, self.limit, self.offset, self.sort, self.desc = run_id, q, status, limit, offset, sort, desc


async def _list(svc: PlatformAuditService, kind: str, p: ItemQuery):
    return await _guard(svc.list_items)(kind, p.run_id, p.q, p.status, p.limit, p.offset, p.sort, p.desc)


@router.get("/repositories")
async def list_repositories(user=READ, p: ItemQuery = Depends(), svc: PlatformAuditService = Depends(get_service)):
    return await _list(svc, "repository", p)


@router.get("/repositories/{item_id}")
async def get_repository(item_id: str, user=READ, svc: PlatformAuditService = Depends(get_service)):
    return await _guard(svc.get_item_of_kind)(item_id, ("repository",))


@router.get("/components")
async def list_components(user=READ, p: ItemQuery = Depends(), svc: PlatformAuditService = Depends(get_service)):
    """Backend components (one per API router module)."""
    return await _list(svc, "backend_service", p)


@router.get("/components/{item_id}")
async def get_component(item_id: str, user=READ, svc: PlatformAuditService = Depends(get_service)):
    return await _guard(svc.get_item_of_kind)(item_id, ("backend_service",))


@router.get("/engines")
async def list_engines(user=READ, p: ItemQuery = Depends(), svc: PlatformAuditService = Depends(get_service)):
    return await _list(svc, "engine", p)


@router.get("/engines/{item_id}")
async def get_engine(item_id: str, user=READ, svc: PlatformAuditService = Depends(get_service)):
    return await _guard(svc.get_item_of_kind)(item_id, ("engine",))


@router.get("/tests")
async def list_tests(user=READ, p: ItemQuery = Depends(), svc: PlatformAuditService = Depends(get_service)):
    """Discovered test files (static; pass/fail is unknown because tests are not executed)."""
    return await _list(svc, "test_file", p)


@router.get("/tests/{item_id}")
async def get_test(item_id: str, user=READ, svc: PlatformAuditService = Depends(get_service)):
    return await _guard(svc.get_item_of_kind)(item_id, ("test_file",))


@router.get("/inventory/{kind}")
async def list_inventory(kind: InventoryKind, user=READ, p: ItemQuery = Depends(), svc: PlatformAuditService = Depends(get_service)):
    """Any inventory kind (frontend modules, middleware, workers, assessments, ...). `kind` is validated against a fixed list."""
    return await _list(svc, kind, p)


@router.get("/inventory/{kind}/{item_id}")
async def get_inventory_item(kind: InventoryKind, item_id: str, user=READ, svc: PlatformAuditService = Depends(get_service)):
    return await _guard(svc.get_item_of_kind)(item_id, (kind,))


@router.get("/items/{item_id}")
async def get_item(item_id: str, user=READ, svc: PlatformAuditService = Depends(get_service)):
    return await _guard(svc.get_item)(item_id)


@router.get("/config")
async def get_config(user=READ, svc: PlatformAuditService = Depends(get_service)):
    """Read-only effective configuration of the audit module (no secrets, no filesystem paths)."""
    return svc.config_info()


@router.get("/apis")
async def list_apis(user=READ, svc: PlatformAuditService = Depends(get_service), run_id: Optional[str] = None, q: Optional[str] = Query(None, max_length=200),
                    method: Optional[str] = None, auth_required: Optional[bool] = None, limit: int = Query(50, ge=1, le=500),
                    offset: int = Query(0, ge=0), sort: str = "path", desc: bool = False):
    return await _guard(svc.list_apis)(run_id, q, method, auth_required, limit, offset, sort, desc)


@router.get("/apis/{api_id}")
async def get_api(api_id: str, user=READ, svc: PlatformAuditService = Depends(get_service)):
    return await _guard(svc.get_api)(api_id)


@router.get("/database/tables")
async def list_tables(user=READ, svc: PlatformAuditService = Depends(get_service), run_id: Optional[str] = None, q: Optional[str] = Query(None, max_length=200),
                      limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0), sort: str = "name", desc: bool = False):
    return await _guard(svc.list_tables)(run_id, q, limit, offset, sort, desc)


@router.post("/apis/{api_id}/check", dependencies=[Depends(require_entitlement("platform_audit"))])
async def check_api(api_id: str, request: Request, user=RUN, svc: PlatformAuditService = Depends(get_service)):
    """Controlled, non-destructive contract/health check of one discovered endpoint (GET only, in-process, status/timing/key-names only)."""
    from siorf.platform_audit.api_check import run_check
    api = await _guard(svc.get_api)(api_id)
    run = await _guard(svc.get_run)(api["run_id"])
    if (run.get("target_type") or "self") != "self":
        # The probe runs against THIS application; for another project's endpoint it would report on the wrong software.
        result = {"eligible": False, "api": f"{api['method']} {api['path']}",
                  "reason": "this endpoint belongs to an audited external project; the check can only call this platform's own application"}
    else:
        result = await run_check(request.app, api, dict(request.headers))
    await svc.record_event(api["run_id"], _actor(user), "api.checked", {"api": result["api"], "eligible": result["eligible"], "contract_ok": result.get("contract_ok")})
    return result


@router.get("/database/schemas")
async def database_schemas(user=READ, svc: PlatformAuditService = Depends(get_service), run_id: Optional[str] = None):
    """Database engines, schemas and migration/table counts derived statically (no live DB connection)."""
    return await _guard(svc.database_overview)(run_id)


@router.get("/database/comparison")
async def database_comparison(user=READ, svc: PlatformAuditService = Depends(get_service), run_id: Optional[str] = None):
    return await _guard(svc.database_comparison)(run_id)


@router.get("/database/tables/{table_id}")
async def get_table(table_id: str, user=READ, svc: PlatformAuditService = Depends(get_service)):
    return await _guard(svc.get_table)(table_id)


@router.get("/database/relationships")
async def list_relationships(user=READ, svc: PlatformAuditService = Depends(get_service), run_id: Optional[str] = None, rel_type: Optional[str] = None,
                             limit: int = Query(200, ge=1, le=1000), offset: int = Query(0, ge=0)):
    return await _guard(svc.list_relationships)(run_id, rel_type, limit, offset)


# ---- findings / evidence ----------------------------------------------
@router.get("/findings")
async def list_findings(user=READ, svc: PlatformAuditService = Depends(get_service), run_id: Optional[str] = None, kind: Optional[str] = None,
                        severity: Optional[str] = None, status: Optional[str] = None, q: Optional[str] = Query(None, max_length=200),
                        limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0), sort: str = "severity_rank", desc: bool = False):
    return await _guard(svc.list_findings)(run_id, kind, severity, status, q, limit, offset, sort, desc)


@router.get("/findings/{finding_id}")
async def get_finding(finding_id: str, user=READ, svc: PlatformAuditService = Depends(get_service)):
    return await _guard(svc.get_finding)(finding_id)


@router.patch("/findings/{finding_id}")
async def patch_finding(finding_id: str, body: PatchFinding, user=MANAGE, svc: PlatformAuditService = Depends(get_service)):
    return await _guard(svc.update_finding)(finding_id, body.status, body.note, _actor(user))


@router.get("/evidence")
async def list_evidence(user=READ, svc: PlatformAuditService = Depends(get_service), run_id: Optional[str] = None, q: Optional[str] = Query(None, max_length=200),
                        type: Optional[str] = None, limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0), sort: str = "path", desc: bool = False):
    return await _guard(svc.list_evidence)(run_id, q, type, limit, offset, sort, desc)


@router.get("/events")
async def list_events(user=READ, svc: PlatformAuditService = Depends(get_service), run_id: Optional[str] = None,
                      limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0)):
    return await _guard(svc.list_events)(run_id, limit, offset)


# ---- uploaded test / coverage reports ------------------------------------
_MULTIPART_OVERHEAD = 64 * 1024


async def _read_test_report_form(request: Request):
    """Read the multipart body under a hard size cap (enforced while streaming, whatever Content-Length claims) and split it."""
    if not request.headers.get("content-type", "").lower().startswith("multipart/form-data"):
        raise HTTPException(status_code=415, detail="Send multipart/form-data with the fields 'junit', optionally 'coverage' and 'commit_id'")
    limit = rr.MAX_UPLOAD_BYTES + _MULTIPART_OVERHEAD
    too_large = HTTPException(status_code=413, detail=f"The upload is larger than {rr.MAX_UPLOAD_BYTES // rr.MB} MB in total")
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > limit:
        raise too_large
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > limit:
            raise too_large
    request._body = bytes(body)                 # the form parser reads the already-capped body
    try:
        form = await request.form()
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=400, detail="The multipart body could not be parsed")
    files: Dict[str, list] = {"junit": [], "coverage": []}
    commit_id = None
    try:
        for field, value in form.multi_items():
            if field in files and not isinstance(value, str):
                if len(files[field]) >= max(rr.MAX_JUNIT_FILES, rr.MAX_COVERAGE_FILES):
                    raise HTTPException(status_code=422, detail=f"Too many '{field}' files")
                files[field].append((value.filename or field, await value.read()))
            elif field == "commit_id" and isinstance(value, str):
                commit_id = value
            else:
                raise HTTPException(status_code=422, detail="Unexpected form field; use file fields 'junit' and 'coverage' and the text field 'commit_id'")
    finally:
        await form.close()
    return files["junit"], files["coverage"], commit_id


@router.post("/runs/{run_id}/test-reports", status_code=201)
async def upload_test_report(run_id: str, request: Request, user=RUN, svc: PlatformAuditService = Depends(get_service)):
    """Attach test results produced elsewhere: JUnit XML (required, field `junit`) and coverage reports (optional, field `coverage`:
    Cobertura XML, lcov or coverage.py JSON), plus an optional `commit_id`. The files are parsed only; no test or code is executed."""
    await _guard(svc.get_run)(run_id)
    junit, coverage, commit_id = await _read_test_report_form(request)
    return await _guard(svc.add_test_report)(run_id, _actor(user), user.get("workspace_id"), junit, coverage, commit_id)


@router.get("/runs/{run_id}/test-reports")
async def list_test_reports(run_id: str, user=READ, svc: PlatformAuditService = Depends(get_service),
                            limit: int = Query(25, ge=1, le=50), offset: int = Query(0, ge=0)):
    return await _guard(svc.list_test_reports)(run_id, limit, offset)


@router.get("/test-reports/{report_id}")
async def get_test_report(report_id: str, user=READ, svc: PlatformAuditService = Depends(get_service)):
    """Totals, failing tests, router coverage and the comparison with the previous report for the same target."""
    return await _guard(svc.get_test_report)(report_id)


@router.get("/test-reports/{report_id}/coverage")
async def get_test_report_coverage(report_id: str, user=READ, svc: PlatformAuditService = Depends(get_service),
                                   q: Optional[str] = Query(None, max_length=200),
                                   match: Optional[Literal["unambiguous", "ambiguous", "not_in_inventory"]] = None,
                                   limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0)):
    return await _guard(svc.get_test_report_coverage)(report_id, q, match, limit, offset)


# ---- reports -----------------------------------------------------------
@router.get("/reports")
async def list_reports(user=READ, svc: PlatformAuditService = Depends(get_service), run_id: Optional[str] = None,
                       limit: int = Query(25, ge=1, le=200), offset: int = Query(0, ge=0)):
    return await _guard(svc.list_reports)(run_id, limit, offset)


@router.post("/reports/{run_id}/generate", status_code=201)
async def generate_report(run_id: str, format: str = Query("json", pattern="^(json|csv|pdf)$"),
                          inventory: str = Query("apis", pattern="^(apis|tables|findings|frontend|engines)$"),
                          user=RUN, svc: PlatformAuditService = Depends(get_service)):
    rep = await _guard(svc.generate_report)(run_id, format, _actor(user), inventory)
    return {k: rep[k] for k in ("report_id", "run_id", "format", "sha256", "created_at")}


_MEDIA = {"json": "application/json", "csv": "text/csv; charset=utf-8", "pdf": "application/pdf"}


@router.get("/reports/{report_id}")
async def get_report(report_id: str, download: bool = False, user=READ, svc: PlatformAuditService = Depends(get_service)):
    rep = await _guard(svc.get_report)(report_id)
    if download:
        payload = base64.b64decode(rep["content"]) if rep["format"] == "pdf" else rep["content"]
        return Response(payload, media_type=_MEDIA[rep["format"]],
                        headers={"Content-Disposition": f'attachment; filename="platform-audit-{report_id}.{rep["format"]}"', "X-Content-Type-Options": "nosniff"})
    return {k: rep[k] for k in ("report_id", "run_id", "format", "sha256", "created_at")}
