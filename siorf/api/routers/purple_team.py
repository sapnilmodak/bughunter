"""
Purple-team exercise API — scenario templates, runs, phase links to binary analysis,
and phase-scoped exploit PoC generation (delegates to BinaryAnalysisEngine).
"""

from __future__ import annotations

import asyncio
import time
import uuid
from typing import Any, Dict, List, Optional, Union

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission
from siorf.api.dependencies import get_database
# The exploit gates are the binary-analysis router's own, so this route cannot drift into a weaker path.
from siorf.api.routers.binary_analysis import (
    _authorize_analysis_owner,
    _build_analysis_applicability,
    _build_not_applicable_message,
    _canonicalize_vulnerability_for_exploit,
    _match_stored_finding_tier,
    _recover_vulnerabilities,
)
from siorf.campaigns.gate import enforce_campaign_gate
from siorf.api.services.binary_analysis_service import BinaryAnalysisService, get_binary_analysis_service
from siorf.api.services.purple_team_service import PurpleTeamService, get_purple_team_service
from siorf.purple_team.group_scenarios import (
    GroupScenarioError,
    build_group_scenario,
    group_coverage,
    list_groups,
)
from siorf.purple_team.detection_stubs import generate_detection_pack
from siorf.purple_team.shellcode_link import shellcode_capabilities
from siorf.purple_team.group_insights import (
    business_impact,
    navigator_layer,
    coverage_navigator_layer,
    detection_gaps,
)
from siorf.threat_intel.group_sync import GroupSyncManager
from siorf.binary_analysis.deep_flow import run_deep_analysis, shape_deep_result
from siorf.binary_analysis import BinaryAnalysisEngine
from siorf.binary_analysis.exploit_formatting import (
    build_storage_blob,
    flatten_exploit_row,
    normalize_client_vulnerability,
)
from siorf.binary_analysis.shellcode.shellcode_errors import ShellcodeCapabilityUnavailable
from siorf.config import Config
from siorf.core.scope_enforcement_engine import ScopeEnforcementEngine
from siorf.exploitation.poc_runner import PoCExecutionError, PoCRunner
from siorf.purple_team.lab_integration import get_flow_payload
from siorf.purple_team.phase_executors import PhaseExecutionError, execute_phase, get_executor
from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository
from siorf.utils.logger import Logger
from siorf.billing.entitlements import require_entitlement
from siorf.utils.credential_crypto import encrypt_credential

router = APIRouter(prefix="/api/v1/purple-team", tags=["purple-team"])
logger = Logger.get_logger(__name__)

_authorized_targets_repo: Optional[AuthorizedTargetsRepository] = None
_poc_runner: Optional[PoCRunner] = None


async def _get_authorized_targets_repo() -> AuthorizedTargetsRepository:
    global _authorized_targets_repo
    if _authorized_targets_repo is None:
        from siorf.api.dependencies import get_database

        db = await get_database()
        _authorized_targets_repo = AuthorizedTargetsRepository(db)
    return _authorized_targets_repo


async def _get_poc_runner() -> PoCRunner:
    global _poc_runner
    if _poc_runner is None:
        from siorf.api.dependencies import get_database
        from siorf.storage.exploitdb_repository import ExploitDBRepository

        db = await get_database()
        repo = await _get_authorized_targets_repo()
        _poc_runner = PoCRunner(
            db=db,
            exploitdb_repo=ExploitDBRepository(db),
            authorized_targets_repo=repo,
            scope_engine=ScopeEnforcementEngine(config={"strict_scope": False, "auto_block": True}),
        )
    return _poc_runner


class PhaseUpdateRequest(BaseModel):
    """Update a single phase: attach analysis and/or status."""

    analysis_id: Optional[str] = None
    status: Optional[str] = Field(
        default=None,
        description="pending | in_progress | completed | skipped | failed",
    )
    notes: Optional[str] = None

    model_config = {"extra": "forbid"}


class CreateScenarioRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=256)
    description: str = Field(default="", max_length=4000)
    phases: List[Dict[str, Any]] = Field(..., min_length=1)

    model_config = {"extra": "forbid"}


class CreateRunRequest(BaseModel):
    scenario_id: str = Field(..., min_length=1)
    title: Optional[str] = Field(default=None, max_length=256)
    workspace_id: Optional[str] = Field(default=None, max_length=64, description="Share the run with a workspace you belong to; without it only you (and administrators) can see it")

    model_config = {"extra": "forbid"}


def _is_admin(user: Dict[str, Any]) -> bool:
    return str(user.get("role", "")).lower() == "admin" or "system:admin" in [getattr(p, "value", p) for p in user.get("permissions", [])]


async def _visible_run(svc: PurpleTeamService, run_id: str, user: Dict[str, Any]) -> Dict[str, Any]:
    """The run, only if this user may see it: its creator, a member of its workspace, or an administrator. Anyone else gets the same 404 as for a missing run."""
    run = await svc.get_run(run_id)
    if run and not _is_admin(user):
        uid = user.get("user_id")
        ws = run.get("workspace_id")
        if not (uid and (run.get("created_by") == uid or (ws and ws in await svc.workspaces_of(uid)))):
            run = None
    if not run:
        raise HTTPException(status_code=404, detail="Run not found")
    return run


class RunStatusRequest(BaseModel):
    status: str = Field(..., description="active | completed | cancelled")

    model_config = {"extra": "forbid"}


class LabPathUpdateRequest(BaseModel):
    """Save red-team lab checkout path (stored in SIORF DB). Requires account password."""

    red_team_lab_root: str = Field(default="", max_length=4096)
    password: str = Field(..., min_length=1, description="Current login password")

    model_config = {"extra": "forbid"}


class ExploitGenerationRequest(BaseModel):
    """Same contract as binary-analysis exploit endpoint."""

    type: Optional[str] = None
    exploit_type: Optional[str] = None
    address: Union[int, str] = Field(default=0)
    severity: str = Field(default="medium")
    description: str = Field(default="")
    evidence: Optional[Any] = None

    model_config = {"extra": "forbid"}


@router.get("/flow")
async def get_purple_team_flow(
    svc: PurpleTeamService = Depends(get_purple_team_service),
    _user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ)),
) -> Dict[str, Any]:
    """
    Canonical order for SIORF purple-team + binary analysis + optional external lab.

    Lab path is configured in-app (database), not via environment variables.
    Flow copy is loaded from ``siorf/purple_team/data/flow_definition.json``.
    """
    lab = await svc.get_lab_status()
    payload = get_flow_payload()
    return {**payload, "external_red_team_lab": lab}


@router.get("/lab")
async def get_lab_settings(
    svc: PurpleTeamService = Depends(get_purple_team_service),
    _user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ)),
) -> Dict[str, Any]:
    """Current red-team lab path (from database) and directory existence."""
    return {"external_red_team_lab": await svc.get_lab_status()}


@router.get("/lab-inventory")
async def get_red_team_lab_inventory(
    limit: int = 400,
    max_depth: int = 4,
    svc: PurpleTeamService = Depends(get_purple_team_service),
    _user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ)),
) -> Dict[str, Any]:
    """
    Read-only catalog of scannable text/config scripts under the configured lab path.

    SIORF does not execute, import, or run these files — for operator reference only.
    """
    from pathlib import Path

    from siorf.purple_team.lab_attack_inventory import build_red_team_lab_inventory

    cap = max(1, min(limit, 2000))
    depth = max(1, min(max_depth, 8))
    lab = await svc.get_lab_status()
    if not lab.get("path_exists") or not lab.get("resolved_path"):
        return {
            "ok": False,
            "items": [],
            "by_category": {},
            "truncated": False,
            "external_red_team_lab": lab,
            "message": "Red-team lab path is not available or does not exist on the server.",
        }
    try:
        root = Path(str(lab["resolved_path"])).resolve()
    except (OSError, ValueError) as e:
        raise HTTPException(status_code=400, detail="Invalid lab path") from e

    data = build_red_team_lab_inventory(root, max_depth=depth, limit=cap)
    msg = data.pop("message", None)
    if msg:
        return {
            "ok": False,
            "external_red_team_lab": lab,
            "message": msg,
            **data,
        }
    return {"ok": True, "external_red_team_lab": lab, **data}


@router.put("/lab")
async def update_lab_settings(
    body: LabPathUpdateRequest,
    svc: PurpleTeamService = Depends(get_purple_team_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_CREATE)),
) -> Dict[str, Any]:
    """
    Save lab checkout path after password confirmation.
    Does not execute anything under that path.
    """
    uid = current_user.get("user_id")
    if not uid:
        raise HTTPException(status_code=401, detail="Missing user id")
    try:
        updated = await svc.set_red_team_lab_root(
            body.red_team_lab_root,
            body.password,
            str(uid),
        )
        return {"status": "success", "external_red_team_lab": updated}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e


def _phase_state(run: Dict[str, Any], phase_id: str) -> Optional[Dict[str, Any]]:
    for p in run.get("phases_state") or []:
        if p.get("phase_id") == phase_id:
            return p
    return None


@router.get("/scenarios")
async def list_scenarios(
    svc: PurpleTeamService = Depends(get_purple_team_service),
    _user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ)),
) -> Dict[str, Any]:
    items = await svc.list_scenarios()
    return {"items": items, "total": len(items)}


@router.post("/scenarios")
async def create_scenario(
    body: CreateScenarioRequest,
    svc: PurpleTeamService = Depends(get_purple_team_service),
    _user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_CREATE)),
) -> Dict[str, Any]:
    try:
        created = await svc.create_custom_scenario(body.name, body.description, body.phases)
        return {"status": "success", "scenario": created}
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e)) from e


@router.get("/scenarios/{scenario_id}")
async def get_scenario(
    scenario_id: str,
    svc: PurpleTeamService = Depends(get_purple_team_service),
    _user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ)),
) -> Dict[str, Any]:
    s = await svc.get_scenario(scenario_id)
    if not s:
        raise HTTPException(status_code=404, detail="Scenario not found")
    return {"scenario": s}


@router.get("/groups")
async def list_attack_groups(
    _user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ)),
) -> Dict[str, Any]:
    """Documented ATT&CK threat actors available for emulation, from the synced
    group catalog (siorf.threat_intel.group_sync). Empty until a sync has run."""
    items = list_groups()
    return {"items": items, "total": len(items)}


@router.post("/groups/{group_id}/scenario")
async def create_scenario_from_group(
    group_id: str,
    svc: PurpleTeamService = Depends(get_purple_team_service),
    _user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_CREATE)),
) -> Dict[str, Any]:
    """Generate a runnable purple-team scenario from an ATT&CK group's documented
    techniques and persist it as a custom scenario. The scenario still runs only
    against authorized targets through the same per-phase gates."""
    try:
        scenario = build_group_scenario(group_id)
    except GroupScenarioError as e:
        raise HTTPException(status_code=404, detail=str(e)) from e
    try:
        created = await svc.create_custom_scenario(
            scenario["name"], scenario["description"], scenario["phases"]
        )
        return {"status": "success", "scenario": created, "generated_from": scenario["source"]}
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e)) from e


@router.post("/groups/sync")
async def sync_attack_groups(
    current_user: Dict[str, Any] = Depends(require_permission(Permission.PURPLE_ADMIN)),
) -> Dict[str, Any]:
    """Admin-only: pull the ATT&CK group -> technique catalog from the official
    MITRE STIX feed so the actor list is current. Pull-only, touches no target."""
    if not _is_admin(current_user):
        raise HTTPException(status_code=403, detail="ATT&CK group sync is restricted to administrators")
    result = await GroupSyncManager().sync()
    if result.get("status") != "ok":
        raise HTTPException(status_code=502, detail=result.get("error") or "ATT&CK group sync failed")
    return result


@router.get("/groups/{group_id}/coverage")
async def get_group_coverage(
    group_id: str,
    _user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ)),
) -> Dict[str, Any]:
    """Pre-exercise coverage for an ATT&CK group: auto-executable vs operator-driven
    techniques by tactic, and how many have documented mitigations. Starts no run."""
    try:
        return group_coverage(group_id)
    except GroupScenarioError as e:
        raise HTTPException(status_code=404, detail=str(e)) from e


class DeepSourceRequest(BaseModel):
    source: str = Field(..., max_length=200_000, description="C/C++ source to compile and analyze")
    language: str = Field(default="c", description="c or cpp")
    fuzz: bool = Field(default=True, description="Run the sandbox fuzzer if available")
    poc_input: Optional[str] = Field(default=None, max_length=1_000_000, description="Known crashing input to confirm deterministically (sent to the target over stdin)")


@router.post("/deep-analysis/source", dependencies=[Depends(require_entitlement("purple_team", charge=False))])
async def deep_analysis_source(
    body: DeepSourceRequest,
    current_user: Dict[str, Any] = Depends(require_permission(Permission.PURPLE_ADMIN)),
) -> Dict[str, Any]:
    """Admin-only: compile C/C++ source (ASan + debug) and run the deep overflow
    flow (static stack/heap flags; confirmed crash + dump when the sandbox is
    available). Compilation only here; the binary is executed solely inside the
    locked-down sandbox. No exploit is generated by this endpoint."""
    if not _is_admin(current_user):
        raise HTTPException(status_code=403, detail="Deep source analysis is restricted to administrators")
    from siorf.binary_analysis.sandbox.runner import sandbox_status
    sandbox = bool(sandbox_status().get("available"))
    config = Config()
    engine = BinaryAnalysisEngine(config=config.config)
    try:
        result = await run_deep_analysis(
            engine, source=body.source, language=body.language, fuzz=body.fuzz, sandbox_available=sandbox,
            poc_input=body.poc_input.encode("utf-8", "replace") if body.poc_input else None,
        )
    finally:
        await engine.cleanup()
    return result


@router.get("/deep-analysis/{analysis_id}")
async def deep_analysis_existing(
    analysis_id: str,
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ)),
) -> Dict[str, Any]:
    """Deep overflow view of an already-analyzed binary: stack/heap findings and
    any crash dumps, shaped from the stored analysis. Read-only."""
    analysis = await analysis_service.get_analysis(analysis_id)
    if not analysis:
        raise HTTPException(status_code=404, detail="Analysis not found")
    _authorize_analysis_owner(analysis, current_user)
    results = analysis.get("results") or {}
    if not isinstance(results, dict):
        results = {}
    static_blob = results.get("static_analysis") if isinstance(results.get("static_analysis"), dict) else {}
    dyn_blob = results.get("dynamic_analysis") if isinstance(results.get("dynamic_analysis"), dict) else {}
    static_findings = [f for f in (static_blob.get("vulnerabilities") or static_blob.get("findings") or []) if isinstance(f, dict)]
    crash_findings = [f for f in (dyn_blob.get("findings") or dyn_blob.get("crashes") or []) if isinstance(f, dict)]
    return shape_deep_result(
        input_kind="binary", static_findings=static_findings, crash_findings=crash_findings,
        binary_name=analysis.get("filename") or analysis.get("original_filename"),
    )


@router.get("/shellcode-capabilities")
async def get_shellcode_capabilities(
    _user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ)),
) -> Dict[str, Any]:
    """Read-only descriptor of the binary-exploit/shellcode capability used by
    binary_exploit_dev phases. Produces nothing; generation stays behind the
    gated POST .../phases/{phase_id}/exploit endpoint."""
    return shellcode_capabilities()


@router.post("/analyses/{analysis_id}/shellcode", dependencies=[Depends(require_entitlement("purple_team", charge=False))])
async def admin_generate_shellcode(
    analysis_id: str,
    body: ExploitGenerationRequest,
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.PURPLE_ADMIN)),
) -> Dict[str, Any]:
    """Admin-only shellcode/exploit generation from a binary analysis.

    Requires purple:admin (admin-only) ON TOP OF the same gates as
    POST /binary-analysis/{id}/exploit: the caller must own the analysis, it
    must support executable analysis, and the vulnerability must match a stored
    finding at 'confirmed' confidence. No weaker path than the existing one -
    this only adds the admin requirement for a standalone (run-independent)
    generation. Produces nothing against a live target."""
    if not _is_admin(current_user):
        raise HTTPException(status_code=403, detail="Shellcode generation is restricted to administrators")

    analysis = await analysis_service.get_analysis(analysis_id)
    if not analysis:
        raise HTTPException(status_code=404, detail="Analysis not found")
    _authorize_analysis_owner(analysis, current_user)

    results_blob = analysis.get("results") or {}
    if not isinstance(results_blob, dict):
        results_blob = {}
    applicability = _build_analysis_applicability(results_blob)
    if not applicability.get("supports_executable_analysis", True):
        raise HTTPException(status_code=400, detail=_build_not_applicable_message(applicability, "Shellcode generation"))

    try:
        vulnerability = normalize_client_vulnerability(body.model_dump())
        vulnerability = _canonicalize_vulnerability_for_exploit(vulnerability, results_blob)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e)) from e

    matched_tier = _match_stored_finding_tier(vulnerability, _recover_vulnerabilities(results_blob))
    if matched_tier is None:
        raise HTTPException(status_code=422, detail="No stored finding on this analysis matches this vulnerability (type/address/description)")
    if matched_tier != "confirmed":
        raise HTTPException(status_code=422, detail=f"This finding is '{matched_tier}', not 'confirmed'. Shellcode generation requires confirmed evidence.")

    config = Config()
    try:
        engine = BinaryAnalysisEngine(config=config.config)
        try:
            results = await engine.develop_exploit(vulnerability)
        finally:
            await engine.cleanup()
    except (ValueError, NotImplementedError, ShellcodeCapabilityUnavailable) as e:
        logger.warning(f"Admin shellcode generation rejected: {e}")
        raise HTTPException(status_code=400, detail=str(e)) from e

    if not results.get("success"):
        raise HTTPException(status_code=400, detail=results.get("error") or "Shellcode generation failed")

    exploit_id = str(uuid.uuid4())
    storage = build_storage_blob(True, vulnerability, results, None)
    await analysis_service.save_exploit(analysis_id, exploit_id, storage)
    logger.info("Admin shellcode generated: analysis=%s exploit=%s by=%s", analysis_id, exploit_id, current_user.get("user_id"))
    return {"status": "success", "exploit_id": exploit_id, "analysis_id": analysis_id, "exploit": results}


@router.get("/groups/{group_id}/detections")
async def get_group_detection_stubs(
    group_id: str,
    _user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ)),
) -> Dict[str, Any]:
    """Non-functional Sigma/YARA detection stubs (one per technique) to fill in
    and validate against during the group's emulation run."""
    try:
        return generate_detection_pack(group_id)
    except GroupScenarioError as e:
        raise HTTPException(status_code=404, detail=str(e)) from e


@router.get("/groups/{group_id}/business-impact")
async def get_group_business_impact(
    group_id: str,
    _user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ)),
) -> Dict[str, Any]:
    """Heuristic business-risk framing for an actor, grounded in its documented
    ATT&CK techniques (not a quantitative loss estimate)."""
    try:
        return business_impact(group_id)
    except GroupScenarioError as e:
        raise HTTPException(status_code=404, detail=str(e)) from e


@router.get("/navigator/coverage")
async def get_coverage_navigator_layer(
    _user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ)),
) -> Dict[str, Any]:
    """ATT&CK Navigator heatmap across all synced groups (technique frequency)."""
    return coverage_navigator_layer()


@router.get("/groups/{group_id}/detection-gaps")
async def get_group_detection_gaps(
    group_id: str,
    _user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ)),
) -> Dict[str, Any]:
    """Techniques of this actor with no documented ATT&CK detection strategy, plus its tooling."""
    try:
        return detection_gaps(group_id)
    except GroupScenarioError as e:
        raise HTTPException(status_code=404, detail=str(e)) from e


@router.get("/groups/{group_id}/navigator")
async def get_group_navigator_layer(
    group_id: str,
    _user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ)),
) -> Dict[str, Any]:
    """ATT&CK Navigator v4 layer: auto-emulatable vs operator-driven techniques
    for this actor, ready to import into the ATT&CK Navigator."""
    try:
        return navigator_layer(group_id)
    except GroupScenarioError as e:
        raise HTTPException(status_code=404, detail=str(e)) from e


@router.post("/runs")
async def create_run(
    body: CreateRunRequest,
    svc: PurpleTeamService = Depends(get_purple_team_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_CREATE)),
) -> Dict[str, Any]:
    uid = current_user.get("user_id")
    ws = (body.workspace_id or "").strip() or None
    if ws and not _is_admin(current_user) and ws not in await svc.workspaces_of(uid):
        raise HTTPException(status_code=403, detail="Not a member of this workspace")
    try:
        run = await svc.create_run(body.scenario_id, body.title, owner=uid, workspace_id=ws)
        return {"status": "success", "run": run}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e


@router.get("/runs")
async def list_runs(
    limit: int = 50,
    svc: PurpleTeamService = Depends(get_purple_team_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ)),
) -> Dict[str, Any]:
    items = await svc.list_runs(limit=limit, viewer=None if _is_admin(current_user) else str(current_user.get("user_id")))
    return {"items": items, "total": len(items)}


@router.get("/runs/{run_id}")
async def get_run(
    run_id: str,
    svc: PurpleTeamService = Depends(get_purple_team_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ)),
) -> Dict[str, Any]:
    return {"run": await _visible_run(svc, run_id, current_user)}


@router.patch("/runs/{run_id}/status")
async def patch_run_status(
    run_id: str,
    body: RunStatusRequest,
    svc: PurpleTeamService = Depends(get_purple_team_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_UPDATE)),
) -> Dict[str, Any]:
    await _visible_run(svc, run_id, current_user)
    try:
        run = await svc.update_run_status(run_id, body.status)
        if not run:
            raise HTTPException(status_code=404, detail="Run not found")
        return {"status": "success", "run": run}
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e)) from e


@router.patch("/runs/{run_id}/phases/{phase_id}")
async def patch_phase(
    run_id: str,
    phase_id: str,
    body: PhaseUpdateRequest,
    svc: PurpleTeamService = Depends(get_purple_team_service),
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_UPDATE)),
) -> Dict[str, Any]:
    current = await _visible_run(svc, run_id, current_user)
    if body.analysis_id is not None:
        aid = str(body.analysis_id).strip()
        if aid:
            existing = await analysis_service.get_analysis(aid)
            if not existing:
                raise HTTPException(status_code=400, detail="analysis_id does not exist")
            # Attaching an analysis needs access to it; re-saving the one already attached does not.
            if aid != (_phase_state(current, phase_id) or {}).get("analysis_id"):
                _authorize_analysis_owner(existing, current_user)
    try:
        run = await svc.update_phase(
            run_id,
            phase_id,
            analysis_id=body.analysis_id,
            phase_status=body.status,
            notes=body.notes,
        )
        return {"status": "success", "run": run}
    except ValueError as e:
        msg = str(e)
        code = 404 if "not found" in msg.lower() else 422
        raise HTTPException(status_code=code, detail=msg) from e


@router.post("/runs/{run_id}/phases/{phase_id}/exploit", dependencies=[Depends(require_entitlement("purple_team", charge=False))])
async def generate_phase_exploit(
    run_id: str,
    phase_id: str,
    body: ExploitGenerationRequest,
    svc: PurpleTeamService = Depends(get_purple_team_service),
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_CREATE)),
) -> Dict[str, Any]:
    """
    Generate a PoC exploit for the binary analysis attached to this phase.
    Uses the same engine path and the same gates as POST /binary-analysis/{id}/exploit:
    analysis ownership, applicability, and a stored finding at "confirmed" confidence.
    """
    run = await _visible_run(svc, run_id, current_user)
    phase = _phase_state(run, phase_id)
    if not phase:
        raise HTTPException(status_code=404, detail="Phase not found in run")
    analysis_id = phase.get("analysis_id")
    if not analysis_id:
        raise HTTPException(
            status_code=400,
            detail="Attach a binary analysis to this phase before generating an exploit",
        )
    analysis = await analysis_service.get_analysis(analysis_id)
    if not analysis:
        raise HTTPException(status_code=400, detail="Linked analysis_id does not exist")
    _authorize_analysis_owner(analysis, current_user)

    results_blob = analysis.get("results") or {}
    if not isinstance(results_blob, dict):
        results_blob = {}
    applicability = _build_analysis_applicability(results_blob)
    if not applicability.get("supports_executable_analysis", True):
        raise HTTPException(status_code=400, detail=_build_not_applicable_message(applicability, "Exploit generation"))

    try:
        vulnerability = normalize_client_vulnerability(body.model_dump())
        vulnerability = _canonicalize_vulnerability_for_exploit(vulnerability, results_blob)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e)) from e

    matched_tier = _match_stored_finding_tier(vulnerability, _recover_vulnerabilities(results_blob))
    if matched_tier is None:
        raise HTTPException(status_code=422, detail="No stored finding on this analysis matches this vulnerability (type/address/description)")
    if matched_tier != "confirmed":
        raise HTTPException(status_code=422, detail=f"This finding is '{matched_tier}', not 'confirmed'. Exploit generation requires confirmed evidence.")

    config = Config()
    try:
        engine = BinaryAnalysisEngine(config=config.config)
        try:
            results = await engine.develop_exploit(vulnerability)
        finally:
            await engine.cleanup()
    except (ValueError, NotImplementedError, ShellcodeCapabilityUnavailable) as e:
        logger.warning(f"Exploit generation rejected: {e}")
        raise HTTPException(status_code=400, detail=str(e)) from e

    if not results.get("success"):
        raise HTTPException(
            status_code=400,
            detail=results.get("error") or "Exploit generation failed",
        )

    exploit_id = str(uuid.uuid4())
    storage = build_storage_blob(True, vulnerability, results, None)
    await analysis_service.save_exploit(analysis_id, exploit_id, storage)
    await svc.append_exploit_to_phase(run_id, phase_id, exploit_id)
    updated = await svc.get_run(run_id)

    return {
        "status": "success",
        "exploit_id": exploit_id,
        "analysis_id": analysis_id,
        "exploit": results,
        "summary": flatten_exploit_row(
            {
                "exploit_id": exploit_id,
                "analysis_id": analysis_id,
                "exploit_data": storage,
                "created_at": time.time(),
            },
            analysis_id,
        ),
        "run": updated,
    }


class PhaseExecuteRequest(BaseModel):
    """
    Runs the phase's execution_kind against target via an existing
    safety-gated engine (see siorf/purple_team/phase_executors.py).

    exploit_poc phases require a confirm_token from a prior call to
    POST /api/v1/poc/{edb_id}/preview (siorf/api/routers/exploitdb.py) —
    there is no single-call "run this" path for PoC scripts, mirroring
    poc_runner.py's own two-call preview/execute design.
    """

    target: str = Field(..., min_length=1, max_length=2048)
    edb_id: Optional[str] = Field(default=None, description="Required for exploit_poc phases")
    confirm_token: Optional[str] = Field(default=None, description="Required for exploit_poc phases")
    workspace_id: Optional[str] = Field(default=None, max_length=64, description="Required together with campaign_id")
    campaign_id: Optional[str] = Field(default=None, max_length=64, description="Campaign that authorizes this execution; mandatory when CAMPAIGN_REQUIRED_FOR_SCANS=true")

    model_config = {"extra": "forbid"}


def _phase_definition(run: Dict[str, Any], phase_id: str) -> Optional[Dict[str, Any]]:
    scenario = run.get("scenario") or {}
    for p in scenario.get("phases") or []:
        if p.get("phase_id") == phase_id:
            return p
    return None


@router.post("/runs/{run_id}/phases/{phase_id}/execute", dependencies=[Depends(require_entitlement("purple_team"))])
async def execute_run_phase(
    run_id: str,
    phase_id: str,
    body: PhaseExecuteRequest,
    svc: PurpleTeamService = Depends(get_purple_team_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_CREATE)),
    db: Any = Depends(get_database),
) -> Dict[str, Any]:
    """
    Starts automated execution of a phase against an authorized target.

    Returns immediately with execution_status="running"; poll
    GET .../phases/{phase_id}/execution for the result. Fails fast (before
    scheduling any background work) if the phase has no automated executor,
    the target is not authorized, or the kill switch is disabled — mirrors
    the fail-fast shape of POST /api/v1/recon/start.
    """
    run = await _visible_run(svc, run_id, current_user)
    if run.get("workspace_id") and body.workspace_id and body.workspace_id != run["workspace_id"]:
        raise HTTPException(status_code=422, detail="workspace_id does not match the workspace of this run")
    phase_def = _phase_definition(run, phase_id)
    if not phase_def:
        raise HTTPException(status_code=404, detail="Phase not found in run")

    execution_kind = phase_def.get("execution_kind", "manual")
    if get_executor(execution_kind) is None:
        raise HTTPException(
            status_code=400,
            detail=f"Phase '{phase_id}' has no automated executor (execution_kind='{execution_kind}'); "
            "update its status manually via PATCH .../phases/{phase_id}",
        )

    target = body.target.strip()
    if not target:
        raise HTTPException(status_code=400, detail="target must not be empty")

    authorized_targets_repo = await _get_authorized_targets_repo()
    is_authorized, _ = await authorized_targets_repo.is_authorized(target)
    if not is_authorized:
        raise HTTPException(
            status_code=403,
            detail=f"{target} is not an authorized target. Add it to authorized_targets first.",
        )

    if execution_kind == "exploit_poc" and not (body.edb_id and body.confirm_token):
        raise HTTPException(
            status_code=400,
            detail="exploit_poc phases require edb_id and confirm_token from a prior "
            "POST /api/v1/poc/{edb_id}/preview call",
        )

    # Same campaign gate as scans/recon/discovery: a named campaign must authorize this target (active, role, scope, ROE window), and CAMPAIGN_REQUIRED_FOR_SCANS makes one mandatory.
    await enforce_campaign_gate(db, current_user, body.workspace_id, body.campaign_id, target, "purple_team")

    executed_by = current_user.get("user_id", "unknown")
    try:
        run = await svc.start_phase_execution(run_id, phase_id, target, executed_by)
    except ValueError as e:
        raise HTTPException(status_code=409, detail=str(e)) from e

    job = {"phase_def": phase_def, "execution_kind": execution_kind, "target": target,
           "executed_by": executed_by}

    def local():
        return _run_phase_execution_background(
            run_id=run_id, phase_id=phase_id, edb_id=body.edb_id, confirm_token=body.confirm_token,
            svc=svc, authorized_targets_repo=authorized_targets_repo, **job)

    from siorf.durable_queue.authz import actor
    from siorf.durable_queue.runtime import launch

    payload = {"args": job, "who": actor(
        current_user, Permission.SCANS_CREATE.value,
        workspace_id=body.workspace_id, campaign_id=body.campaign_id)}
    if execution_kind == "exploit_poc":
        # Redeemed by whichever worker runs the job: once, and only while it has not expired.
        payload["poc"] = {"edb_id": body.edb_id, "confirm_token": encrypt_credential(body.confirm_token)}
    await launch(
        "purple_phase", f"{run_id}:{phase_id}", local, payload,
        owner_id=current_user.get("user_id"), spawn=asyncio.create_task,
    )

    return {"status": "started", "run": run}


async def _run_phase_execution_background(
    run_id: str,
    phase_id: str,
    phase_def: Dict[str, Any],
    execution_kind: str,
    target: str,
    executed_by: str,
    edb_id: Optional[str],
    confirm_token: Optional[str],
    svc: PurpleTeamService,
    authorized_targets_repo: AuthorizedTargetsRepository,
) -> None:
    import os

    started_at = time.time()
    timeout_seconds = float(os.getenv("PURPLE_TEAM_PHASE_TIMEOUT_SECONDS", "300"))
    context: Dict[str, Any] = {
        "authorized_targets_repo": authorized_targets_repo,
        "executed_by": executed_by,
    }
    if execution_kind == "exploit_poc":
        context["edb_id"] = edb_id
        context["confirm_token"] = confirm_token
        context["poc_runner"] = await _get_poc_runner()

    result = None
    error: Optional[str] = None
    try:
        result = await asyncio.wait_for(
            execute_phase(execution_kind, target, phase_def, context),
            timeout=timeout_seconds,
        )
    except PhaseExecutionError as e:
        error = f"{e.code}: {e.message}"
        logger.warning(
            "Purple-team phase execution denied: run=%s phase=%s reason=%s", run_id, phase_id, error
        )
    except PoCExecutionError as e:
        error = f"{e.code}: {e.message}"
        logger.warning(
            "Purple-team phase execution (PoC) denied: run=%s phase=%s reason=%s", run_id, phase_id, error
        )
    except asyncio.TimeoutError:
        error = f"execution_timeout: exceeded {timeout_seconds}s"
        logger.warning("Purple-team phase execution timed out: run=%s phase=%s", run_id, phase_id)
    except Exception as e:  # noqa: BLE001
        error = f"execution_error: {e}"
        logger.error(
            "Purple-team phase execution failed: run=%s phase=%s error=%s", run_id, phase_id, e, exc_info=True
        )

    try:
        await svc.record_phase_execution_result(
            run_id, phase_id, executed_by, started_at, result=result, error=error
        )
    except Exception as e:  # noqa: BLE001
        logger.error(
            "Failed to record purple-team phase execution result: run=%s phase=%s error=%s",
            run_id,
            phase_id,
            e,
            exc_info=True,
        )


@router.get("/runs/{run_id}/phases/{phase_id}/execution")
async def get_phase_execution(
    run_id: str,
    phase_id: str,
    svc: PurpleTeamService = Depends(get_purple_team_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ)),
) -> Dict[str, Any]:
    """Poll endpoint for phase execution status, mirroring GET /recon/{scan_id}/progress."""
    run = await _visible_run(svc, run_id, current_user)
    phase_state = _phase_state(run, phase_id)
    if not phase_state:
        raise HTTPException(status_code=404, detail="Phase not found in run")

    log = await svc.get_phase_execution_log(run_id, phase_id)
    return {
        "execution_status": phase_state.get("execution_status", "not_started"),
        "execution_target": phase_state.get("execution_target"),
        "last_error": phase_state.get("last_error"),
        "log": log,
    }
