"""Unified repository review API.

Runs code audit, secrets, SAST, container/IaC, and CSPM over one Git snapshot,
then returns a single evidence-first professional report.
"""

from __future__ import annotations

import asyncio
import hashlib
import time
import uuid
import zipfile
from collections import Counter
from io import BytesIO
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel, Field

from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission
from siorf.api.services.ai_review_service import AIReviewService
from siorf.billing.entitlements import require_entitlement
from siorf.code_audit import CodeAuditEngine
from siorf.code_audit.deep_review import build_unified_review, ci_gate, final_verdict, refresh_review_indexes
from siorf.code_audit.git_source import GitSourceError, clone_git_source_to_zip
from siorf.code_audit.professional_export import build_professional_pdf, build_professional_sarif, build_professional_xlsx
from siorf.code_audit.sca_enrichment import enrich_dependency_risk_with_osv
from siorf.config import Config
from siorf.container import ContainerScanEngine
from siorf.cspm import CSPMEngine
from siorf.sast import SASTEngine
from siorf.secrets_scan import SecretsScanEngine
from siorf.api.dependencies import get_database
from siorf.durable_queue.authz import actor
from siorf.durable_queue.jobs import load_repo_review, save_repo_review
from siorf.durable_queue.runtime import get_queue
from siorf.utils.credential_crypto import encrypt_credential
from siorf.utils.logger import Logger

router = APIRouter(prefix="/api/v1/repo-review", tags=["repo-review"])
logger = Logger.get_logger(__name__)

_JOBS: Dict[str, Dict[str, Any]] = {}


class RepoReviewRequest(BaseModel):
    repo_url: str = Field(..., description="HTTPS/SSH/git/file URL. Local paths are config-gated.")
    ref: Optional[str] = Field(None, description="Optional branch, tag, or commit-ish")
    reviewer_mode: str = Field("production_readiness", description="strict_security, buyer_due_diligence, owasp_sast, production_readiness")
    include_full_git_history: bool = Field(True, description="Scan full Git history for secrets")
    monorepo_path: Optional[str] = Field(None, description="Optional subdirectory to audit inside a monorepo")
    private_token: Optional[str] = Field(None, description="Optional HTTPS token for private Git repositories")


class RepoCompareRequest(BaseModel):
    base: RepoReviewRequest
    head: RepoReviewRequest


class CIGateRequest(BaseModel):
    fail_on: str = Field("high", description="critical, high, medium, low")
    max_allowed: int = Field(0, ge=0)


def _cfg(name: str) -> Dict[str, Any]:
    return Config().config.get(name, {})


@router.post("/analyze-git", dependencies=[Depends(require_entitlement("repo_review"))])
async def analyze_git_repository(
    payload: RepoReviewRequest,
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CODE_AUDIT_CREATE)),
) -> Dict[str, Any]:
    review_id = str(uuid.uuid4())
    await _start_job({
        "review_id": review_id,
        "owner": _user_key(current_user),
        "status": "running",
        "progress": {"stage": "queued", "progress": 0.0, "percentage": 0},
        "results": {},
        "created_at": time.time(),
        "updated_at": time.time(),
    }, payload, current_user, _run_review)
    return {"review_id": review_id, "status": "running", "message": "Unified repository review started"}


@router.get("/{review_id}")
async def get_review(
    review_id: str,
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CODE_AUDIT_READ)),
) -> Dict[str, Any]:
    job = _owned_job(review_id, current_user, await _stored_jobs(review_id))
    return {k: v for k, v in job.items() if k != "owner"}


@router.post("/compare-git", dependencies=[Depends(require_entitlement("repo_review"))])
async def compare_git_repositories(
    payload: RepoCompareRequest,
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CODE_AUDIT_CREATE)),
) -> Dict[str, Any]:
    review_id = str(uuid.uuid4())
    await _start_job({
        "review_id": review_id,
        "owner": _user_key(current_user),
        "status": "running",
        "progress": {"stage": "queued_compare","progress": 0.0, "percentage": 0},
        "results": {},
        "created_at": time.time(),
        "updated_at": time.time(),
    }, payload, current_user, _run_compare)
    return {"review_id": review_id, "status": "running", "message": "Repository compare review started"}


@router.get("/{review_id}/export.pdf")
async def export_review_pdf(
    review_id: str,
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CODE_AUDIT_READ)),
    lang: str = Query("en", pattern="^(en|ja)$", description="Report language"),
) -> Response:
    results = _completed_results(review_id, current_user, await _stored_jobs(review_id))
    content, media_type, extension = build_professional_pdf(results, title="Unified Repo Review Professional Report", lang=lang)
    return Response(content=content, media_type=media_type, headers={"Content-Disposition": f'attachment; filename="repo-review-{review_id}.{extension}"'})


@router.get("/{review_id}/export.xlsx")
async def export_review_xlsx(
    review_id: str,
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CODE_AUDIT_READ)),
    lang: str = Query("en", pattern="^(en|ja)$", description="Report language"),
) -> Response:
    results = _completed_results(review_id, current_user, await _stored_jobs(review_id))
    content, media_type, extension = build_professional_xlsx(results, title="Unified Repo Review Professional Report", lang=lang)
    return Response(content=content, media_type=media_type, headers={"Content-Disposition": f'attachment; filename="repo-review-{review_id}.{extension}"'})


@router.get("/{review_id}/export.sarif")
async def export_review_sarif(
    review_id: str,
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CODE_AUDIT_READ)),
) -> Response:
    results = _completed_results(review_id, current_user, await _stored_jobs(review_id))
    content, media_type, extension = build_professional_sarif(results)
    return Response(content=content, media_type=media_type, headers={"Content-Disposition": f'attachment; filename="repo-review-{review_id}.{extension}"'})


@router.post("/{review_id}/ci-gate")
async def review_ci_gate(
    review_id: str,
    payload: CIGateRequest,
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CODE_AUDIT_READ)),
) -> Dict[str, Any]:
    results = _completed_results(review_id, current_user, await _stored_jobs(review_id))
    return ci_gate(results, fail_on=payload.fail_on, max_allowed=payload.max_allowed)


async def _run_review(review_id: str, payload: RepoReviewRequest) -> None:
    def progress(stage: str, pct: float) -> None:
        job = _JOBS[review_id]
        job["progress"] = {"stage": stage, "progress": pct, "percentage": int(pct * 100)}
        job["updated_at"] = time.time()

    try:
        progress("cloning_repository", 0.05)
        base_cfg = _cfg("code_audit")
        clone_depth = 0 if payload.include_full_git_history else 1
        snapshot = await clone_git_source_to_zip(
            payload.repo_url,
            ref=payload.ref,
            clone_depth=clone_depth,
            timeout_seconds=float(base_cfg.get("git_timeout_seconds", 180.0)),
            max_zip_size_bytes=int(base_cfg.get("git_max_zip_size_bytes", base_cfg.get("max_zip_size_bytes", 150 * 1024 * 1024))),
            allow_local_paths=bool(base_cfg.get("git_allow_local_paths", False)),
            private_token=payload.private_token,
            monorepo_path=payload.monorepo_path,
        )
        repo_id = f"git:{payload.repo_url}@{snapshot.resolved_ref}"

        modules: Dict[str, Any] = {}
        progress("code_audit", 0.16)
        modules["code_audit"] = await CodeAuditEngine(config=_cfg("code_audit")).analyze_upload(snapshot.zip_bytes, snapshot.filename)

        progress("secrets", 0.30)
        modules["secrets"] = await SecretsScanEngine(config=_cfg("secrets")).analyze_upload(snapshot.zip_bytes, snapshot.filename)

        progress("sast", 0.44)
        modules["sast"] = await SASTEngine(config=_cfg("sast")).analyze_upload(snapshot.zip_bytes, snapshot.filename)

        progress("container", 0.58)
        modules["container"] = await _run_container_review(snapshot.zip_bytes)

        progress("cspm", 0.72)
        modules["cspm"] = await _run_cspm_review(snapshot.zip_bytes, snapshot.filename)

        progress("building_professional_report", 0.88)
        combined = build_unified_review(
            repo_id=repo_id,
            repo_filename=snapshot.filename,
            resolved_ref=snapshot.resolved_ref,
            reviewer_mode=payload.reviewer_mode,
            modules=modules,
            zip_bytes=snapshot.zip_bytes,
        )
        combined["dependency_risk"] = await enrich_dependency_risk_with_osv(combined.get("dependency_risk") or {})
        combined = refresh_review_indexes(combined)
        combined = await AIReviewService().enrich_module_results("repo_review", combined)

        _JOBS[review_id].update({
            "status": "completed",
            "progress": {"stage": "complete", "progress": 1.0, "percentage": 100},
            "results": combined,
            "updated_at": time.time(),
        })
    except (GitSourceError, ValueError, zipfile.BadZipFile) as exc:
        _JOBS[review_id].update({
            "status": "failed",
            "progress": {"stage": "failed", "error": str(exc)},
            "updated_at": time.time(),
        })
    except Exception as exc:  # noqa: BLE001
        logger.error("Unified repo review failed for %s: %s", review_id, exc, exc_info=True)
        _JOBS[review_id].update({
            "status": "failed",
            "progress": {"stage": "failed", "error": str(exc)},
            "updated_at": time.time(),
        })


async def _run_compare(review_id: str, payload: RepoCompareRequest) -> None:
    def progress(stage: str, pct: float) -> None:
        _JOBS[review_id]["progress"] = {"stage": stage, "progress": pct, "percentage": int(pct * 100)}
        _JOBS[review_id]["updated_at"] = time.time()

    try:
        progress("reviewing_base", 0.05)
        base = await _review_payload(payload.base)
        progress("reviewing_head", 0.52)
        head = await _review_payload(payload.head)
        progress("comparing", 0.90)
        comparison = _compare_reviews(base, head)
        _JOBS[review_id].update({
            "status": "completed",
            "progress": {"stage": "complete", "progress": 1.0, "percentage": 100},
            "results": comparison,
            "updated_at": time.time(),
        })
    except Exception as exc:  # noqa: BLE001
        logger.error("Repo compare failed for %s: %s", review_id, exc, exc_info=True)
        _JOBS[review_id].update({"status": "failed", "progress": {"stage": "failed", "error": str(exc)}, "updated_at": time.time()})


async def _review_payload(payload: RepoReviewRequest) -> Dict[str, Any]:
    base_cfg = _cfg("code_audit")
    snapshot = await clone_git_source_to_zip(
        payload.repo_url,
        ref=payload.ref,
        clone_depth=0 if payload.include_full_git_history else 1,
        timeout_seconds=float(base_cfg.get("git_timeout_seconds", 180.0)),
        max_zip_size_bytes=int(base_cfg.get("git_max_zip_size_bytes", base_cfg.get("max_zip_size_bytes", 150 * 1024 * 1024))),
        allow_local_paths=bool(base_cfg.get("git_allow_local_paths", False)),
        private_token=payload.private_token,
        monorepo_path=payload.monorepo_path,
    )
    modules = {
        "code_audit": await CodeAuditEngine(config=_cfg("code_audit")).analyze_upload(snapshot.zip_bytes, snapshot.filename),
        "secrets": await SecretsScanEngine(config=_cfg("secrets")).analyze_upload(snapshot.zip_bytes, snapshot.filename),
        "sast": await SASTEngine(config=_cfg("sast")).analyze_upload(snapshot.zip_bytes, snapshot.filename),
        "container": await _run_container_review(snapshot.zip_bytes),
        "cspm": await _run_cspm_review(snapshot.zip_bytes, snapshot.filename),
    }
    combined = build_unified_review(
        repo_id=f"git:{payload.repo_url}@{snapshot.resolved_ref}",
        repo_filename=snapshot.filename,
        resolved_ref=snapshot.resolved_ref,
        reviewer_mode=payload.reviewer_mode,
        modules=modules,
        zip_bytes=snapshot.zip_bytes,
    )
    combined["dependency_risk"] = await enrich_dependency_risk_with_osv(combined.get("dependency_risk") or {})
    return refresh_review_indexes(combined)


def _user_key(user: Dict[str, Any]) -> str:
    return str(user.get("user_id") or user.get("username") or "")


async def _start_job(job: Dict[str, Any], payload: BaseModel, user: Dict[str, Any], runner: Any) -> None:
    review_id = job["review_id"]
    queue = get_queue()
    if queue is None:
        _JOBS[review_id] = job
        asyncio.create_task(runner(review_id, payload))
        return
    request = payload.model_dump()
    for part in (request, request.get("base"), request.get("head")):
        if part and part.get("private_token"):
            part["private_token"] = encrypt_credential(part["private_token"])
    await save_repo_review(await get_database(), job)
    await queue.enqueue(
        "repo_review", review_id,
        {"request": request, "who": actor(user, Permission.CODE_AUDIT_CREATE.value)},
        owner_id=user.get("user_id"))


async def _stored_jobs(review_id: str) -> Optional[Dict[str, Dict[str, Any]]]:
    """The stored review when reviews run on the queue; None means this process holds them."""
    if get_queue() is None:
        return None
    job = await load_repo_review(await get_database(), review_id)
    return {review_id: job} if job else {}


def _owned_job(review_id: str, user: Dict[str, Any], jobs: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """The caller's own review (administrators: any). Others get 404 so ids cannot be probed."""
    job = (_JOBS if jobs is None else jobs).get(review_id)
    owner = job.get("owner") if job else None
    is_admin = str(user.get("role", "")).lower() == "admin"
    if not job or not (is_admin or (owner and owner == _user_key(user))):
        raise HTTPException(status_code=404, detail="Review not found")
    return job


def _completed_results(
    review_id: str, user: Dict[str, Any], jobs: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    job = _owned_job(review_id, user, jobs)
    if job.get("status") != "completed":
        raise HTTPException(status_code=409, detail="Review is not completed yet")
    return job.get("results") or {}


def _compare_reviews(base: Dict[str, Any], head: Dict[str, Any]) -> Dict[str, Any]:
    def key(item: Dict[str, Any]) -> str:
        return "|".join([str(item.get("file")), str(item.get("line")), str(item.get("issue") or item.get("rule_id"))[:180]])

    base_map = {key(i): i for i in base.get("pr_comments") or []}
    head_map = {key(i): i for i in head.get("pr_comments") or []}
    new_keys = sorted(set(head_map) - set(base_map))
    fixed_keys = sorted(set(base_map) - set(head_map))
    carried_keys = sorted(set(base_map) & set(head_map))
    result = {
        "review_type": "repo_compare",
        "base": {"repo": base.get("repo"), "ref": base.get("resolved_ref"), "final_verdict": base.get("final_verdict")},
        "head": {"repo": head.get("repo"), "ref": head.get("resolved_ref"), "final_verdict": head.get("final_verdict")},
        # Same rule as a single review: only confirmed high/critical evidence blocks.
        "final_verdict": final_verdict(list(head_map.values()), [], []),
        "buyer_ready_statement": f"{len(new_keys)} new, {len(fixed_keys)} fixed, {len(carried_keys)} carried finding(s) between base and head.",
        "new_findings": [head_map[k] for k in new_keys[:150]],
        "fixed_findings": [base_map[k] for k in fixed_keys[:150]],
        "carried_findings": [head_map[k] for k in carried_keys[:150]],
        "pr_comments": [head_map[k] for k in new_keys[:150]] + [head_map[k] for k in carried_keys[:100]],
        "remediation_progress": {"new": len(new_keys), "fixed": len(fixed_keys), "carried": len(carried_keys)},
    }
    result["remediation_board"] = {"columns": {"Open": result["new_findings"], "Accepted Risk": [], "Fixed": result["fixed_findings"], "False Positive": [], "Needs Evidence": result["carried_findings"]}, "counts": result["remediation_progress"]}
    return result


async def _run_container_review(zip_bytes: bytes) -> Dict[str, Any]:
    engine = ContainerScanEngine(config=_cfg("container"))
    candidates = _container_candidates(zip_bytes)
    scans = []
    for mode, path, data in candidates:
        if mode == "dockerfile":
            result = await engine.scan_dockerfile(data)
        else:
            result = await engine.scan_k8s_manifest(data)
        result["source_file"] = path
        scans.append(result)
    counts = Counter()
    for scan in scans:
        counts.update(scan.get("counts_by_severity") or {})
    return {"scan_mode": "repo_container_iac", "scans": scans, "counts_by_severity": dict(counts), "summary": f"{len(scans)} Docker/Kubernetes file scan(s) completed"}


async def _run_cspm_review(zip_bytes: bytes, filename: str) -> Dict[str, Any]:
    engine = CSPMEngine(config=_cfg("cspm"))
    scans = []
    for mode, runner in (
        ("terraform", engine.scan_terraform),
        ("cloudformation", engine.scan_cloudformation),
        ("helm", engine.scan_helm),
    ):
        try:
            result = await runner(zip_bytes, filename)
            result["scan_mode"] = mode
            scans.append(result)
        except ValueError as exc:
            scans.append({"scan_mode": mode, "skipped": True, "summary": str(exc), "findings": [], "counts_by_severity": {}})
    counts = Counter()
    for scan in scans:
        counts.update(scan.get("counts_by_severity") or {})
    return {"scan_mode": "repo_cspm", "scans": scans, "counts_by_severity": dict(counts), "summary": "Terraform, CloudFormation, and Helm review completed"}


def _read_head(zf: zipfile.ZipFile, info: zipfile.ZipInfo, limit: int) -> bytes:
    """The first ``limit`` bytes of an entry, without decompressing the rest."""
    with zf.open(info) as stream:
        return stream.read(limit)


def _container_candidates(zip_bytes: bytes, max_files: int = 25) -> List[tuple[str, str, bytes]]:
    out: List[tuple[str, str, bytes]] = []
    with zipfile.ZipFile(BytesIO(zip_bytes)) as zf:
        for info in zf.infolist():
            if info.is_dir() or info.file_size > 5 * 1024 * 1024:
                continue
            name = info.filename.replace("\\", "/")
            lower = name.lower()
            basename = lower.rsplit("/", 1)[-1]
            if ".." in name.split("/"):
                continue
            if basename == "dockerfile" or basename.endswith(".dockerfile"):
                out.append(("dockerfile", name, zf.read(info)))
            elif lower.endswith((".yaml", ".yml")):
                text = _read_head(zf, info, 4096).decode("utf-8", errors="ignore").lower()
                if "kind:" in text and "apiversion:" in text:
                    out.append(("k8s_manifest", name, zf.read(info)))
            if len(out) >= max_files:
                break
    return out


def _build_combined_review(
    repo_id: str,
    repo_filename: str,
    resolved_ref: str,
    reviewer_mode: str,
    modules: Dict[str, Any],
    zip_bytes: bytes,
) -> Dict[str, Any]:
    pr_comments = _build_pr_comments(modules)
    build_evidence = _build_test_evidence(zip_bytes)
    workflow_graph = _build_workflow_graph(modules, zip_bytes)
    severity_counts = Counter(item["severity"] for item in pr_comments)
    high_risk = severity_counts.get("critical", 0) + severity_counts.get("high", 0)
    verdict = (
        "Not production ready"
        if high_risk or workflow_graph["broken_edges"]
        else "Needs remediation"
        if severity_counts.get("medium", 0) or build_evidence["warnings"]
        else "Production ready"
    )
    return {
        "repo": repo_id,
        "filename": repo_filename,
        "resolved_ref": resolved_ref,
        "reviewer_mode": reviewer_mode,
        "final_verdict": verdict,
        "buyer_ready_statement": _buyer_statement(verdict, high_risk, len(workflow_graph["broken_edges"])),
        "counts_by_severity": dict(severity_counts),
        "module_summaries": _module_summaries(modules),
        "pr_comments": pr_comments[:250],
        "findings": pr_comments[:250],
        "workflow_graph": workflow_graph,
        "build_test_evidence": build_evidence,
        "false_positive_policy": {
            "test_docs_examples_deprioritized": True,
            "info_unknown_excluded_from_final_verdict": True,
            "model_cannot_create_findings": True,
        },
        "modules": modules,
    }


def _build_pr_comments(modules: Dict[str, Any]) -> List[Dict[str, Any]]:
    comments: List[Dict[str, Any]] = []
    for module, result in modules.items():
        for item in _module_items(module, result):
            file_path = str(item.get("file") or item.get("path") or item.get("source_file") or item.get("source_layer") or "")
            severity = str(item.get("severity") or "medium").lower()
            if severity in {"info", "unknown"}:
                continue
            is_low_signal = _is_low_signal_path(file_path)
            if is_low_signal and severity in {"low", "medium"}:
                continue
            comments.append({
                "module": module,
                "file": file_path or "repository",
                "line": int(item.get("line") or 0) if str(item.get("line") or "0").isdigit() else 0,
                "severity": severity,
                "confidence": "medium" if is_low_signal else str(item.get("confidence") or item.get("confidence_tier") or "high"),
                "issue": str(item.get("description") or item.get("summary") or item.get("rule_id") or "Evidence-backed issue"),
                "snippet": str(item.get("snippet") or item.get("redacted_snippet") or "")[:900],
                "impact": _impact(module, item),
                "fix_suggestion": _fix(module, item),
                "suppression": "deprioritized test/docs/example path" if is_low_signal else "",
            })
    comments.sort(key=lambda c: ({"critical": 0, "high": 1, "medium": 2, "low": 3}.get(c["severity"], 4), c["file"]))
    return comments


def _module_items(module: str, result: Dict[str, Any]) -> List[Dict[str, Any]]:
    if module == "container":
        out: List[Dict[str, Any]] = []
        for scan in result.get("scans") or []:
            for key in ("dockerfile_findings", "k8s_findings", "image_findings"):
                for item in scan.get(key) or []:
                    item = dict(item)
                    item.setdefault("source_file", scan.get("source_file"))
                    out.append(item)
        return out
    if module == "cspm":
        out = []
        for scan in result.get("scans") or []:
            out.extend(scan.get("findings") or [])
        return out
    if module == "code_audit":
        return result.get("evidence_cards") or result.get("findings") or []
    return result.get("findings") or []


def _build_workflow_graph(modules: Dict[str, Any], zip_bytes: bytes) -> Dict[str, Any]:
    edges: List[Dict[str, str]] = []
    broken: List[Dict[str, str]] = []
    with zipfile.ZipFile(BytesIO(zip_bytes)) as zf:
        names = [info.filename.replace("\\", "/") for info in zf.infolist() if not info.is_dir()]
    controllers = [n for n in names if any(x in n.lower() for x in ("controller", "route", "router", "api"))][:30]
    services = [n for n in names if "service" in n.lower()][:30]
    repos = [n for n in names if any(x in n.lower() for x in ("repository", "repo", "dao", "model"))][:30]
    dbs = [n for n in names if any(x in n.lower() for x in ("migration", "schema", "database", "prisma"))][:30]
    if controllers:
        edges.append({"from": "controller/api", "to": "service", "evidence": ", ".join(controllers[:3])})
    if services:
        edges.append({"from": "service", "to": "repository/model", "evidence": ", ".join(services[:3])})
    if repos or dbs:
        edges.append({"from": "repository/model", "to": "database/schema", "evidence": ", ".join((repos + dbs)[:3])})
    for finding in modules.get("code_audit", {}).get("findings", []):
        if finding.get("category") == "workflow_gap":
            broken.append({
                "file": str(finding.get("file") or ""),
                "issue": str(finding.get("description") or ""),
                "evidence": str(finding.get("snippet") or ""),
            })
    return {"observed_edges": edges, "broken_edges": broken[:50]}


def _build_test_evidence(zip_bytes: bytes) -> Dict[str, Any]:
    with zipfile.ZipFile(BytesIO(zip_bytes)) as zf:
        infos = {info.filename.replace("\\", "/"): info for info in zf.infolist() if not info.is_dir()}
        names = list(infos)
        wanted = [n for n in names if n.endswith(("package.json", "pom.xml", "requirements.txt", "pyproject.toml", "Dockerfile", ".github/workflows/ci.yml", ".gitlab-ci.yml"))]
        text_files = {n: _read_head(zf, infos[n], 12000).decode("utf-8", errors="ignore") for n in wanted[:200]}
    manifests = [n for n in names if n.endswith(("package.json", "pom.xml", "requirements.txt", "pyproject.toml", "Dockerfile", ".gitlab-ci.yml")) or "/.github/workflows/" in n]
    tests = [n for n in names if any(x in n.lower() for x in ("/test", "\\test", ".test.", ".spec.", "pytest", "__tests__"))]
    warnings = []
    package_text = "\n".join(v for k, v in text_files.items() if k.endswith("package.json"))
    if "package.json" in " ".join(text_files) and "\"test\"" not in package_text:
        warnings.append("package.json present but no test script was found")
    if not tests:
        warnings.append("No test files were detected in the repository snapshot")
    if not any("/.github/workflows/" in n or n.endswith(".gitlab-ci.yml") for n in names):
        warnings.append("No CI workflow file was detected")
    return {"manifests": manifests[:80], "test_files_detected": tests[:80], "warnings": warnings}


def _module_summaries(modules: Dict[str, Any]) -> Dict[str, Any]:
    return {
        name: {
            "summary": result.get("summary"),
            "counts_by_severity": result.get("counts_by_severity"),
            "risk_score": result.get("risk_score") or result.get("honesty_score"),
            "risk_band": result.get("risk_band") or result.get("honesty_band"),
        }
        for name, result in modules.items()
    }


def _is_low_signal_path(path: str) -> bool:
    lower = path.lower().replace("\\", "/")
    return any(part in lower for part in ("/test", "/tests", "/docs", "/examples", "/fixtures", "__tests__", ".spec.", ".test."))


def _impact(module: str, item: Dict[str, Any]) -> str:
    evidence = item.get("evidence") if isinstance(item.get("evidence"), dict) else {}
    if evidence.get("impact"):
        return str(evidence["impact"])
    return {
        "secrets": "Credential exposure can allow unauthorized access or billing abuse.",
        "sast": "This code pattern may become exploitable if attacker-controlled data reaches it.",
        "container": "Runtime/container posture may be weaker than expected in production.",
        "cspm": "Cloud/IaC configuration may expose data, identity, or infrastructure control paths.",
        "code_audit": "Implementation evidence suggests the feature may be incomplete, mocked, or not production-backed.",
    }.get(module, "Evidence indicates a production-readiness risk.")


def _fix(module: str, item: Dict[str, Any]) -> str:
    evidence = item.get("evidence") if isinstance(item.get("evidence"), dict) else {}
    if evidence.get("fix_direction"):
        return str(evidence["fix_direction"])
    return {
        "secrets": "Revoke/rotate the credential, remove it from history, and move it to a secret manager.",
        "sast": "Validate input, use safe APIs, and add a focused regression test around this path.",
        "container": "Harden the manifest/Dockerfile and pin or restrict the affected setting.",
        "cspm": "Change the IaC resource to least privilege/private/encrypted/logged defaults and re-plan.",
        "code_audit": "Replace mock/stub logic with real wired implementation and prove it through tests/build evidence.",
    }.get(module, "Remediate the exact evidence-backed issue and add verification.")


def _buyer_statement(verdict: str, high_risk: int, workflow_gaps: int) -> str:
    if verdict == "Production ready":
        return "No blocking evidence was found by the unified static review. Keep normal human review and runtime testing gates."
    if verdict == "Needs remediation":
        return "The repository has non-blocking issues or missing evidence. It should be remediated before a buyer/client handoff."
    return f"Do not present this as production ready yet: {high_risk} high/critical issue(s) and {workflow_gaps} workflow gap(s) need evidence-backed remediation."
