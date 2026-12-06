"""
GenAI Auto-Remediation API - generates an LLM fix for one finding and
proposes it as a GitHub pull request for human review.

Gated by AUTO_REMEDIATION_PR_ENABLED (hard kill switch, independent of
RBAC, default off - mirrors POC_EXECUTION_ENABLED) and the ADMIN-only
Permission.AUTO_REMEDIATION_CREATE (writing a branch/PR to the operator's
real repository is one of the most consequential actions in this system).
The caller's github_token is used in-memory for this one request only and
is never persisted.
"""

import os
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission
from siorf.api.services.remediation_service import RemediationService, get_remediation_service
from siorf.integrations.github import GitHubIntegration
from siorf.remediation import CodeFixer
from siorf.utils.logger import Logger

router = APIRouter(prefix="/api/v1/remediation", tags=["remediation"])
logger = Logger.get_logger(__name__)


class GenerateFixPRRequest(BaseModel):
    github_owner: str = Field(..., min_length=1)
    github_repo: str = Field(..., min_length=1)
    github_token: str = Field(..., min_length=1, description="Used only for this request; never persisted")
    file_path: str = Field(..., min_length=1)
    base_branch: Optional[str] = Field(None, description="Defaults to the repo's default branch")
    finding: Dict[str, Any] = Field(..., description="vulnerability/description/cwe/line/snippet/severity")
    finding_id: Optional[str] = Field(None)
    scan_id: Optional[str] = Field(None)


@router.post("/generate-pr")
async def generate_fix_pr(
    body: GenerateFixPRRequest,
    remediation_service: RemediationService = Depends(get_remediation_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.AUTO_REMEDIATION_CREATE)),
) -> Dict[str, Any]:
    """
    Fetches file_path's current content from GitHub, asks the configured
    LLM (siorf.remediation.CodeFixer, config ml.auto_remediation) to
    produce a corrected version fixing `finding`, and opens a pull request
    with that fix. Every step's outcome is persisted as a remediation
    attempt record, including failures - a failed attempt is not silently
    dropped.
    """
    if os.getenv("AUTO_REMEDIATION_PR_ENABLED", "false").lower() not in ("1", "true", "yes"):
        raise HTTPException(
            status_code=403,
            detail="GenAI auto-remediation PR creation is disabled on this instance (AUTO_REMEDIATION_PR_ENABLED)",
        )

    finding_id = body.finding_id or (body.finding.get("id") if isinstance(body.finding, dict) else None)
    created_by = current_user.get("user_id", "unknown")

    github = GitHubIntegration(config={
        "github_token": body.github_token,
        "github_owner": body.github_owner,
        "github_repo": body.github_repo,
    })
    if not github.enabled:
        raise HTTPException(status_code=502, detail="Could not initialize GitHub client (check owner/repo/token)")

    file_content = await github.get_file_content(body.file_path, ref=body.base_branch)
    if file_content is None:
        await remediation_service.create_attempt(
            finding_id=finding_id, scan_id=body.scan_id, github_owner=body.github_owner,
            github_repo=body.github_repo, file_path=body.file_path, status="failed",
            error=f"Could not fetch {body.file_path} from {body.github_owner}/{body.github_repo}",
            created_by=created_by,
        )
        raise HTTPException(status_code=404, detail=f"Could not fetch {body.file_path} from the repository")

    fixer = CodeFixer()
    fix = await fixer.generate_fix(body.finding, file_content)
    if fix is None:
        await remediation_service.create_attempt(
            finding_id=finding_id, scan_id=body.scan_id, github_owner=body.github_owner,
            github_repo=body.github_repo, file_path=body.file_path, status="failed",
            error="LLM fix generation is disabled, unreachable, or produced an unusable result",
            created_by=created_by,
        )
        raise HTTPException(
            status_code=503,
            detail="Could not generate a fix (auto-remediation LLM is disabled or unreachable, or the model's "
                   "response wasn't usable)",
        )

    pr = await github.create_fix_pull_request(
        file_path=body.file_path, fixed_content=fix.fixed_code, finding=body.finding,
        finding_id=finding_id or "unknown", explanation=fix.explanation, base_branch=body.base_branch,
    )
    if pr is None:
        await remediation_service.create_attempt(
            finding_id=finding_id, scan_id=body.scan_id, github_owner=body.github_owner,
            github_repo=body.github_repo, file_path=body.file_path, status="failed",
            explanation=fix.explanation, error="Fix generated but pull request creation failed",
            created_by=created_by,
        )
        raise HTTPException(status_code=502, detail="Fix was generated but pull request creation failed")

    attempt_id = await remediation_service.create_attempt(
        finding_id=finding_id, scan_id=body.scan_id, github_owner=body.github_owner,
        github_repo=body.github_repo, file_path=body.file_path, status="succeeded",
        pr_url=pr["pr_url"], pr_number=pr["pr_number"], branch=pr["branch"],
        explanation=fix.explanation, created_by=created_by,
    )
    return {"attempt_id": attempt_id, "status": "succeeded", "explanation": fix.explanation, **pr}


@router.get("/attempts")
async def list_remediation_attempts(
    finding_id: Optional[str] = Query(None),
    status: Optional[str] = Query(None),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    remediation_service: RemediationService = Depends(get_remediation_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.AUTO_REMEDIATION_CREATE)),
) -> List[Dict[str, Any]]:
    return await remediation_service.list_attempts(finding_id=finding_id, status=status, limit=limit, offset=offset)


@router.get("/attempts/{attempt_id}")
async def get_remediation_attempt(
    attempt_id: str,
    remediation_service: RemediationService = Depends(get_remediation_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.AUTO_REMEDIATION_CREATE)),
) -> Dict[str, Any]:
    attempt = await remediation_service.get_attempt(attempt_id)
    if not attempt:
        raise HTTPException(status_code=404, detail="Remediation attempt not found")
    return attempt
