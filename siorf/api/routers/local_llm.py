"""Local air-gapped LLM endpoints."""

from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission
from siorf.api.services.local_llm_service import LocalLLMService
from siorf.utils.logger import Logger

router = APIRouter(prefix="/api/v1/local-llm", tags=["local-llm"])
logger = Logger.get_logger(__name__)


class LocalLLMReasonRequest(BaseModel):
    query: Optional[str] = None
    target_context: Optional[Dict[str, Any]] = None
    analysis: Dict[str, Any] = Field(..., description="Exploit intelligence analysis result to reason over")


class ExploitPrimitiveSuggestRequest(BaseModel):
    crash: Dict[str, Any] = Field(..., description="A crash record, e.g. from BinaryAnalysisEngine.fuzz_binary's crashes list")
    exploitability: Dict[str, Any] = Field(
        default_factory=dict,
        description="ExploitabilityScorer.score() output for this crash, if available",
    )


@router.get("/status")
async def get_local_llm_status(
    current_user: Dict[str, Any] = Depends(require_permission(Permission.EXPLOITDB_READ)),
):
    try:
        return await LocalLLMService().status()
    except Exception as exc:
        logger.error(f"Local LLM status failed: {exc}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to load local LLM status")


@router.post("/exploit-intel/reason")
async def reason_about_exploit_intel(
    body: LocalLLMReasonRequest,
    current_user: Dict[str, Any] = Depends(require_permission(Permission.EXPLOITDB_READ)),
):
    try:
        return await LocalLLMService().reason_about_exploit_intel(
            query=body.query,
            target_context=body.target_context,
            analysis=body.analysis,
        )
    except Exception as exc:
        logger.error(f"Local LLM reasoning failed: {exc}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to run local LLM reasoning")


@router.post("/exploit-primitive/suggest")
async def suggest_exploit_primitive(
    body: ExploitPrimitiveSuggestRequest,
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ)),
):
    """
    Advisory-only: proposes a candidate exploitation strategy for a
    fuzzer-discovered crash. Does not build or execute anything itself -
    existing PoC-execution/exploit-generation authorization gates are
    unaffected by this endpoint.
    """
    try:
        return await LocalLLMService().suggest_exploit_primitive(
            crash=body.crash,
            exploitability=body.exploitability,
        )
    except Exception as exc:
        logger.error(f"Local LLM exploit primitive suggestion failed: {exc}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to generate exploit primitive suggestion")
