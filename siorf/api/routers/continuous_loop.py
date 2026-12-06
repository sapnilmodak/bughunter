"""Continuous Scan Loop API.

Controls the autonomous scan/detection loop (siorf/controller/continuous_loop.py).
This loop only ever starts scan+detection jobs; it never fires live
exploitation on its own regardless of what's requested here.
"""

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Body, Depends, HTTPException
from pydantic import BaseModel, Field

from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission
from siorf.controller.orchestrator import Orchestrator
from siorf.utils.logger import Logger

router = APIRouter(prefix="/api/v1/continuous-loop", tags=["continuous-loop"])
logger = Logger.get_logger(__name__)

_orchestrator: Optional[Orchestrator] = None


def set_orchestrator(orchestrator: Orchestrator) -> None:
    global _orchestrator
    _orchestrator = orchestrator


def _get_orchestrator() -> Orchestrator:
    if _orchestrator is None:
        raise HTTPException(status_code=503, detail="Orchestrator not available")
    return _orchestrator


class TargetRequest(BaseModel):
    target: str = Field(..., min_length=1)


class SetEnabledRequest(BaseModel):
    enabled: bool


@router.get("/status")
async def get_status(
    _: Dict[str, Any] = Depends(require_permission(Permission.ASM_READ)),
) -> Dict[str, Any]:
    return _get_orchestrator().continuous_loop.status()


@router.post("/enabled")
async def set_enabled(
    body: SetEnabledRequest,
    _: Dict[str, Any] = Depends(require_permission(Permission.SYSTEM_ADMIN)),
) -> Dict[str, Any]:
    return await _get_orchestrator().continuous_loop.set_enabled(body.enabled)


@router.post("/targets")
async def add_target(
    body: TargetRequest,
    _: Dict[str, Any] = Depends(require_permission(Permission.SYSTEM_ADMIN)),
) -> Dict[str, Any]:
    loop = _get_orchestrator().continuous_loop
    loop.add_target(body.target.strip())
    return loop.status()


@router.delete("/targets/{target}")
async def remove_target(
    target: str,
    _: Dict[str, Any] = Depends(require_permission(Permission.SYSTEM_ADMIN)),
) -> Dict[str, Any]:
    loop = _get_orchestrator().continuous_loop
    loop.remove_target(target)
    return loop.status()


@router.post("/targets/{target}/scan-now")
async def scan_now(
    target: str,
    _: Dict[str, Any] = Depends(require_permission(Permission.SYSTEM_ADMIN)),
) -> Dict[str, Any]:
    loop = _get_orchestrator().continuous_loop
    if not loop.enabled:
        raise HTTPException(status_code=409, detail="Continuous loop is disabled")
    await loop.trigger_now(target)
    return loop.status()
