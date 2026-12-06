"""Leaked-credential incident register API.

Request bodies are read and validated by hand on purpose: FastAPI/pydantic validation errors repeat
the rejected input in the response and the server log, which would leak a submitted secret.
"""
import json
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission, check_permission, enforce_workspace
from siorf.api.dependencies import get_database
from siorf.core import leaked_credentials_handler as lc
from siorf.utils.logger import Logger

router = APIRouter(prefix="/api/v1/leaked-credentials", tags=["leaked-credentials"])
logger = Logger.get_logger(__name__)

MAX_BODY = 256 * 1024
READ = Depends(require_permission(Permission.SECRETS_READ))
WRITE = Depends(require_permission(Permission.SECRETS_CREATE))
DELETE = Depends(require_permission(Permission.SECRETS_DELETE))
WS = Query(..., min_length=1, max_length=128, description="Workspace scope; membership is enforced")


def _actor(user: Dict[str, Any]) -> str:
    return str(user.get("user_id") or user.get("username") or "unknown")


async def _scope(user: Dict[str, Any], workspace_id: str, db: Any) -> str:
    ws = await enforce_workspace(user, workspace_id, db)
    if not ws:
        raise HTTPException(status_code=422, detail="workspace_id is required")
    return ws


async def _json_body(request: Request) -> Dict[str, Any]:
    raw = bytearray()
    async for chunk in request.stream():
        raw.extend(chunk)
        if len(raw) > MAX_BODY:
            raise HTTPException(status_code=413, detail=f"Request body is larger than {MAX_BODY // 1024} KB")
    try:
        body = json.loads(bytes(raw))
    except (ValueError, RecursionError):
        raise HTTPException(status_code=400, detail="The request body is not valid JSON") from None
    if not isinstance(body, dict):
        raise HTTPException(status_code=422, detail="The request body must be a JSON object")
    return body


async def _run(operation):
    """Map refusals to HTTP errors; never let an unexpected error carry request data into logs."""
    try:
        return await operation
    except lc.RegisterError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from None
    except Exception as exc:  # noqa: BLE001
        logger.error("Leaked-credential register operation failed: %s", type(exc).__name__)
        raise HTTPException(status_code=500, detail="The register operation failed") from None


@router.get("/incidents")
async def list_incidents(
    workspace_id: str = WS,
    status: Optional[str] = Query(None, max_length=32),
    q: Optional[str] = Query(None, max_length=100),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    user=READ,
    db=Depends(get_database),
):
    ws = await _scope(user, workspace_id, db)
    data = await _run(lc.LeakedCredentialRegister(db).list(ws, status, q, limit, offset))
    permissions = user.get("permissions", [])
    data["can"] = {"submit": check_permission(permissions, Permission.SECRETS_CREATE),
                   "delete": check_permission(permissions, Permission.SECRETS_DELETE)}
    data["fingerprinting_available"] = lc.fingerprinting_available()
    return data


@router.post("/incidents")
async def submit_incidents(request: Request, workspace_id: str = WS, user=WRITE, db=Depends(get_database)):
    ws = await _scope(user, workspace_id, db)
    body = await _json_body(request)
    return await _run(lc.LeakedCredentialRegister(db).submit(ws, _actor(user), body))


@router.get("/incidents/{incident_id}")
async def get_incident(incident_id: str, workspace_id: str = WS, user=READ, db=Depends(get_database)):
    ws = await _scope(user, workspace_id, db)
    return await _run(lc.LeakedCredentialRegister(db).get(ws, incident_id))


@router.patch("/incidents/{incident_id}/status")
async def change_status(incident_id: str, request: Request, workspace_id: str = WS, user=WRITE,
                        db=Depends(get_database)):
    ws = await _scope(user, workspace_id, db)
    body = await _json_body(request)
    return await _run(lc.LeakedCredentialRegister(db).set_status(
        ws, incident_id, _actor(user), body.get("status"), body.get("note")))


@router.patch("/incidents/{incident_id}/retention")
async def change_retention(incident_id: str, request: Request, workspace_id: str = WS, user=DELETE,
                           db=Depends(get_database)):
    ws = await _scope(user, workspace_id, db)
    body = await _json_body(request)
    return await _run(lc.LeakedCredentialRegister(db).set_retention(
        ws, incident_id, _actor(user), body.get("retention_days")))


@router.delete("/incidents/{incident_id}")
async def delete_incident(incident_id: str, workspace_id: str = WS, user=DELETE, db=Depends(get_database)):
    ws = await _scope(user, workspace_id, db)
    await _run(lc.LeakedCredentialRegister(db).delete(ws, incident_id, _actor(user)))
    return {"deleted": True, "incident_id": incident_id}


@router.get("/incidents/{incident_id}/report")
async def incident_report(incident_id: str, workspace_id: str = WS, user=READ, db=Depends(get_database)):
    ws = await _scope(user, workspace_id, db)
    return await _run(lc.LeakedCredentialRegister(db).report(ws, incident_id, _actor(user)))
