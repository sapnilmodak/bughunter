"""
Payloads Router - Custom payload library management

Allows users to create and manage custom payloads for testing.
"""

from typing import Optional, List, Dict, Literal
from fastapi import APIRouter, HTTPException, Query, Depends, Body
from pydantic import BaseModel, ConfigDict, Field
import time
import json
import hashlib

from siorf.api.models import ErrorResponse
from siorf.api.auth.dependencies import require_permission, get_current_user_dependency
from siorf.api.auth.rbac import Permission
from siorf.api.routers.campaigns import A, Corr, DB, R_EV, Svc, W_EV, WS, _guard, _scope, rate_gate
from siorf.campaigns.evidence import VALIDATION_FIXTURE_KIND
from siorf.campaigns.service import CampaignService
from siorf.utils.logger import Logger

router = APIRouter(prefix="/api/v1", tags=["payloads"])
logger = Logger.get_logger(__name__)

FixtureKind = Literal["authentication", "process", "network", "cloud_audit", "marker", "api_input", "protocol",
                      "detection_positive", "detection_negative"]
FIXTURE_EVENTS = {
    "authentication": {"action": "login_denied", "principal": "synthetic-user"},
    "process": {"action": "process_observed", "name": "synthetic-process"},
    "network": {"action": "connection_observed", "destination": "192.0.2.1"},
    "cloud_audit": {"action": "policy_reviewed", "account": "synthetic-account"},
    "marker": {"marker": "ANAVESHAK_SYNTHETIC_FIXTURE"},
    "api_input": {"action": "validate", "sample_id": "synthetic-record"},
    "protocol": {"record_type": "synthetic_protocol_event", "sequence": 1},
    "detection_positive": {"marker": "ANAVESHAK_SYNTHETIC_MATCH"},
    "detection_negative": {"marker": "ANAVESHAK_SYNTHETIC_CONTROL"},
}


class FixtureRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: FixtureKind
    objective: str = Field(min_length=1, max_length=300)
    expected_detection: Literal["match", "no_match"]
    cve_id: Optional[str] = Field(None, pattern=r"^CVE-[0-9]{4}-[0-9]{4,}$", max_length=32)
    campaign_id: Optional[str] = Field(None, min_length=1, max_length=128)
    platform: Optional[Literal["linux", "windows", "macos", "android", "ios", "cloud"]] = None
    architecture: Optional[Literal["x86", "x86-64", "arm", "arm64", "mips", "powerpc"]] = None
    attack_technique: Optional[str] = Field(None, pattern=r"^T[0-9]{4}(\.[0-9]{3})?$")
    output_format: Literal["json", "jsonl"] = "json"


@router.post("/security-artifacts/validation-fixtures/generate", status_code=201, dependencies=[Depends(rate_gate)])
async def generate_validation_fixture(body: FixtureRequest, workspace_id: str = WS, user=W_EV, db=DB,
                                      svc: CampaignService = Svc, corr: str = Corr):
    ws = await _scope(user, workspace_id, db)
    expected = {"detection_positive": "match", "detection_negative": "no_match"}.get(body.kind)
    if expected and body.expected_detection != expected:
        raise HTTPException(status_code=422, detail=f"{body.kind} requires expected_detection={expected}")
    references = []
    if body.cve_id:
        references.append(f"https://nvd.nist.gov/vuln/detail/{body.cve_id}")
    if body.attack_technique:
        references.append(f"https://attack.mitre.org/techniques/{body.attack_technique.replace('.', '/')}/")
    manifest = {
        "version": 1,
        "kind": body.kind,
        "objective": body.objective,
        "expected_detection": body.expected_detection,
        "expected_telemetry": body.kind,
        "safety_classification": "INERT_SYNTHETIC",
        "validation_requirements": ["Use a detection rule test harness with synthetic input"],
        "source_references": references,
        "platform": body.platform,
        "architecture": body.architecture,
        "output_format": body.output_format,
    }
    artifact = {"manifest": manifest, "event": {"synthetic": True, **FIXTURE_EVENTS[body.kind]}}
    serialized = json.dumps(artifact, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    data = (serialized + ("\n" if body.output_format == "jsonl" else "")).encode("ascii")
    media_type = "application/x-ndjson" if body.output_format == "jsonl" else "application/json"
    filename = f"synthetic-{body.kind}.{body.output_format}"
    evidence = await _guard(svc.store_artifact)(
        ws, A(user), filename, VALIDATION_FIXTURE_KIND, data, media_type,
        campaign_id=body.campaign_id,
        collection={"source": "validation-fixture-generator", "method": f"synthetic-{body.output_format}"},
        corr=corr,
    )
    return {
        "artifact": data.decode("ascii"),
        "filename": filename,
        "media_type": media_type,
        "manifest": manifest,
        "sha256": hashlib.sha256(data).hexdigest(),
        "evidence_id": evidence["artifact_id"],
        "audit_correlation_id": corr,
    }


@router.get("/security-artifacts/validation-fixtures")
async def list_validation_fixtures(workspace_id: str = WS, limit: int = Query(20, ge=1, le=100),
                                   offset: int = Query(0, ge=0), user=R_EV, db=DB, svc: CampaignService = Svc):
    ws = await _scope(user, workspace_id, db)
    rows = await _guard(svc.list_validation_fixtures)(ws, A(user), limit + 1, offset)
    return {"items": rows[:limit], "has_more": len(rows) > limit}


class PayloadCreate(BaseModel):
    """Payload creation model"""
    category: str = Field(..., description="Payload category (e.g., 'xss', 'sqli')")
    payload: str = Field(..., description="Payload string")
    description: Optional[str] = Field(None, description="Payload description")


class PayloadUpdate(BaseModel):
    """Payload update model"""
    category: Optional[str] = Field(None, description="Payload category")
    payload: Optional[str] = Field(None, description="Payload string")
    description: Optional[str] = Field(None, description="Payload description")


class PayloadResponse(BaseModel):
    """Payload response model"""
    payload_id: str
    user_id: str
    category: str
    payload: str
    description: Optional[str]
    created_at: float
    updated_at: float


@router.get("/payloads", response_model=List[PayloadResponse])
async def list_payloads(
    workspace_id: str = WS,
    category: Optional[str] = Query(None, description="Filter by category"),
    current_user: Dict = Depends(get_current_user_dependency),
    db=DB,
):
    """
    List payloads for current user, scoped to one workspace.

    Args:
        category: Optional category filter

    Returns:
        List of payloads
    """
    try:
        ws = await _scope(current_user, workspace_id, db)
        user_id = current_user.get("user_id")

        query = "SELECT * FROM custom_payloads WHERE user_id = ? AND workspace_id = ?"
        params = [user_id, ws]

        if category:
            query += " AND category = ?"
            params.append(category)

        query += " ORDER BY created_at DESC"

        payloads = await db.fetchall(query, tuple(params))
        
        result = []
        for payload in payloads:
            result.append(PayloadResponse(
                payload_id=payload.get("payload_id"),
                user_id=payload.get("user_id"),
                category=payload.get("category"),
                payload=payload.get("payload"),
                description=payload.get("description"),
                created_at=payload.get("created_at", 0),
                updated_at=payload.get("updated_at", 0)
            ))
        
        return result
        
    except Exception as e:
        logger.error(f"Failed to list payloads: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to list payloads. Please check logs.")


@router.post("/payloads", response_model=PayloadResponse, status_code=201)
async def create_payload(
    payload_data: PayloadCreate = Body(...),
    workspace_id: str = WS,
    current_user: Dict = Depends(require_permission(Permission.SETTINGS_UPDATE)),
    db=DB,
):
    """
    Create a custom payload, scoped to one workspace.

    Args:
        payload_data: Payload creation data

    Returns:
        Created payload
    """
    try:
        ws = await _scope(current_user, workspace_id, db)
        user_id = current_user.get("user_id")
        payload_id = f"payload_{int(time.time())}_{user_id}"

        await db.execute(
            """
            INSERT INTO custom_payloads (
                payload_id, user_id, workspace_id, category, payload, description, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                payload_id,
                user_id,
                ws,
                payload_data.category,
                payload_data.payload,
                payload_data.description,
                time.time(),
                time.time()
            )
        )
        
        return PayloadResponse(
            payload_id=payload_id,
            user_id=user_id,
            category=payload_data.category,
            payload=payload_data.payload,
            description=payload_data.description,
            created_at=time.time(),
            updated_at=time.time()
        )
        
    except Exception as e:
        logger.error(f"Failed to create payload: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to create payload. Please check logs.")


@router.put("/payloads/{payload_id}", response_model=PayloadResponse)
async def update_payload(
    payload_id: str,
    payload_data: PayloadUpdate = Body(...),
    workspace_id: str = WS,
    current_user: Dict = Depends(require_permission(Permission.SETTINGS_UPDATE)),
    db=DB,
):
    """
    Update a payload, scoped to one workspace.

    Args:
        payload_id: Payload ID
        payload_data: Payload update data

    Returns:
        Updated payload
    """
    try:
        ws = await _scope(current_user, workspace_id, db)
        user_id = current_user.get("user_id")

        # Verify ownership
        payload = await db.fetchone(
            "SELECT * FROM custom_payloads WHERE payload_id = ? AND user_id = ? AND workspace_id = ?",
            (payload_id, user_id, ws)
        )

        if not payload:
            raise HTTPException(status_code=404, detail="Payload not found")

        # Update fields
        updates = []
        params = []

        if payload_data.category is not None:
            updates.append("category = ?")
            params.append(payload_data.category)

        if payload_data.payload is not None:
            updates.append("payload = ?")
            params.append(payload_data.payload)

        if payload_data.description is not None:
            updates.append("description = ?")
            params.append(payload_data.description)

        if updates:
            updates.append("updated_at = ?")
            params.append(time.time())
            params.append(payload_id)
            params.append(user_id)
            params.append(ws)

            query = f"UPDATE custom_payloads SET {', '.join(updates)} WHERE payload_id = ? AND user_id = ? AND workspace_id = ?"
            await db.execute(query, tuple(params))

        # Return updated payload
        updated = await db.fetchone(
            "SELECT * FROM custom_payloads WHERE payload_id = ? AND user_id = ? AND workspace_id = ?",
            (payload_id, user_id, ws)
        )
        
        return PayloadResponse(
            payload_id=updated.get("payload_id"),
            user_id=updated.get("user_id"),
            category=updated.get("category"),
            payload=updated.get("payload"),
            description=updated.get("description"),
            created_at=updated.get("created_at", 0),
            updated_at=updated.get("updated_at", 0)
        )
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to update payload: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to update payload. Please check logs.")


@router.delete("/payloads/{payload_id}", status_code=200)
async def delete_payload(
    payload_id: str,
    workspace_id: str = WS,
    current_user: Dict = Depends(require_permission(Permission.SETTINGS_UPDATE)),
    db=DB,
):
    """
    Delete a payload, scoped to one workspace.

    Args:
        payload_id: Payload ID

    Returns:
        Success message
    """
    try:
        ws = await _scope(current_user, workspace_id, db)
        user_id = current_user.get("user_id")

        result = await db.execute(
            "DELETE FROM custom_payloads WHERE payload_id = ? AND user_id = ? AND workspace_id = ?",
            (payload_id, user_id, ws)
        )

        if result.rowcount == 0:
            raise HTTPException(status_code=404, detail="Payload not found")

        return {"message": f"Payload {payload_id} deleted"}
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to delete payload: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to delete payload. Please check logs.")


@router.get("/payloads/{payload_id}", response_model=PayloadResponse)
async def get_payload(
    payload_id: str,
    workspace_id: str = WS,
    current_user: Dict = Depends(get_current_user_dependency),
    db=DB,
):
    """Get one payload owned by the current user (same scope as the list route)."""
    try:
        ws = await _scope(current_user, workspace_id, db)
        row = await db.fetchone(
            "SELECT * FROM custom_payloads WHERE payload_id = ? AND user_id = ? AND workspace_id = ?",
            (payload_id, current_user.get("user_id"), ws),
        )
        if not row:
            raise HTTPException(status_code=404, detail="Payload not found")
        return PayloadResponse(
            payload_id=row.get("payload_id"),
            user_id=row.get("user_id"),
            category=row.get("category"),
            payload=row.get("payload"),
            description=row.get("description"),
            created_at=row.get("created_at", 0),
            updated_at=row.get("updated_at", 0),
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get payload: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get payload. Please check logs.")
