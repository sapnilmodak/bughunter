"""
Tools Router - Intruder, Repeater, and Proxy API endpoints
"""

from typing import Optional, List, Dict, Any
from fastapi import APIRouter, HTTPException, Depends, Body, Query
from pydantic import BaseModel, Field, ConfigDict

from siorf.api.models import ErrorResponse
from siorf.api.auth.dependencies import get_current_user_dependency, require_permission
from siorf.api.auth.rbac import Permission
from siorf.billing.entitlements import require_entitlement
from siorf.utils.logger import Logger
from siorf.tools.intruder import Intruder
from siorf.tools.repeater import Repeater
from siorf.tools.proxy import Proxy

router = APIRouter(prefix="/api/v1/tools", tags=["tools"])
logger = Logger.get_logger(__name__)

# Global tool instances
_intruder: Optional[Intruder] = None
_repeater: Optional[Repeater] = None
_proxy: Optional[Proxy] = None


def set_tools(
    intruder: Optional[Intruder] = None,
    repeater: Optional[Repeater] = None,
    proxy: Optional[Proxy] = None,
):
    """Set tool instances."""
    global _intruder, _repeater, _proxy
    if intruder:
        _intruder = intruder
    if repeater:
        _repeater = repeater
    if proxy:
        _proxy = proxy


async def _require_authorized_target(url: str) -> None:
    """SSRF / engagement-scope gate for the manual tools (Intruder, Repeater),
    which issue live HTTP at a caller-supplied URL. Require the host to be an
    active authorized target — the same allow-list scans and the fuzzer use —
    before any request is sent. Fails closed on missing/ambiguous target or any
    lookup error. Without this, anyone with SCANS_CREATE could make the server
    issue arbitrary requests (incl. internal/metadata hosts) — an SSRF primitive
    with no engagement-scope check at all."""
    from siorf.api.dependencies import get_database
    from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository

    target = (url or "").strip()
    if not target or not target.startswith("http"):
        raise HTTPException(status_code=400, detail="A concrete http(s) target URL is required.")
    try:
        repo = AuthorizedTargetsRepository(await get_database())
        is_authorized, _row = await repo.is_authorized(target)
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001 - fail closed
        logger.error("Authorized target check failed for %s: %s", target, exc)
        raise HTTPException(status_code=503, detail="Could not verify authorized target allow-list.")
    if not is_authorized:
        raise HTTPException(
            status_code=403,
            detail=f"{target} is not in Authorized Targets. Add it to the engagement allow-list first.",
        )


def _intruder_target_url(request_template: str) -> str:
    """Extract the request-line URL (``METHOD <url> HTTP/x``) from an Intruder
    template, mirroring Intruder._parse_and_execute, so the gate authorizes the
    exact host the attack will hit."""
    for raw in (request_template or "").split("\n"):
        line = raw.strip()
        if not line:
            continue
        parts = line.split()
        return parts[1] if len(parts) >= 3 else ""
    return ""


# Intruder Models
class PayloadSetCreate(BaseModel):
    name: str
    payloads: List[str]
    encoding: Optional[str] = None


class AttackCreate(BaseModel):
    request_template: str = Field(default="", description="HTTP request template with §markers§")
    payload_positions: List[Dict[str, Any]] = Field(default_factory=list, description="List of {position: str, payload_set_index: int}")
    position_type: str = Field("sniper", description="sniper, battering_ram, pitchfork, cluster_bomb")
    threads: int = Field(1, ge=1, le=50)
    delay: float = Field(0.0, ge=0.0)
    follow_redirects: bool = True
    timeout: float = Field(30.0, ge=1.0)
    grep_rules: Optional[List[str]] = None
    extract_grep: Optional[Dict[str, str]] = None

    model_config = ConfigDict(extra="ignore")


# Intruder Endpoints
@router.post("/intruder/payload-sets", status_code=201)
async def create_payload_set(
    payload_set: PayloadSetCreate,
    current_user: Dict = Depends(require_permission(Permission.SCANS_CREATE))
):
    """Create a payload set."""
    if not _intruder:
        raise HTTPException(status_code=503, detail="Intruder not available")
    
    try:
        ps = _intruder.create_payload_set(
            name=payload_set.name,
            payloads=payload_set.payloads,
            encoding=payload_set.encoding
        )
        return {"payload_set_id": len(_intruder.payload_sets) - 1, "name": ps.name}
    except Exception as e:
        logger.error(f"Failed to create payload set: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/intruder/attack", status_code=202, dependencies=[Depends(require_entitlement("manual_tools"))])
async def create_attack(
    attack: AttackCreate,
    current_user: Dict = Depends(require_permission(Permission.SCANS_CREATE))
):
    """Create and start an Intruder attack."""
    if not _intruder:
        raise HTTPException(status_code=503, detail="Intruder not available")

    # Gate the live attack on the authorized-targets allow-list (outside the
    # try/except so the 403/400 is not rewritten to a 500).
    await _require_authorized_target(_intruder_target_url(attack.request_template))

    try:
        attack_id = _intruder.create_attack(
            request_template=attack.request_template,
            payload_positions=attack.payload_positions,
            position_type=attack.position_type,
            threads=attack.threads,
            delay=attack.delay,
            follow_redirects=attack.follow_redirects,
            timeout=attack.timeout,
            grep_rules=attack.grep_rules,
            extract_grep=attack.extract_grep
        )
        return {
            "attack_id": attack_id,
            "status": "running",
            "status_url": f"/api/v1/tools/intruder/attack/{attack_id}"
        }
    except Exception as e:
        logger.error(f"Failed to create attack: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/intruder/attack/{attack_id}")
async def get_attack(
    attack_id: str,
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ))
):
    """Get attack status."""
    if not _intruder:
        raise HTTPException(status_code=503, detail="Intruder not available")
    
    status = _intruder.get_attack_status(attack_id)
    if not status:
        raise HTTPException(status_code=404, detail="Attack not found")
    
    return status


@router.get("/intruder/attack/{attack_id}/results")
async def get_attack_results(
    attack_id: str,
    filter_status: Optional[int] = None,
    filter_grep: Optional[str] = None,
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ))
):
    """Get attack results."""
    if not _intruder:
        raise HTTPException(status_code=503, detail="Intruder not available")
    
    results = _intruder.get_attack_results(
        attack_id,
        filter_status=filter_status,
        filter_grep=filter_grep
    )
    
    return {"attack_id": attack_id, "results": results, "count": len(results)}


@router.get("/intruder/attack/{attack_id}/compare")
async def compare_responses(
    attack_id: str,
    baseline: int,
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ))
):
    """Compare responses with baseline."""
    if not _intruder:
        raise HTTPException(status_code=503, detail="Intruder not available")
    
    comparison = _intruder.compare_responses(attack_id, baseline)
    return comparison


# Repeater Models
class RepeaterRequest(BaseModel):
    method: str = Field(..., description="HTTP method")
    url: str = Field(..., description="Request URL")
    headers: Optional[Dict[str, str]] = None
    body: Optional[str] = None
    follow_redirects: bool = True


# Repeater Endpoints
@router.post("/repeater/send", dependencies=[Depends(require_entitlement("manual_tools", charge=False))])
async def send_request(
    request: RepeaterRequest,
    current_user: Dict = Depends(require_permission(Permission.SCANS_CREATE))
):
    """Send HTTP request via Repeater."""
    if not _repeater:
        raise HTTPException(status_code=503, detail="Repeater not available")

    # Gate the live request on the authorized-targets allow-list (outside the
    # try/except so the 403/400 is not rewritten to a 500).
    await _require_authorized_target(request.url)

    try:
        result = await _repeater.send_request(
            method=request.method,
            url=request.url,
            headers=request.headers,
            body=request.body,
            follow_redirects=request.follow_redirects
        )
        return result
    except Exception as e:
        logger.error(f"Repeater request failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/repeater/history")
async def get_history(
    limit: int = 50,
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ))
):
    """Get Repeater request history."""
    if not _repeater:
        raise HTTPException(status_code=503, detail="Repeater not available")
    
    history = _repeater.get_history(limit=limit)
    return {"history": history, "count": len(history)}


@router.post("/repeater/save")
async def save_request(
    request: RepeaterRequest,
    name: Optional[str] = None,
    current_user: Dict = Depends(require_permission(Permission.SCANS_CREATE))
):
    """Save request to history."""
    if not _repeater:
        raise HTTPException(status_code=503, detail="Repeater not available")
    
    try:
        saved_id = await _repeater.save_request(
            method=request.method,
            url=request.url,
            headers=request.headers,
            body=request.body,
            name=name
        )
        return {"saved_id": saved_id, "message": "Request saved"}
    except Exception as e:
        logger.error(f"Failed to save request: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# Proxy Endpoints
@router.post("/proxy/start", dependencies=[Depends(require_entitlement("manual_tools", charge=False))])
async def start_proxy(
    current_user: Dict = Depends(require_permission(Permission.SCANS_CREATE))
):
    """
    Start the passive MITM proxy. Point a browser/HTTP client at
    {listen_host}:{listen_port} and trust the CA cert at the returned
    ca_cert_path (mitmproxy-ca-cert.pem) to capture its traffic - the
    proxy never generates requests of its own, only observes.
    """
    if not _proxy:
        raise HTTPException(status_code=503, detail="Proxy tool not available")
    try:
        status = await _proxy.start()
        return status
    except Exception as e:
        logger.error(f"Failed to start proxy: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/proxy/stop")
async def stop_proxy(
    current_user: Dict = Depends(require_permission(Permission.SCANS_CREATE))
):
    """Stop the passive MITM proxy."""
    if not _proxy:
        raise HTTPException(status_code=503, detail="Proxy tool not available")
    await _proxy.stop()
    return {"status": "stopped"}


@router.get("/proxy/status")
async def get_proxy_status(
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ))
):
    """Get proxy running status, listen address, and CA cert path."""
    if not _proxy:
        raise HTTPException(status_code=503, detail="Proxy tool not available")
    return _proxy.status()


@router.get("/proxy/captured")
async def get_captured_traffic(
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ))
):
    """Get passively captured request/response pairs."""
    if not _proxy:
        raise HTTPException(status_code=503, detail="Proxy tool not available")
    captured = _proxy.get_captured(limit=limit, offset=offset)
    return {"captured": captured, "count": len(captured)}


@router.delete("/proxy/captured")
async def clear_captured_traffic(
    current_user: Dict = Depends(require_permission(Permission.SCANS_CREATE))
):
    """Clear the in-memory captured traffic buffer."""
    if not _proxy:
        raise HTTPException(status_code=503, detail="Proxy tool not available")
    _proxy.clear_captured()
    return {"status": "cleared"}

