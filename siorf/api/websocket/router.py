"""
WebSocket Router - Real-time scan progress updates via WebSocket.

Provides WebSocket endpoints for subscribing to scan progress updates, finding updates, and live logs.
"""

from typing import Awaitable, Callable, Dict, Optional
from fastapi import APIRouter, HTTPException, WebSocket, WebSocketDisconnect, Query, status
import asyncio
import json
import time

from siorf.api.auth.events import record_auth_event
from siorf.api.auth.rbac import Permission
from siorf.api.dependencies import get_database
from siorf.api.websocket import auth as ws_auth
from siorf.api.websocket.connection_manager import get_connection_manager
from siorf.billing.entitlements import entitled
from siorf.mobile.dynamic_frida import dynamic_status
from siorf.runtime_engine import frida_runner
from siorf.utils.logger import Logger

router = APIRouter()
logger = Logger.get_logger(__name__)

_DISCONNECT_MESSAGES = (
    "no close frame received or sent",
    "cannot call send once a close message has been sent",
)


async def _safe_send_json(websocket: WebSocket, payload: Dict) -> bool:
    """Best-effort JSON send that treats abrupt client disconnects as expected."""
    try:
        await websocket.send_json(payload)
        return True
    except WebSocketDisconnect:
        return False
    except RuntimeError as exc:
        if any(message in str(exc).lower() for message in _DISCONNECT_MESSAGES):
            return False
        raise
    except Exception as exc:
        if any(message in str(exc).lower() for message in _DISCONNECT_MESSAGES):
            return False
        raise


def create_binary_analysis_progress_callback(scan_id: str) -> Optional[Callable]:
    """
    Create progress callback for binary analysis that sends WebSocket updates.
    
    Args:
        scan_id: Scan identifier for WebSocket channel
        
    Returns:
        Progress callback function or None
    """
    connection_manager = get_connection_manager()
    
    async def progress_callback(status: str, progress: float) -> None:
        """Send binary analysis progress via WebSocket."""
        try:
            await connection_manager.send_to_channel(scan_id, {
                "type": "binary_analysis_progress",
                "status": status,
                "progress": progress,
                "scan_id": scan_id
            })
        except Exception as e:
            logger.warning(f"Failed to send binary analysis progress: {e}")
    
    return progress_callback


async def _authenticate(
    websocket: WebSocket, token: str, permission: Permission
) -> Optional[ws_auth.WsPrincipal]:
    """The caller, or None after closing the socket (bad/revoked token, inactive account, no permission)."""
    principal = await ws_auth.authenticate_websocket(token)
    if principal is None or not principal.can(permission):
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return None
    return principal


async def _deny(websocket: WebSocket, principal: ws_auth.WsPrincipal, resource: str) -> None:
    logger.warning(f"WebSocket access denied: user {principal.user_id} -> {resource}")
    await websocket.close(code=status.WS_1008_POLICY_VIOLATION)


async def _run_session(websocket: WebSocket, principal: ws_auth.WsPrincipal, body: Awaitable) -> None:
    """Run the socket's loop until it ends or the session does (expiry, revocation, disabled account)."""
    body_task = asyncio.ensure_future(body)
    session_task = asyncio.ensure_future(ws_auth.wait_until_session_ends(principal))
    try:
        done, _ = await asyncio.wait({body_task, session_task}, return_when=asyncio.FIRST_COMPLETED)
        if body_task in done:
            body_task.result()
            return
        # Stop deliveries first, then stop the work done on the user's behalf.
        await get_connection_manager().disconnect(websocket)
        body_task.cancel()
        await asyncio.gather(body_task, return_exceptions=True)
        try:
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Session ended")
        except Exception:  # noqa: BLE001 - already closed by the client
            pass
    finally:
        body_task.cancel()
        session_task.cancel()
        await asyncio.gather(body_task, session_task, return_exceptions=True)


async def _keepalive(
    websocket: WebSocket, on_message: Optional[Callable[[str], Awaitable[bool]]] = None
) -> None:
    """Answer pings until the client leaves. ``on_message`` returns False to end the loop."""
    while True:
        try:
            data = await websocket.receive_text()

            if data == "ping":
                await websocket.send_json({"type": "pong"})
            elif data == "close":
                break
            elif on_message is not None and not await on_message(data):
                break

        except WebSocketDisconnect:
            break
        except Exception as e:
            logger.error(f"WebSocket error: {e}")
            break


async def _serve_channel(
    websocket: WebSocket,
    principal: ws_auth.WsPrincipal,
    channel: str,
    greeting: Dict,
    on_message: Optional[Callable[[str], Awaitable[bool]]] = None,
) -> None:
    """Subscribe an authorised socket to one channel and keep it open."""
    connection_manager = get_connection_manager()
    try:
        await connection_manager.connect(websocket, channel, principal)
        if await _safe_send_json(websocket, greeting):
            await _run_session(websocket, principal, _keepalive(websocket, on_message))
    except Exception as e:
        logger.error(f"WebSocket connection error: {e}", exc_info=True)
    finally:
        await connection_manager.disconnect(websocket)


@router.websocket("/ws/scans/{scan_id}")
async def websocket_scan_updates(
    websocket: WebSocket,
    scan_id: str,
    token: str = Query(...)
):
    """
    WebSocket endpoint for real-time scan progress updates.

    Args:
        websocket: WebSocket connection
        scan_id: Scan identifier (must be visible to the caller)
        token: JWT access token (query parameter)
    """
    principal = await _authenticate(websocket, token, Permission.SCANS_READ)
    if principal is None:
        return
    if not await ws_auth.can_view_scan(scan_id, principal):
        await _deny(websocket, principal, f"scan {scan_id}")
        return
    await _serve_channel(websocket, principal, scan_id, {
        "type": "connected",
        "scan_id": scan_id,
        "message": "Connected to scan updates"
    })


@router.websocket("/ws/findings")
async def websocket_finding_updates(
    websocket: WebSocket,
    token: str = Query(...)
):
    """
    WebSocket endpoint for real-time finding updates.

    Args:
        websocket: WebSocket connection
        token: JWT access token
    """
    principal = await _authenticate(websocket, token, Permission.FINDINGS_READ)
    if principal is None:
        return
    await _serve_channel(websocket, principal, "findings", {
        "type": "connected",
        "channel": "findings",
        "message": "Connected to finding updates"
    })


@router.websocket("/ws/dashboard")
async def websocket_dashboard_updates(
    websocket: WebSocket,
    token: str = Query(...)
):
    """
    WebSocket endpoint for real-time dashboard updates.

    Args:
        websocket: WebSocket connection
        token: JWT access token
    """
    principal = await _authenticate(websocket, token, Permission.SCANS_READ)
    if principal is None:
        return
    await _serve_channel(websocket, principal, f"dashboard_{principal.user_id}", {
        "type": "connected",
        "channel": "dashboard",
        "message": "Connected to dashboard updates"
    })


@router.websocket("/ws/binary-analysis/{analysis_id}")
async def websocket_binary_analysis_updates(
    websocket: WebSocket,
    analysis_id: str,
    token: str = Query(...)
):
    """
    WebSocket endpoint for real-time binary analysis updates.

    Args:
        websocket: WebSocket connection
        analysis_id: Analysis ID (must be visible to the caller)
        token: JWT access token
    """
    principal = await _authenticate(websocket, token, Permission.SCANS_READ)
    if principal is None:
        return
    if not await ws_auth.can_view_binary_analysis(analysis_id, principal):
        await _deny(websocket, principal, f"binary analysis {analysis_id}")
        return
    await _serve_channel(websocket, principal, f"binary_analysis_{analysis_id}", {
        "type": "connected",
        "channel": f"binary_analysis_{analysis_id}",
        "message": "Connected to binary analysis updates"
    })


@router.websocket("/ws/scans/{scan_id}/logs")
async def websocket_scan_logs(
    websocket: WebSocket,
    scan_id: str,
    token: str = Query(...),
    level: Optional[str] = Query(None, description="Log level filter (DEBUG, INFO, WARNING, ERROR)")
):
    """
    WebSocket endpoint for live scan logs.

    Args:
        websocket: WebSocket connection
        scan_id: Scan identifier (must be visible to the caller)
        token: JWT access token
        level: Optional log level filter
    """
    principal = await _authenticate(websocket, token, Permission.SCANS_READ)
    if principal is None:
        return
    if not await ws_auth.can_view_scan(scan_id, principal):
        await _deny(websocket, principal, f"scan logs {scan_id}")
        return

    async def _on_message(data: str) -> bool:
        if not data.startswith("filter:"):
            return True
        # Update log level filter
        return await _safe_send_json(websocket, {
            "type": "filter_updated",
            "level": data.split(":", 1)[1]
        })

    channel = f"logs_{scan_id}"
    await _serve_channel(websocket, principal, channel, {
        "type": "connected",
        "channel": channel,
        "scan_id": scan_id,
        "level_filter": level,
        "message": "Connected to scan logs"
    }, _on_message)


_MAX_MULTI_SCAN = 200


@router.websocket("/ws/multi-scan")
async def websocket_multi_scan(
    websocket: WebSocket,
    token: str = Query(...),
    scan_ids: str = Query(..., description="Comma-separated list of scan IDs")
):
    """
    WebSocket endpoint for subscribing to multiple scans.

    Only scans visible to the caller are subscribed; the connection is refused
    when none of the requested ones is.

    Args:
        websocket: WebSocket connection
        token: JWT access token
        scan_ids: Comma-separated scan IDs
    """
    principal = await _authenticate(websocket, token, Permission.SCANS_READ)
    if principal is None:
        return

    requested = list(dict.fromkeys(s.strip() for s in scan_ids.split(",") if s.strip()))
    allowed = [s for s in requested[:_MAX_MULTI_SCAN] if await ws_auth.can_view_scan(s, principal)]
    if not allowed:
        await _deny(websocket, principal, "multi-scan")
        return

    connection_manager = get_connection_manager()
    subscribed = set(allowed)

    async def _on_message(data: str) -> bool:
        action, _, target = data.partition(":")
        target = target.strip()
        if action == "subscribe":
            if len(subscribed) >= _MAX_MULTI_SCAN or not await ws_auth.can_view_scan(target, principal):
                return await _safe_send_json(websocket, {
                    "type": "error", "scan_id": target, "message": "Scan not found"
                })
            await connection_manager.connect(websocket, target, principal)
            subscribed.add(target)
            return await _safe_send_json(websocket, {"type": "subscribed", "scan_id": target})
        if action == "unsubscribe" and target in subscribed:
            subscribed.discard(target)
            await connection_manager.unsubscribe(websocket, target)
            return await _safe_send_json(websocket, {"type": "unsubscribed", "scan_id": target})
        return True

    try:
        for scan_id in allowed:
            await connection_manager.connect(websocket, scan_id, principal)
        if await _safe_send_json(websocket, {
            "type": "connected",
            "scan_ids": allowed,
            "message": f"Connected to {len(allowed)} scans"
        }):
            await _run_session(websocket, principal, _keepalive(websocket, _on_message))
    except Exception as e:
        logger.error(f"WebSocket connection error: {e}", exc_info=True)
    finally:
        await connection_manager.disconnect(websocket)


async def _audit_runtime(principal: ws_auth.WsPrincipal, action: str, detail: Dict) -> None:
    try:
        db = await get_database()
    except Exception as exc:  # noqa: BLE001
        logger.error("Audit write failed for %s: %s", action, exc)
        return
    await record_auth_event(db, principal.user_id, action, detail)


# Helper functions to emit events
@router.websocket("/ws/workbench/runtime")
async def websocket_workbench_runtime(
    websocket: WebSocket,
    token: str = Query(...),
    workspace_id: Optional[str] = Query(None, max_length=128),
):
    """
    Interactive runtime channel: send JSON
    {"action":"start","package":"com.app","script":"ssl_bypass","device_id":"..."}
    to stream Frida logs from a USB (default) or named remote device.

    Same gates as the /api/v1/mobile/dynamic routes: mobile:device_test,
    SIORF_MOBILE_DYNAMIC_ENABLED, and an audit record. Authorized targets only.
    """
    principal = await _authenticate(websocket, token, Permission.MOBILE_DEVICE_TEST)
    if principal is None:
        return

    await websocket.accept()
    if not dynamic_status()["enabled"]:
        await _safe_send_json(websocket, {"type": "error", "message": dynamic_status()["message"]})
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return
    await _safe_send_json(
        websocket,
        {
            "type": "ready",
            "message": 'Send JSON: {"action":"start","package":"<authorized_target_application_id>","script":"ssl_bypass|webview_hook"}',
        },
    )

    async def _serve() -> None:
        while True:
            raw = await websocket.receive_text()
            try:
                msg = json.loads(raw)
            except json.JSONDecodeError:
                await _safe_send_json(websocket, {"type": "error", "message": "Invalid JSON"})
                continue
            if not isinstance(msg, dict) or msg.get("action") != "start":
                await _safe_send_json(websocket, {"type": "error", "message": "Unknown action"})
                continue
            package = str(msg.get("package") or "").strip()
            script = str(msg.get("script") or "ssl_bypass").strip()
            device_id = str(msg.get("device_id") or "").strip() or None
            try:
                frida_runner.validate_target(package, device_id)
                frida_runner.resolve_script_path(script)
            except (ValueError, FileNotFoundError) as invalid:
                await _safe_send_json(websocket, {"type": "error", "message": str(invalid)})
                continue

            detail = {"package": package, "script": script, "device_id": device_id}
            try:  # every started session takes one scan of the workspace's plan
                async with entitled(
                    await get_database(), {"user_id": principal.user_id, "role": principal.role},
                    (workspace_id,), "mobile_dynamic",
                ):
                    pass
            except HTTPException as refused:
                await _safe_send_json(websocket, {"type": "error", "message": str(refused.detail)})
                continue

            async def _on_line(line: str) -> None:
                if not await _safe_send_json(websocket, {"type": "runtime_log", "line": line}):
                    raise WebSocketDisconnect()  # nobody is listening: stop frida

            await _audit_runtime(principal, "mobile.dynamic.runtime_started", detail)
            await _safe_send_json(websocket, {"type": "frida_start", "package": package, "script": script})
            outcome: Dict = {"success": False}
            try:
                code = await frida_runner.stream_frida_logs(package, script, _on_line, device_id=device_id)
                outcome = {"success": code == 0, "exit_code": code}
                await _safe_send_json(websocket, {"type": "frida_exit", "code": code})
            except WebSocketDisconnect:
                raise
            except Exception as run_exc:
                logger.error("Frida stream error: %s", run_exc, exc_info=True)
                outcome["message"] = str(run_exc)[:500]
                await _safe_send_json(websocket, {"type": "error", "message": str(run_exc)})
            finally:
                await _audit_runtime(principal, "mobile.dynamic.runtime_finished", {**detail, **outcome})

    try:
        await _run_session(websocket, principal, _serve())
    except WebSocketDisconnect:
        pass
    finally:
        try:
            await websocket.close()
        except Exception:
            pass


async def emit_finding_created(finding: Dict, finding_id: str):
    """
    Emit finding created event to WebSocket subscribers.
    
    Args:
        finding: Finding dictionary
        finding_id: Finding ID
    """
    connection_manager = get_connection_manager()
    await connection_manager.send_to_scan("findings", {
        "type": "finding_created",
        "finding_id": finding_id,
        "finding": finding,
        "timestamp": time.time()
    })


async def emit_finding_updated(finding: Dict, finding_id: str):
    """
    Emit finding updated event to WebSocket subscribers.
    
    Args:
        finding: Finding dictionary
        finding_id: Finding ID
    """
    connection_manager = get_connection_manager()
    await connection_manager.send_to_scan("findings", {
        "type": "finding_updated",
        "finding_id": finding_id,
        "finding": finding,
        "timestamp": time.time()
    })

