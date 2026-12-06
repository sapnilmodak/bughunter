"""
WebSocket authentication and object-level authorisation.

A socket is authenticated like a REST request (token signature and expiry,
cg_user_revocations) and additionally needs an existing, active account; role and
permissions come from that account, not from the token. The same checks are
repeated while the socket is open, and it ends when the token expires. Every
lookup that fails denies access.
"""

import asyncio
import os
import time
from dataclasses import dataclass
from typing import Any, Awaitable, Dict, List, Optional

from siorf.api.auth.jwt_handler import verify_token
from siorf.api.auth.rbac import Permission, Role, check_permission, get_permissions_for_role
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)


@dataclass(frozen=True)
class WsPrincipal:
    user_id: str
    username: str
    role: str
    permissions: tuple
    issued_at: Optional[float]
    expires_at: float

    def can(self, permission: Permission) -> bool:
        return check_permission(list(self.permissions), permission)

    def as_user(self) -> Dict[str, Any]:
        return {"user_id": self.user_id, "username": self.username, "role": self.role,
                "permissions": list(self.permissions)}


async def _database() -> Any:
    from siorf.api.dependencies import get_database
    return await get_database()


async def _active_user(user_id: str, issued_at: Any) -> Optional[Dict[str, Any]]:
    """The account behind a token, or None if revoked, missing or disabled."""
    from siorf.api.auth.dependencies import _is_session_revoked

    if await _is_session_revoked(user_id, issued_at):
        return None
    user = await (await _database()).get_user(user_id)
    if not user or not user.get("active", False):
        return None
    return user


async def authenticate_websocket(token: str) -> Optional[WsPrincipal]:
    try:
        payload = verify_token(token, token_type="access")
        user_id = payload.get("sub")
        expires_at = payload.get("exp")
        if not user_id or not expires_at:
            return None
        user = await _active_user(str(user_id), payload.get("iat"))
        if user is None:
            return None
        role = user.get("role") or "viewer"
        permissions = [p.value for p in get_permissions_for_role(role)]
        if role == Role.ADMIN.value:
            permissions.append("system:admin")
        return WsPrincipal(
            user_id=str(user_id), username=str(user.get("username") or ""), role=role,
            permissions=tuple(permissions), issued_at=payload.get("iat"), expires_at=float(expires_at),
        )
    except Exception as exc:  # noqa: BLE001 - deny on any failure
        logger.warning(f"WebSocket authentication failed: {exc}")
        return None


async def session_still_valid(principal: WsPrincipal) -> bool:
    if time.time() >= principal.expires_at:
        return False
    try:
        user = await _active_user(principal.user_id, principal.issued_at)
    except Exception as exc:  # noqa: BLE001
        logger.warning(f"WebSocket session re-check failed: {exc}")
        return False
    return user is not None and (user.get("role") or "viewer") == principal.role


def _recheck_interval() -> float:
    return max(0.05, float(os.getenv("WEBSOCKET_SESSION_RECHECK_SECONDS") or 30))


async def wait_until_session_ends(principal: WsPrincipal) -> None:
    """Returns once the token has expired or the account/session is no longer valid."""
    while True:
        await asyncio.sleep(min(max(principal.expires_at - time.time(), 0), _recheck_interval()))
        if not await session_still_valid(principal):
            return


# --- object-level checks -------------------------------------------------------

def _scan_service() -> Any:
    from siorf.api.dependencies import get_scan_service
    return get_scan_service()


async def lookup_scan(scan_id: str) -> Any:
    """The scan job, or None (the orchestrator keeps live jobs in memory, so this
    is cheap enough to run for every broadcast)."""
    try:
        service = _scan_service()
        return await service.get_scan(scan_id) if service else None
    except Exception as exc:  # noqa: BLE001
        logger.warning(f"WebSocket scan lookup failed for {scan_id}: {exc}")
        return None


def can_view_scan_job(job: Any, principal: WsPrincipal) -> bool:
    """Same rule as the REST API (ScanService._can_view)."""
    from siorf.api.services.scan_service import ScanService

    if job is None or not principal.can(Permission.SCANS_READ):
        return False
    return ScanService._can_view(job, principal.as_user())


async def can_view_scan(scan_id: str, principal: WsPrincipal) -> bool:
    return can_view_scan_job(await lookup_scan(scan_id), principal)


async def can_view_binary_analysis(analysis_id: str, principal: WsPrincipal) -> bool:
    """Same rule as routers/binary_analysis.py: the uploader or an administrator;
    rows without a recorded uploader stay visible."""
    from siorf.api.services.binary_analysis_service import BinaryAnalysisService

    try:
        row = await BinaryAnalysisService(await _database()).get_analysis_progress_only(analysis_id)
    except Exception as exc:  # noqa: BLE001
        logger.warning(f"WebSocket binary analysis lookup failed for {analysis_id}: {exc}")
        return False
    if not row:
        return False
    owner = row.get("uploaded_by")
    return not owner or principal.role == Role.ADMIN.value or owner == principal.user_id
