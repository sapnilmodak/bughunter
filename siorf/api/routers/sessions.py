"""
Sessions Router - Session management endpoints

Allows users to view and manage their active sessions.
"""

from typing import Any, Optional, List, Dict
from fastapi import APIRouter, HTTPException, Query, Depends
from pydantic import BaseModel
import hashlib
import time

from siorf.api.models import ErrorResponse
from siorf.api.auth.dependencies import require_permission, get_current_user_dependency
from siorf.api.auth.rbac import Permission
from siorf.storage.shared_db import shared_database
from siorf.utils.logger import Logger

router = APIRouter(prefix="/api/v1", tags=["sessions"])
logger = Logger.get_logger(__name__)


class SessionResponse(BaseModel):
    """Session response model"""
    session_id: str
    user_id: str
    ip_address: Optional[str]
    user_agent: Optional[str]
    created_at: float
    last_activity: float
    expires_at: float


def session_id_for(refresh_token: str) -> str:
    """A session is one sign-in, identified by (a hash of) its refresh token."""
    return hashlib.sha256(f"session:{refresh_token}".encode()).hexdigest()[:32]


async def record_session(db: Any, user_id: str, refresh_token: str, expires_at: float, request: Any = None) -> None:
    """Create or touch the session row of a refresh token. Never blocks sign-in: failures are logged."""
    try:
        client = getattr(request, "client", None)
        ip_address = getattr(client, "host", None)
        headers = getattr(request, "headers", None)
        user_agent = (headers.get("user-agent") or "")[:512] or None if headers is not None else None
        now = time.time()
        await db.execute(
            """
            INSERT INTO user_sessions (session_id, user_id, ip_address, user_agent, created_at, last_activity, expires_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(session_id) DO UPDATE SET
                ip_address = excluded.ip_address,
                user_agent = excluded.user_agent,
                last_activity = excluded.last_activity,
                expires_at = excluded.expires_at
            """,
            (session_id_for(refresh_token), user_id, ip_address, user_agent, now, now, float(expires_at))
        )
    except Exception as e:  # noqa: BLE001
        logger.warning(f"Could not record the session for user {user_id}: {e}")


async def _live_tokens(db: Any, user_id: str) -> Dict[str, str]:
    """session_id -> refresh token, for the user's unexpired refresh tokens."""
    rows = await db.fetchall(
        "SELECT token FROM refresh_tokens WHERE user_id = ? AND expires_at > ?",
        (user_id, int(time.time()))
    )
    return {session_id_for(row["token"]): row["token"] for row in rows}


async def _owned_live_session(db: Any, session_id: str, user_id: str) -> Dict[str, Any]:
    session = await db.fetchone(
        "SELECT * FROM user_sessions WHERE session_id = ? AND user_id = ?",
        (session_id, user_id)
    )
    if not session or session_id not in await _live_tokens(db, user_id):
        raise HTTPException(status_code=404, detail="Session not found")
    return session


@router.get("/sessions", response_model=List[SessionResponse])
async def list_sessions(
    current_user: Dict = Depends(get_current_user_dependency)
):
    """
    List active sessions for current user.
    
    Returns:
        List of active sessions
    """
    try:
        db = shared_database()
        user_id = current_user.get("user_id")
        current_time = time.time()
        
        # Get active sessions (not expired)
        sessions = await db.fetchall(
            """
            SELECT * FROM user_sessions
            WHERE user_id = ? AND expires_at > ?
            ORDER BY last_activity DESC
            """,
            (user_id, current_time)
        )
        # A row whose refresh token is gone (logout, password change, revocation) is not a session any more.
        live = await _live_tokens(db, user_id)

        result = []
        for session in (s for s in sessions if s.get("session_id") in live):
            result.append(SessionResponse(
                session_id=session.get("session_id"),
                user_id=session.get("user_id"),
                ip_address=session.get("ip_address"),
                user_agent=session.get("user_agent"),
                created_at=session.get("created_at", 0),
                last_activity=session.get("last_activity", 0),
                expires_at=session.get("expires_at", 0)
            ))
        
        return result
        
    except Exception as e:
        logger.error(f"Failed to list sessions: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to list sessions. Please check logs.")


@router.delete("/sessions/{session_id}", status_code=200)
async def revoke_session(
    session_id: str,
    current_user: Dict = Depends(get_current_user_dependency)
):
    """
    Revoke (delete) a session.
    
    Args:
        session_id: Session ID
        
    Returns:
        Success message
    """
    try:
        import time
        db = shared_database()
        user_id = current_user.get("user_id")
        
        # Verify ownership
        session = await db.fetchone(
            "SELECT * FROM user_sessions WHERE session_id = ? AND user_id = ?",
            (session_id, user_id)
        )
        
        if not session:
            raise HTTPException(status_code=404, detail="Session not found")
        
        # The refresh token goes with the session, so it cannot mint new access tokens.
        token = (await _live_tokens(db, user_id)).get(session_id)
        if token:
            await db.execute("DELETE FROM refresh_tokens WHERE token = ? AND user_id = ?", (token, user_id))

        # Delete session
        await db.execute(
            "DELETE FROM user_sessions WHERE session_id = ? AND user_id = ?",
            (session_id, user_id)
        )
        
        return {"message": f"Session {session_id} revoked"}
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to revoke session: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to revoke session. Please check logs.")


@router.post("/sessions/revoke-all", status_code=200)
async def revoke_all_sessions(
    current_user: Dict = Depends(get_current_user_dependency)
):
    """
    Revoke all sessions for current user.
    
    Returns:
        Success message
    """
    try:
        import time
        db = shared_database()
        user_id = current_user.get("user_id")
        
        await db.execute("DELETE FROM refresh_tokens WHERE user_id = ?", (user_id,))

        # Delete all user sessions
        await db.execute(
            "DELETE FROM user_sessions WHERE user_id = ?",
            (user_id,)
        )
        
        return {"message": "All sessions revoked"}
        
    except Exception as e:
        logger.error(f"Failed to revoke all sessions: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to revoke all sessions. Please check logs.")


@router.get("/sessions/{session_id}", response_model=SessionResponse)
async def get_session(
    session_id: str,
    current_user: Dict = Depends(get_current_user_dependency)
):
    """
    Get session details by ID.
    
    Args:
        session_id: Session ID
        
    Returns:
        Session details
    """
    try:
        db = shared_database()
        user_id = current_user.get("user_id")
        
        # Get session (verify ownership)
        session = await _owned_live_session(db, session_id, user_id)

        return SessionResponse(
            session_id=session.get("session_id"),
            user_id=session.get("user_id"),
            ip_address=session.get("ip_address"),
            user_agent=session.get("user_agent"),
            created_at=session.get("created_at", 0),
            last_activity=session.get("last_activity", 0),
            expires_at=session.get("expires_at", 0)
        )
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get session: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get session. Please check logs.")


@router.put("/sessions/{session_id}/refresh", status_code=200)
async def refresh_session(
    session_id: str,
    current_user: Dict = Depends(get_current_user_dependency)
):
    """
    Mark a session as active. Its expiry is that of the sign-in's refresh token and
    cannot be extended here.

    Args:
        session_id: Session ID

    Returns:
        The session's expiry
    """
    try:
        import time
        db = shared_database()
        user_id = current_user.get("user_id")
        
        # Verify ownership
        session = await _owned_live_session(db, session_id, user_id)

        await db.execute(
            """
            UPDATE user_sessions
            SET last_activity = ?
            WHERE session_id = ? AND user_id = ?
            """,
            (time.time(), session_id, user_id)
        )

        return {
            "message": "Session activity updated; it expires when the sign-in expires",
            "expires_at": session.get("expires_at")
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to refresh session: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to refresh session. Please check logs.")
