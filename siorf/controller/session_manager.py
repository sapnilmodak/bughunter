"""
Session Manager - Multi-session handling

Manages multiple scan sessions, cookie management, auth state tracking,
and session persistence.
"""

import time
from typing import Optional, Dict, Any, List
from dataclasses import dataclass, field
from urllib.parse import urlparse

from siorf.utils.logger import Logger


@dataclass
class Session:
    """Represents a scan session"""
    session_id: str
    target: str
    cookies: Dict[str, str] = field(default_factory=dict)
    headers: Dict[str, str] = field(default_factory=dict)
    auth_state: Optional[Dict[str, Any]] = None
    role: Optional[str] = None
    refresh_token: Optional[str] = None
    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)
    metadata: Dict[str, Any] = field(default_factory=dict)
    # Per-domain cookie scope: domain -> {cookie_name: value}. `cookies`
    # above remains the flat "all cookies ever seen in this session" view
    # (kept for the persistence payload / any existing reader), while this
    # tracks which domain actually set each cookie so get_cookies(url=...)
    # can filter correctly instead of returning every cookie regardless of
    # domain. A single session's target can still involve multiple hosts
    # during a scan (redirects, auth subdomains, CDN assets), so without
    # this, cookies set by one host leaked into responses/requests scoped
    # to an unrelated host within the same session.
    cookies_by_domain: Dict[str, Dict[str, str]] = field(default_factory=dict)


class SessionManager:
    """
    Manages multiple scan sessions with cookie and auth state tracking.
    
    Provides automatic cookie handling, session persistence,
    and auth state management.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None, storage: Optional[Any] = None):
        """
        Initialize session manager.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        self.storage = storage
        
        # Active sessions
        self.sessions: Dict[str, Session] = {}
        
        # Session configuration
        self.cookie_jar_enabled = self.config.get("cookie_jar", True)
        self.auto_auth = self.config.get("auto_auth", "adaptive")
        self.session_timeout = self.config.get("session_timeout", "adaptive")
    
    def create_session(
        self,
        target: str,
        session_id: Optional[str] = None,
        role: Optional[str] = None
    ) -> Session:
        """
        Create a new scan session.
        
        Args:
            target: Target URL or domain
            session_id: Optional session identifier
            
        Returns:
            Created Session instance
        """
        if not session_id:
            session_id = f"session_{int(time.time() * 1000)}"
        
        session = Session(
            session_id=session_id,
            target=target,
            role=role
        )
        
        self.sessions[session_id] = session
        role_info = f" (role={role})" if role else ""
        self.logger.info(f"Created session {session_id} for target {target}{role_info}")

        if self.storage:
            # Best-effort persistence (async fire-and-forget)
            payload = {
                "session_id": session.session_id,
                "target": session.target,
                "cookies": session.cookies,
                "headers": session.headers,
                "auth_state": session.auth_state,
                "metadata": session.metadata,
                "created_at": session.created_at,
                "updated_at": session.updated_at
            }
            try:
                import asyncio
                asyncio.create_task(self.storage.save_session(payload))
            except Exception:
                self.logger.debug("Session persistence skipped (no event loop)")
        
        return session

    def get_sessions_by_role(self, role: str) -> List[Session]:
        """Get all sessions by role."""
        return [s for s in self.sessions.values() if s.role == role]
    
    def get_session(self, session_id: str) -> Optional[Session]:
        """
        Get session by ID.
        
        Args:
            session_id: Session identifier
            
        Returns:
            Session instance or None if not found
        """
        return self.sessions.get(session_id)
    
    def update_cookies(
        self,
        session_id: str,
        cookies: Dict[str, str],
        domain: Optional[str] = None
    ) -> None:
        """
        Update session cookies.

        Args:
            session_id: Session identifier
            cookies: Cookie dictionary
            domain: Optional domain for cookie scope
        """
        session = self.get_session(session_id)
        if not session:
            raise ValueError(f"Session {session_id} not found")

        # Flat view: every cookie ever seen in this session, regardless of
        # which host set it (kept for the persistence payload / callers
        # that just want "all cookies").
        session.cookies.update(cookies)

        # Domain-scoped view: used by get_cookies(url=...) to avoid mixing
        # one host's cookies into a request/response for a different host
        # reached during the same session (redirects, auth subdomains,
        # CDN assets). Cookies with no domain given fall under a shared
        # "" bucket, returned regardless of the requested domain (there's
        # nothing more specific to scope them to).
        bucket = session.cookies_by_domain.setdefault(domain or "", {})
        bucket.update(cookies)

        session.updated_at = time.time()

        self.logger.debug(f"Updated cookies for session {session_id}")
        self._persist_session(session)
    
    def get_cookies(self, session_id: str, url: Optional[str] = None) -> Dict[str, str]:
        """
        Get cookies for a session, optionally filtered by URL domain.

        Args:
            session_id: Session identifier
            url: Optional URL to filter cookies by domain

        Returns:
            Cookie dictionary
        """
        session = self.get_session(session_id)
        if not session:
            return {}

        if url:
            # Filter to cookies set for this exact host (hostname only, no
            # port — matches how update_cookies' `domain` argument is
            # expected to be passed) plus the domain-less "" bucket (cookies
            # recorded with no domain info at all). Previously `domain` was
            # computed here and then discarded — every cookie the session
            # had ever seen, from any host reached during the scan, was
            # returned regardless of which URL was actually asked about.
            parsed = urlparse(url)
            domain = parsed.hostname or parsed.netloc.split(":")[0]

            result: Dict[str, str] = {}
            result.update(session.cookies_by_domain.get("", {}))
            result.update(session.cookies_by_domain.get(domain, {}))
            return result
        else:
            return session.cookies.copy()
    
    def update_headers(
        self,
        session_id: str,
        headers: Dict[str, str]
    ) -> None:
        """
        Update session headers.
        
        Args:
            session_id: Session identifier
            headers: Header dictionary
        """
        session = self.get_session(session_id)
        if not session:
            raise ValueError(f"Session {session_id} not found")
        
        session.headers.update(headers)
        session.updated_at = time.time()
        self._persist_session(session)
    
    def get_headers(self, session_id: str) -> Dict[str, str]:
        """
        Get headers for a session.
        
        Args:
            session_id: Session identifier
            
        Returns:
            Header dictionary
        """
        session = self.get_session(session_id)
        if not session:
            return {}
        
        return session.headers.copy()
    
    def set_auth_state(
        self,
        session_id: str,
        auth_state: Dict[str, Any]
    ) -> None:
        """
        Set authentication state for a session.
        
        Args:
            session_id: Session identifier
            auth_state: Authentication state dictionary
        """
        session = self.get_session(session_id)
        if not session:
            raise ValueError(f"Session {session_id} not found")
        
        session.auth_state = auth_state
        session.updated_at = time.time()
        
        self.logger.info(f"Updated auth state for session {session_id}")
        self._persist_session(session)

    def set_refresh_token(self, session_id: str, token: str) -> None:
        session = self.get_session(session_id)
        if not session:
            raise ValueError(f"Session {session_id} not found")
        session.refresh_token = token
        session.updated_at = time.time()
        self._persist_session(session)

    def get_refresh_token(self, session_id: str) -> Optional[str]:
        session = self.get_session(session_id)
        if not session:
            return None
        return session.refresh_token

    def _persist_session(self, session: Session) -> None:
        if not self.storage:
            return
        payload = {
            "session_id": session.session_id,
            "target": session.target,
            "cookies": session.cookies,
            "headers": session.headers,
            "auth_state": session.auth_state,
            "metadata": session.metadata,
            "created_at": session.created_at,
            "updated_at": session.updated_at
        }
        try:
            import asyncio
            asyncio.create_task(self.storage.save_session(payload))
        except Exception:
            self.logger.debug("Session persistence skipped (no event loop)")
    
    def get_auth_state(self, session_id: str) -> Optional[Dict[str, Any]]:
        """
        Get authentication state for a session.
        
        Args:
            session_id: Session identifier
            
        Returns:
            Authentication state dictionary or None
        """
        session = self.get_session(session_id)
        if not session:
            return None
        
        return session.auth_state
    
    def is_authenticated(self, session_id: str) -> bool:
        """
        Check if session is authenticated.
        
        Args:
            session_id: Session identifier
            
        Returns:
            True if authenticated
        """
        auth_state = self.get_auth_state(session_id)
        if not auth_state:
            return False
        
        # Check if auth is valid (adaptive logic)
        return auth_state.get("authenticated", False)
    
    async def save_session(self, session_id: str) -> None:
        """
        Save session to persistent storage.
        
        Args:
            session_id: Session identifier
        """
        session = self.get_session(session_id)
        if not session:
            raise ValueError(f"Session {session_id} not found")
        
        # Session persistence will be implemented with storage layer
        self.logger.debug(f"Saved session {session_id}")
    
    async def load_session(self, session_id: str) -> Optional[Session]:
        """
        Load session from persistent storage.
        
        Args:
            session_id: Session identifier
            
        Returns:
            Session instance or None if not found
        """
        # Session loading will be implemented with storage layer
        return self.get_session(session_id)
    
    def cleanup_expired_sessions(self) -> None:
        """Clean up expired sessions."""
        if self.session_timeout == "adaptive":
            # Adaptive timeout - keep all active sessions
            return
        
        current_time = time.time()
        expired = []
        
        for session_id, session in self.sessions.items():
            age = current_time - session.updated_at
            if isinstance(self.session_timeout, (int, float)) and age > self.session_timeout:
                expired.append(session_id)
        
        for session_id in expired:
            self.sessions.pop(session_id, None)
            self.logger.debug(f"Cleaned up expired session {session_id}")
    
    def list_sessions(self) -> List[str]:
        """
        List all active session IDs.
        
        Returns:
            List of session identifiers
        """
        return list(self.sessions.keys())
    
    def delete_session(self, session_id: str) -> None:
        """
        Delete a session.
        
        Args:
            session_id: Session identifier
        """
        if session_id in self.sessions:
            del self.sessions[session_id]
            self.logger.info(f"Deleted session {session_id}")

