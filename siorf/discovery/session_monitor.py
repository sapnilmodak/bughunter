"""
Session Monitor - mid-scan auth session freshness

AuthHandler.run_login_flow() runs once, before discovery/attack start. Long
scans can outlive that session, after which every attack engine silently tests
as an anonymous user.

SessionMonitor wraps the scan's AuthRole and is called from the orchestrator's
attack loop. When the session looks expired (a 401 seen on an authenticated
request, or an expired JWT) it runs AuthHandler.run_refresh_flow() and updates
the role in place. LiveAuthSession carries the new credentials to HTTPClient
instances that were already constructed (they receive it as
config["auth_session"]).

Configuration and limits: docs/scan-session-refresh.md
"""

from __future__ import annotations

import time
from typing import Any, Callable, Dict, Optional, Set

from siorf.discovery.auth_handler import AuthHandler, AuthRole
from siorf.utils.logger import Logger

_CREDENTIAL_HEADERS = ("authorization", "cookie")


class LiveAuthSession:
    """The scan's current credentials, shared by every attack HTTPClient."""

    def __init__(self, role: AuthRole):
        self.role = role
        self.generation = 0
        self.saw_unauthorized = False
        self._cookie_names: Set[str] = set()

    def mark_refreshed(self, previous_cookie_names: Set[str]) -> None:
        self._cookie_names |= set(previous_cookie_names) | set(self.role.cookies)
        self.generation += 1
        self.saw_unauthorized = False

    def prepare(self, client: Any, session: Any, request_headers: Dict[str, str]) -> None:
        """Overlay refreshed credentials onto one request. A no-op until the
        first refresh, so a scan that never refreshes behaves as before."""
        if self.generation == 0:
            return
        if getattr(client, "_auth_generation", 0) != self.generation:
            # Stale cookies in the jar would override the new Cookie header.
            names = self._cookie_names
            session.cookie_jar.clear(lambda morsel: morsel.key in names)
            for stored in client.cookies.values():
                for name in names:
                    stored.pop(name, None)
            client._auth_generation = self.generation

        had_cookie = any(key.lower() == "cookie" for key in request_headers)
        cookie_parts = []
        for key, value in self.role.headers.items():
            if key.lower() == "cookie":
                cookie_parts.append(value)
                continue
            for existing in [k for k in request_headers if k.lower() == key.lower()]:
                del request_headers[existing]
            request_headers[key] = value
        cookie_parts += [f"{k}={v}" for k, v in self.role.cookies.items()]
        for existing in [k for k in request_headers if k.lower() == "cookie"]:
            del request_headers[existing]
        if cookie_parts or had_cookie:
            request_headers["Cookie"] = "; ".join(cookie_parts)

    def observe(self, status_code: int, caller_headers: Optional[Dict[str, str]]) -> None:
        """Note a 401 on a request that used the scan session (requests that
        supply their own credentials, e.g. role-diff probes, do not count)."""
        if status_code != 401:
            return
        if any(key.lower() in _CREDENTIAL_HEADERS for key in (caller_headers or {})):
            return
        self.saw_unauthorized = True


class SessionMonitor:
    """
    Wraps an AuthRole + refresh config and decides when to refresh it.

    config: {"refresh": <auth.refresh>, "session_refresh_check_interval": 25}.
    auth.refresh may set cooldown_seconds (30), max_failures (3 consecutive)
    and max_refreshes (20).

    Usage: attach(role) once and pass the returned LiveAuthSession to the
    attack HTTP config as "auth_session", then await ensure_fresh(role) in the
    attack loop. On a successful refresh role.headers/role.cookies are updated
    in place.
    """

    def __init__(
        self,
        config: Optional[Dict[str, Any]] = None,
        auth_handler: Optional[AuthHandler] = None,
        scope_validator: Any = None,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        self.auth_handler = auth_handler or AuthHandler(config=self.config.get("auth", {}))
        self.scope_validator = scope_validator
        self.check_interval = int(self.config.get("session_refresh_check_interval", 25))
        self.refresh_config = self.config.get("refresh") or {}
        self.cooldown = float(self.refresh_config.get("cooldown_seconds", 30))
        self.max_failures = int(self.refresh_config.get("max_failures", 3))
        self.max_refreshes = int(self.refresh_config.get("max_refreshes", 20))
        self.live: Optional[LiveAuthSession] = None
        self._clock = clock
        self._endpoints_since_check = 0
        self._last_attempt_at: Optional[float] = None
        self._consecutive_failures = 0
        self.refresh_count = 0
        self.failure_count = 0
        self.last_refresh_at: Optional[float] = None

    def attach(self, role: AuthRole) -> LiveAuthSession:
        self.live = LiveAuthSession(role)
        return self.live

    @property
    def gave_up(self) -> bool:
        return self._consecutive_failures >= self.max_failures or self.refresh_count >= self.max_refreshes

    def summary(self) -> Dict[str, Any]:
        """Counters only - never credentials."""
        return {
            "refreshed": self.refresh_count,
            "failed": self.failure_count,
            "gave_up": self.gave_up,
            "last_refresh_at": self.last_refresh_at,
        }

    def note_response_status(self, role: AuthRole, status_code: Optional[int]) -> None:
        """Record a 401 seen on a real authenticated request, so the next
        ensure_fresh() looks at the session. Other statuses (including 403)
        say nothing about expiry and are ignored."""
        if status_code != 401:
            return
        if role.metadata is None:
            role.metadata = {}
        role.metadata["session_probe_status"] = status_code

    async def ensure_fresh(self, role: Optional[AuthRole], force: bool = False) -> Optional[AuthRole]:
        """
        Check whether role looks stale and refresh it if so.

        Cheap to call often: the expiry check runs every check_interval calls,
        immediately after a 401 or when force=True, and network activity is
        limited to one attempt per cooldown. A 401 is consumed once: if the
        probe shows the session still works (an endpoint simply refused this
        role) nothing is refreshed.

        Returns the same role object (updated in place after a successful
        refresh). Never raises - a refresh failure must not abort the scan.
        """
        if role is None:
            return None
        if self.live is not None and self.live.saw_unauthorized:
            self.live.saw_unauthorized = False
            self.note_response_status(role, 401)

        unauthorized = bool(role.metadata) and role.metadata.get("session_probe_status") == 401
        self._endpoints_since_check += 1
        if not (force or unauthorized) and self._endpoints_since_check < self.check_interval:
            return role
        self._endpoints_since_check = 0

        try:
            if not self.auth_handler.needs_refresh(role):
                return role
            if not self.refresh_config:
                self.logger.debug("SessionMonitor: role looks stale but no refresh config was provided")
                return role
            if self.gave_up:
                if role.metadata:
                    role.metadata.pop("session_probe_status", None)
                return role
            now = self._clock()
            if self._last_attempt_at is not None and now - self._last_attempt_at < self.cooldown:
                return role  # a pending 401 stays recorded and is looked at after the cooldown
            self._last_attempt_at = now

            status = role.metadata.pop("session_probe_status", None) if role.metadata else None
            if status == 401 and not self.auth_handler.jwt_expired(role):
                alive = await self.auth_handler.probe_session(self.refresh_config, role, self.scope_validator)
                if alive is not False:
                    return role

            refreshed = await self.auth_handler.run_refresh_flow(self.refresh_config, role, self.scope_validator)
            if refreshed is None:
                self._consecutive_failures += 1
                self.failure_count += 1
                self.logger.warning(
                    f"SessionMonitor: refresh failed ({self._consecutive_failures}/{self.max_failures}), "
                    "continuing with the existing session"
                )
                return role

            previous_cookie_names = set(role.cookies)
            # In place: the orchestrator's HTTP configs and later scan phases
            # hold references to these same dicts.
            for target, source in ((role.headers, refreshed.headers), (role.cookies, refreshed.cookies)):
                target.clear()
                target.update(source)
            role.metadata = refreshed.metadata
            self._consecutive_failures = 0
            self.refresh_count += 1
            self.last_refresh_at = time.time()
            if self.live is not None:
                self.live.mark_refreshed(previous_cookie_names)
            self.logger.info(f"SessionMonitor: refreshed auth role '{role.name}' (refresh #{self.refresh_count})")
        except Exception as exc:  # noqa: BLE001
            self.logger.warning(f"SessionMonitor: refresh failed: {type(exc).__name__}")
        return role
