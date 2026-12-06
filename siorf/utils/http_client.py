"""
HTTP Client - Async HTTP client (aiohttp-based)

Provides true async HTTP requests with session management, retry logic,
and graceful error handling. Zero hardcoded timeouts.
"""

import asyncio
import ipaddress
import os
import socket
import time
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Optional, Dict, Any, Tuple, List
from urllib.parse import urlparse, urljoin
from urllib.parse import urlunparse
from dataclasses import dataclass

try:
    import aiohttp
    import aiohttp.abc
    import aiohttp.resolver
    from aiohttp import ClientSession, ClientTimeout, CookieJar
    from yarl import URL
    AIOHTTP_AVAILABLE = True
except ImportError:
    AIOHTTP_AVAILABLE = False
    aiohttp = None
    URL = None

from siorf.utils.logger import Logger
from siorf.utils.helpers import Helpers


# Set while a restricted scan profile (passive / active-safe) is sending test
# traffic: HTTPClient then refuses state-changing methods, whichever engine or
# template asked. Context-local, so concurrent scans do not affect each other.
_READ_ONLY: ContextVar[bool] = ContextVar("siorf_read_only_http", default=False)


class ReadOnlyViolation(PermissionError):
    """A state-changing request was attempted under a read-only scan profile."""


@contextmanager
def read_only_http(enabled: bool = True):
    """Apply (or, with False, temporarily lift) the read-only rule in this context."""
    token = _READ_ONLY.set(enabled)
    try:
        yield
    finally:
        _READ_ONLY.reset(token)


@dataclass
class HTTPResponse:
    """Represents an HTTP response"""
    status_code: int
    headers: Dict[str, str]
    body: bytes
    url: str
    elapsed_time: float
    first_https_redirect: Optional[Tuple[str, int]] = None


# ── Redirect guard ───────────────────────────────────────────────────────────
# Scans may deliberately name private targets, so those stay reachable. A server
# we contact must not, however, steer us to link-local or cloud metadata
# addresses with a redirect. Every hop is checked.
_METADATA_ADDRESSES = frozenset(
    ipaddress.ip_address(a) for a in ("100.100.100.200", "168.63.129.16", "fd00:ec2::254")
)
# True while the current request is following a redirect that must not reach such an address.
_GUARD_REDIRECT: ContextVar[bool] = ContextVar("siorf_guard_redirect", default=False)


def is_metadata_address(address: str) -> bool:
    """Link-local (169.254/16, fe80::/10) or a known cloud metadata address."""
    try:
        ip = ipaddress.ip_address(address.split("%")[0])
    except ValueError:
        return False
    if ip.version == 6:
        ip = ip.ipv4_mapped or ip.sixtofour or ip
    return ip.is_link_local or ip in _METADATA_ADDRESSES


class _RedirectBlocked(Exception):
    """Carries the redirect response that was not followed."""

    def __init__(self, response: HTTPResponse):
        super().__init__("redirect to a link-local or cloud metadata address blocked")
        self.response = response


async def _check_redirect(session, context, params) -> None:
    """aiohttp trace hook, called before each redirect is followed."""
    location = params.response.headers.get("Location") or params.response.headers.get("URI")
    if not location:
        return
    try:
        target = urlparse(urljoin(str(params.response.url), location))
        host = target.hostname
        if not host:
            return
        infos = await asyncio.get_running_loop().getaddrinfo(host, None)
    except (ValueError, OSError):
        return  # unusable or unresolvable: the request itself will fail
    # An address the caller literally asked for may redirect to itself.
    origin = urlparse(str((context.trace_request_ctx or {}).get("origin", ""))).hostname
    if host == origin and _is_ip_literal(host):
        return
    if any(is_metadata_address(info[4][0]) for info in infos):
        body = await params.response.content.read(65536)
        raise _RedirectBlocked(HTTPResponse(
            status_code=params.response.status, headers=dict(params.response.headers), body=body,
            url=str(params.response.url), elapsed_time=0.0,
        ))
    _GUARD_REDIRECT.set(True)


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


if AIOHTTP_AVAILABLE:
    class _RedirectGuardResolver(aiohttp.abc.AbstractResolver):
        """Re-checks the address aiohttp actually connects to after a redirect (DNS rebinding)."""

        def __init__(self):
            self._inner = aiohttp.resolver.DefaultResolver()

        async def resolve(self, host, port=0, family=socket.AF_INET):
            results = await self._inner.resolve(host, port, family)
            if _GUARD_REDIRECT.get() and any(is_metadata_address(r["host"]) for r in results):
                raise OSError(f"redirect to {host} blocked: it resolves to a link-local or metadata address")
            return results

        async def close(self):
            await self._inner.close()



class HTTPClient:
    """
    Async HTTP client for SIORF (aiohttp-based).
    
    Provides true async-first design, session support, intelligent retries,
    connection pooling, and zero hardcoded timeouts.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize HTTP client.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        if not AIOHTTP_AVAILABLE:
            raise ImportError("aiohttp is required. Install with: pip install aiohttp")
        
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        
        # aiohttp session (lazy initialization)
        self._session: Optional[ClientSession] = None
        self._session_lock = asyncio.Lock()
        
        # Session cookies (per session_id)
        self.cookies: Dict[str, Dict[str, str]] = {}
        
        # Default headers
        # HackerOne mode: Use Trinetra-Bounty-Engine User-Agent
        hackerone_mode = self.config.get("hackerone_enabled", False)
        if hackerone_mode:
            user_agent = "Trinetra-Bounty-Engine"
        else:
            user_agent = self.config.get("user_agent", "SIORF/1.0")
        
        self.default_headers = {
            "User-Agent": user_agent,
            "Accept": "*/*",
            "Accept-Language": "en-US,en;q=0.9"
        }

        # Pre-authenticated scanning: config-seeded auth headers/cookies
        # (e.g. from AuthHandler.run_login_flow's AuthRole) are merged into
        # default_headers so every request this instance makes is already
        # authenticated - this works across the many independently
        # constructed HTTPClient instances in discovery/attack (crawler,
        # js analyzer, api inferencer, every attack engine) without needing
        # a shared session_id-keyed cookie jar, since each module reads its
        # own config["http"] at construction time and orchestrator seeds
        # the same auth_headers/auth_cookies into every module's config.
        auth_headers = self.config.get("auth_headers") or {}
        if auth_headers:
            self.default_headers.update(auth_headers)
        auth_cookies = self.config.get("auth_cookies") or {}
        if auth_cookies:
            existing_cookie_header = self.default_headers.get("Cookie", "")
            cookie_pairs = [f"{k}={v}" for k, v in auth_cookies.items()]
            if existing_cookie_header:
                cookie_pairs.insert(0, existing_cookie_header)
            self.default_headers["Cookie"] = "; ".join(cookie_pairs)

        # Optional shared scan session (siorf/discovery/session_monitor.py
        # LiveAuthSession): supplies credentials refreshed after this client
        # was constructed, and is told about 401 responses.
        self.auth_session = self.config.get("auth_session")
        self._auth_generation = 0

        # HackerOne integration
        self.hackerone_integration = None
        if hackerone_mode:
            from siorf.integrations.hackerone import HackerOneIntegration
            username = self.config.get("hackerone_username", "")
            if username:
                self.hackerone_integration = HackerOneIntegration(username, self.config.get("hackerone_config", {}))
                # Add HackerOne headers to default headers (X-HackerOne-Research)
                self.default_headers = self.hackerone_integration.add_headers(self.default_headers)
        
        # Timeout configuration (adaptive)
        self.timeout = self.config.get("timeout", "adaptive")
        self.max_retries = self.config.get("max_retries", "adaptive")
        self.retry_delay = self.config.get("retry_delay", "adaptive")
        
        # Connection pool configuration (adaptive)
        self.connector_limit = self.config.get("connector_limit", "adaptive")
        self.connector_limit_per_host = self.config.get("connector_limit_per_host", "adaptive")
        
        # Proxy configuration
        self.proxy = self.config.get("proxy")
        self.proxy_rotation = self.config.get("proxy_rotation", [])
        self.proxy_index = 0

    def _normalize_url_for_runtime(self, url: str) -> str:
        """
        Rewrite localhost targets when the scanner runs inside Docker.

        This allows UI-entered local targets such as http://localhost:3000 to
        resolve to the host machine from inside the API container.
        """
        parsed = urlparse(url)
        hostname = parsed.hostname
        if hostname not in {"localhost", "127.0.0.1"}:
            return url

        docker_localhost_host = os.getenv("SCAN_LOCALHOST_HOST", "").strip()
        running_in_docker = os.path.exists("/.dockerenv")

        if not docker_localhost_host and running_in_docker:
            docker_localhost_host = "host.docker.internal"

        if not docker_localhost_host:
            return url

        netloc = docker_localhost_host
        if parsed.port:
            netloc = f"{docker_localhost_host}:{parsed.port}"

        return urlunparse(
            (
                parsed.scheme,
                netloc,
                parsed.path,
                parsed.params,
                parsed.query,
                parsed.fragment,
            )
        )
    
    async def get(
        self,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        allow_redirects: bool = True,
        session_id: Optional[str] = None
    ) -> HTTPResponse:
        """
        Async GET request.
        
        Args:
            url: Target URL
            headers: Optional headers
            allow_redirects: Follow redirects
            session_id: Optional session identifier
            
        Returns:
            HTTPResponse instance
        """
        return await self._request("GET", url, headers=headers, allow_redirects=allow_redirects, session_id=session_id)
    
    async def post(
        self,
        url: str,
        data: Optional[Dict[str, Any]] = None,
        json: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
        allow_redirects: bool = True,
        session_id: Optional[str] = None
    ) -> HTTPResponse:
        """
        Async POST request.
        
        Args:
            url: Target URL
            data: Form data
            json: JSON data
            headers: Optional headers
            allow_redirects: Follow redirects
            session_id: Optional session identifier
            
        Returns:
            HTTPResponse instance
        """
        return await self._request("POST", url, data=data, json=json, headers=headers, allow_redirects=allow_redirects, session_id=session_id)
    
    async def put(
        self,
        url: str,
        data: Optional[Dict[str, Any]] = None,
        json: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
        allow_redirects: bool = True,
        session_id: Optional[str] = None
    ) -> HTTPResponse:
        """
        Async PUT request.
        
        Args:
            url: Target URL
            data: Form data
            json: JSON data
            headers: Optional headers
            allow_redirects: Follow redirects
            session_id: Optional session identifier
            
        Returns:
            HTTPResponse instance
        """
        return await self._request("PUT", url, data=data, json=json, headers=headers, allow_redirects=allow_redirects, session_id=session_id)
    
    async def patch(
        self,
        url: str,
        data: Optional[Dict[str, Any]] = None,
        json: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
        allow_redirects: bool = True,
        session_id: Optional[str] = None
    ) -> HTTPResponse:
        """
        Async PATCH request.
        
        Args:
            url: Target URL
            data: Form data
            json: JSON data
            headers: Optional headers
            allow_redirects: Follow redirects
            session_id: Optional session identifier
            
        Returns:
            HTTPResponse instance
        """
        return await self._request("PATCH", url, data=data, json=json, headers=headers, allow_redirects=allow_redirects, session_id=session_id)
    
    async def delete(
        self,
        url: str,
        data: Optional[Dict[str, Any]] = None,
        json: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
        allow_redirects: bool = True,
        session_id: Optional[str] = None
    ) -> HTTPResponse:
        """
        Async DELETE request.
        
        Args:
            url: Target URL
            data: Optional body data
            json: Optional JSON data
            headers: Optional headers
            allow_redirects: Follow redirects
            session_id: Optional session identifier
            
        Returns:
            HTTPResponse instance
        """
        return await self._request("DELETE", url, data=data, json=json, headers=headers, allow_redirects=allow_redirects, session_id=session_id)
    
    def ws_connect(self, url: str, headers: Optional[Dict[str, str]] = None, **kwargs):
        """
        Open a WebSocket connection, reusing the same lazily-created
        aiohttp ClientSession (and its connection pool/timeout config) as
        every other request this client makes. Returns an async context
        manager - use as `async with http_client.ws_connect(url) as ws:`.

        aiohttp.ClientSession.ws_connect is itself an async context manager
        factory (it doesn't need to be awaited before entering `async with`),
        so this wraps it in a thin async generator to defer session creation
        until the caller actually enters the `async with` block, matching
        this client's lazy-session pattern used everywhere else.
        """
        return _WSConnectContext(self, url, headers, kwargs)

    async def warm_session(self) -> None:
        """
        Public wrapper to force session/connection-pool creation ahead of
        time, for callers that need several requests to start as close to
        simultaneously as possible (e.g. race-condition testing) and don't
        want the one-time session-creation cost to skew whichever request
        happens to be scheduled first.
        """
        await self._get_session()

    async def _get_session(self) -> ClientSession:
        """
        Get or create aiohttp session (lazy initialization).

        Returns:
            ClientSession instance
        """
        if self._session is None or self._session.closed:
            async with self._session_lock:
                if self._session is None or self._session.closed:
                    # Get timeout (adaptive)
                    timeout_value = self._get_timeout()
                    timeout = ClientTimeout(total=timeout_value, connect=timeout_value / 2)
                    
                    # Get connector limits (adaptive)
                    limit = self._get_connector_limit()
                    limit_per_host = self._get_connector_limit_per_host()
                    
                    # Create connector with limits
                    connector = aiohttp.TCPConnector(
                        limit=limit,
                        limit_per_host=limit_per_host,
                        resolver=_RedirectGuardResolver()
                    )
                    redirect_guard = aiohttp.TraceConfig()
                    redirect_guard.on_request_redirect.append(_check_redirect)

                    # Create session (proxy is passed per-request, not to session)
                    self._session = ClientSession(
                        timeout=timeout,
                        connector=connector,
                        headers=self.default_headers,
                        cookie_jar=CookieJar(),
                        trace_configs=[redirect_guard]
                    )
        
        return self._session
    
    async def _request(
        self,
        method: str,
        url: str,
        data: Optional[Dict[str, Any]] = None,
        json: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
        allow_redirects: bool = True,
        session_id: Optional[str] = None
    ) -> HTTPResponse:
        """
        Internal request method with retry logic (aiohttp-based).
        
        Args:
            method: HTTP method
            url: Target URL
            data: Form data
            json: JSON data
            headers: Optional headers
            allow_redirects: Follow redirects
            session_id: Optional session identifier
            
        Returns:
            HTTPResponse instance
        """
        if _READ_ONLY.get() and method.upper() not in {"GET", "HEAD", "OPTIONS"}:
            raise ReadOnlyViolation(f"{method.upper()} {url} blocked: this scan profile allows read-only requests")

        # Normalize localhost-style targets for containerized runtime
        url = self._normalize_url_for_runtime(url)

        # Get session
        session = await self._get_session()

        # Merge headers (caller headers win over refreshed session headers)
        request_headers = {**self.default_headers}
        if self.auth_session is not None:
            self.auth_session.prepare(self, session, request_headers)
        if headers:
            request_headers.update(headers)

        # Add cookies if session provided
        if session_id and session_id in self.cookies:
            cookie_url = URL(url) if URL else url
            for key, value in self.cookies[session_id].items():
                session.cookie_jar.update_cookies({key: value}, response_url=cookie_url)
        
        # Retry logic
        max_retries = self._get_max_retries()
        last_exception = None
        base_delay = self.config.get("base_delay", 0.0)
        jitter = self.config.get("jitter", 0.1)
        
        for attempt in range(max_retries + 1):
            try:
                if base_delay:
                    await asyncio.sleep(base_delay + (jitter * (attempt + 1)))
                start_time = time.time()
                
                # Get proxy URL (supports rotation)
                proxy_url = self._get_proxy()
                
                # Prepare request kwargs
                kwargs = {
                    "method": method,
                    "url": url,
                    "headers": request_headers,
                    "allow_redirects": allow_redirects,
                    "trace_request_ctx": {"origin": url},
                }
                _GUARD_REDIRECT.set(False)
                
                # Add proxy if configured
                if proxy_url:
                    kwargs["proxy"] = proxy_url
                
                # Add data or json
                if data:
                    kwargs["data"] = data
                elif json:
                    kwargs["json"] = json
                
                # Execute request with aiohttp
                async with session.request(**kwargs) as response:
                    body = await response.read()
                    elapsed = time.time() - start_time
                    
                    # Parse headers. response.headers is a CIMultiDictProxy -
                    # dict(...) silently keeps only the first value for any
                    # header repeated multiple times, which is exactly how a
                    # server sets more than one cookie (multiple separate
                    # Set-Cookie: lines, e.g. a session cookie + a CSRF
                    # cookie in one login response). Every Set-Cookie value
                    # is preserved here, newline-joined, so callers that need
                    # all of them (AuthHandler._parse_set_cookie) can recover
                    # each individual cookie rather than losing all but one.
                    response_headers = dict(response.headers)
                    set_cookie_values = response.headers.getall("Set-Cookie", [])
                    if len(set_cookie_values) > 1:
                        response_headers["Set-Cookie"] = "\n".join(set_cookie_values)

                    # Handle cookies
                    if session_id:
                        self._update_cookies_from_jar(session_id, session.cookie_jar, url)

                    if self.auth_session is not None:
                        self.auth_session.observe(response.status, headers)

                    first_https_redirect = None
                    if history := getattr(response, "history", ()):
                        first_response = history[0]
                        try:
                            location = urlparse(first_response.headers.get("Location", ""))
                            if first_response.url.scheme == "http" and location.scheme == "https" and location.hostname:
                                first_https_redirect = (str(first_response.url), first_response.status)
                        except ValueError:
                            pass

                    return HTTPResponse(
                        status_code=response.status,
                        headers=response_headers,
                        body=body,
                        url=str(response.url),
                        elapsed_time=elapsed,
                        first_https_redirect=first_https_redirect,
                    )

            except _RedirectBlocked as blocked:
                self.logger.warning(f"{method} {url}: {blocked}")
                return blocked.response  # the 3xx itself, so scanners still see the Location

            except Exception as e:
                last_exception = e
                if attempt < max_retries:
                    delay = self._get_retry_delay(attempt)
                    self.logger.warning(f"Request failed (attempt {attempt + 1}/{max_retries + 1}): {e}, retrying in {delay}s")
                    await asyncio.sleep(delay)
                else:
                    self.logger.error(f"Request failed after {max_retries + 1} attempts: {e}")
                    raise
        
        raise last_exception or Exception("Request failed")
    
    async def close(self) -> None:
        """Close HTTP client session."""
        if self._session and not self._session.closed:
            await self._session.close()
            self._session = None
    
    async def __aenter__(self):
        """Async context manager entry."""
        return self
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Async context manager exit."""
        await self.close()
    
    def _get_timeout(self) -> float:
        """Get timeout value (adaptive)."""
        from siorf.config import get_config
        config = get_config()
        default_timeout = config.get("timeouts.http_client", 30.0)
        
        if self.timeout == "adaptive":
            # Adaptive: base timeout on system
            return default_timeout
        elif isinstance(self.timeout, (int, float)):
            return float(self.timeout)
        else:
            return default_timeout
    
    def _get_max_retries(self) -> int:
        """Get max retries (adaptive)."""
        if self.max_retries == "adaptive":
            # Adaptive: default 3 retries
            return 3
        elif isinstance(self.max_retries, int):
            return self.max_retries
        else:
            return 3
    
    def _get_retry_delay(self, attempt: int) -> float:
        """Get retry delay (adaptive exponential backoff)."""
        if self.retry_delay == "adaptive":
            # Exponential backoff: 2^attempt seconds, cap at 10s
            return min(2 ** attempt, 10.0)
        elif isinstance(self.retry_delay, (int, float)):
            return float(self.retry_delay)
        else:
            return 1.0
    
    def _get_connector_limit(self) -> int:
        """Get connector limit (adaptive)."""
        if self.connector_limit == "adaptive":
            # Adaptive: 100 connections by default
            return 100
        elif isinstance(self.connector_limit, int):
            return self.connector_limit
        else:
            return 100
    
    def _get_connector_limit_per_host(self) -> int:
        """Get connector limit per host (adaptive)."""
        if self.connector_limit_per_host == "adaptive":
            # Adaptive: 30 connections per host by default
            return 30
        elif isinstance(self.connector_limit_per_host, int):
            return self.connector_limit_per_host
        else:
            return 30
    
    def _update_cookies_from_jar(self, session_id: str, cookie_jar: CookieJar, url: str) -> None:
        """Update cookies from aiohttp cookie jar."""
        if session_id not in self.cookies:
            self.cookies[session_id] = {}
        
        # Extract cookies from jar
        # aiohttp CookieJar contains Morsel objects which have 'key' and 'value' attributes
        # but may not have 'domain' attribute accessible directly
        try:
            parsed_url = urlparse(url)
            url_domain = parsed_url.netloc
            
            for cookie in cookie_jar:
                try:
                    # Try to get key and value - Morsel objects have these
                    cookie_key = getattr(cookie, 'key', None)
                    cookie_value = getattr(cookie, 'value', None)
                    
                    # If key/value not available, try alternative attributes
                    if not cookie_key:
                        cookie_key = getattr(cookie, 'name', None)
                    if not cookie_value and hasattr(cookie, 'value'):
                        cookie_value = cookie.value
                    
                    # If still not available, try string parsing as last resort
                    if not cookie_key or not cookie_value:
                        cookie_str = str(cookie)
                        if '=' in cookie_str:
                            parts = cookie_str.split('=', 1)
                            if len(parts) == 2:
                                cookie_key = parts[0].strip()
                                cookie_value = parts[1].split(';')[0].strip()  # Remove attributes after semicolon
                    
                    if cookie_key and cookie_value:
                        self.cookies[session_id][str(cookie_key)] = str(cookie_value)
                except (AttributeError, IndexError, ValueError) as e:
                    # Skip cookies that can't be parsed
                    self.logger.debug(f"Could not extract cookie: {e}")
                    continue
        except Exception as e:
            # Log but don't fail - cookie extraction is not critical
            self.logger.debug(f"Cookie extraction warning: {e}")
    
    def set_cookies(self, session_id: str, cookies: Dict[str, str]) -> None:
        """Set cookies for a session."""
        if session_id not in self.cookies:
            self.cookies[session_id] = {}
        self.cookies[session_id].update(cookies)
    
    def get_cookies(self, session_id: str) -> Dict[str, str]:
        """Get cookies for a session."""
        return self.cookies.get(session_id, {}).copy()
    
    def _get_proxy(self) -> Optional[str]:
        """
        Get proxy URL (with rotation support).
        
        Returns:
            Proxy URL or None
        """
        if self.proxy_rotation:
            # Rotate proxies
            proxy = self.proxy_rotation[self.proxy_index % len(self.proxy_rotation)]
            self.proxy_index += 1
            return proxy
        elif self.proxy:
            return self.proxy
        else:
            return None
    
    def set_proxy(self, proxy_url: Optional[str]) -> None:
        """
        Set proxy URL.
        
        Args:
            proxy_url: Proxy URL (http://, https://, socks5://)
        """
        self.proxy = proxy_url
        # Close existing session to apply new proxy
        if self._session and not self._session.closed:
            asyncio.create_task(self.close())
    
    def set_proxy_rotation(self, proxies: List[str]) -> None:
        """
        Set proxy rotation list.
        
        Args:
            proxies: List of proxy URLs
        """
        self.proxy_rotation = proxies
        self.proxy_index = 0
        # Close existing session to apply new proxies
        if self._session and not self._session.closed:
            asyncio.create_task(self.close())
    
    def get_proxy(self) -> Optional[str]:
        """
        Get current proxy.

        Returns:
            Current proxy URL or None
        """
        return self._get_proxy()


class _WSConnectContext:
    """
    Async context manager returned by HTTPClient.ws_connect(). Defers
    aiohttp session creation (via the owning HTTPClient's own lazy
    _get_session()) until __aenter__, so ws_connect() itself can be called
    synchronously and used directly in an `async with` statement.
    """

    def __init__(self, client: "HTTPClient", url: str, headers: Optional[Dict[str, str]], kwargs: Dict[str, Any]):
        self._client = client
        self._url = url
        self._headers = headers
        self._kwargs = kwargs
        self._ws_cm = None

    async def __aenter__(self):
        session = await self._client._get_session()
        merged_headers = {**self._client.default_headers}
        if self._client.auth_session is not None:
            self._client.auth_session.prepare(self._client, session, merged_headers)
        merged_headers.update(self._headers or {})
        self._ws_cm = session.ws_connect(self._url, headers=merged_headers, **self._kwargs)
        return await self._ws_cm.__aenter__()

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        if self._ws_cm is not None:
            return await self._ws_cm.__aexit__(exc_type, exc_val, exc_tb)
        return False
