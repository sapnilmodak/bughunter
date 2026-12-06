"""
API rate limiting middleware.

Limits request rate per user and per IP to prevent abuse.
Uses Redis for distributed rate limiting with fallback to in-memory.
"""

import ipaddress
import time
from typing import Dict, Tuple, Optional, Sequence
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from fastapi import status
import os

from siorf.utils.logger import Logger
from .rate_limit_redis import RedisRateLimiter

logger = Logger.get_logger(__name__)


DEFAULT_TRUSTED_PROXIES = (
    "127.0.0.1",
    "::1",
    "172.16.0.0/12",
)

DEFAULT_EXEMPT_PATHS = (
    "/api/v1/health",
    "/api/v1/ready",
    "/api/v1/metrics",
    "/api/v1/exploitdb",
    "/api/v1/poc",
    "/api/v1/authorized-targets",
    "/favicon.ico",
)


def _parse_csv(value: str, default: Sequence[str]) -> Tuple[str, ...]:
    """Parse comma-separated environment configuration."""
    if value is None:
        return tuple(default)
    parsed = tuple(item.strip() for item in value.split(",") if item.strip())
    return parsed or tuple(default)


def _parse_ip(value: str):
    """Return an IP address object from common header formats."""
    if not value:
        return None

    candidate = value.strip().strip('"')
    if not candidate or candidate.lower() == "unknown":
        return None

    if candidate.startswith("[") and "]" in candidate:
        candidate = candidate[1:candidate.index("]")]
    elif candidate.count(":") == 1 and "." in candidate:
        candidate = candidate.rsplit(":", 1)[0]

    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        return None


def _parse_networks(values: Sequence[str]):
    networks = []
    for value in values:
        try:
            networks.append(ipaddress.ip_network(value, strict=False))
        except ValueError:
            logger.warning(f"Ignoring invalid trusted proxy entry: {value}")
    return tuple(networks)


def _is_trusted_proxy(ip, trusted_networks) -> bool:
    return ip is not None and any(ip in network for network in trusted_networks)


def _client_ip_from_forwarded_for(
    forwarded_for: str,
    peer_ip: str,
    trusted_networks,
) -> Optional[str]:
    peer = _parse_ip(peer_ip)
    if not _is_trusted_proxy(peer, trusted_networks):
        return None

    forwarded_chain = [
        parsed
        for parsed in (_parse_ip(part) for part in forwarded_for.split(","))
        if parsed is not None
    ]
    if not forwarded_chain:
        return None

    # Walk from the nearest proxy back to the original client. The first
    # untrusted hop is the client for rate limiting; if every hop is trusted,
    # fall back to the left-most original address.
    for ip in reversed(forwarded_chain):
        if not _is_trusted_proxy(ip, trusted_networks):
            return str(ip)

    return str(forwarded_chain[0])


class RateLimitMiddleware(BaseHTTPMiddleware):
    """
    Rate limiting middleware for API endpoints.
    
    Supports:
    - Per-user rate limiting (if authenticated)
    - Per-IP rate limiting
    - Configurable limits via environment variables
    """
    
    def __init__(
        self,
        app,
        per_user_limit: int = None,
        per_ip_limit: int = None,
        trusted_proxies: Sequence[str] = None,
        exempt_paths: Sequence[str] = None,
    ):
        """
        Initialize rate limiter.
        
        Args:
            app: ASGI application
            per_user_limit: Requests per minute per user (default: 100)
            per_ip_limit: Requests per minute per IP (default: 200)
        """
        super().__init__(app)
        self.per_user_limit = per_user_limit or int(os.getenv("RATE_LIMIT_PER_USER", "100"))
        self.per_ip_limit = per_ip_limit or int(os.getenv("RATE_LIMIT_PER_IP", "200"))
        proxy_values = (
            tuple(trusted_proxies)
            if trusted_proxies is not None
            else _parse_csv(os.getenv("RATE_LIMIT_TRUSTED_PROXIES"), DEFAULT_TRUSTED_PROXIES)
        )
        path_values = (
            tuple(exempt_paths)
            if exempt_paths is not None
            else _parse_csv(os.getenv("RATE_LIMIT_EXEMPT_PATHS"), DEFAULT_EXEMPT_PATHS)
        )
        self.trusted_proxy_networks = _parse_networks(proxy_values)
        self.exempt_paths = path_values
        
        # Use Redis rate limiter (with fallback to in-memory)
        self.redis_limiter = RedisRateLimiter(
            per_user_limit=self.per_user_limit,
            per_ip_limit=self.per_ip_limit
        )
    
    def _get_client_ip(self, request: Request) -> Optional[str]:
        """Resolve the real client IP when the app is behind trusted proxies.

        Returns None when the peer is a trusted proxy/internal-network hop
        (e.g. the frontend container calling the API server-side) and no
        x-forwarded-for/x-real-ip header names an actual external client.
        Counting that hop's own address would bucket every user's
        server-rendered request under one shared IP, so there is no real
        "client IP" to rate-limit in that case - per-user limiting still
        applies for authenticated calls (dispatch() limits anonymous ones by
        peer address).
        """
        peer_ip = request.client.host if request.client else "unknown"

        forwarded_for = request.headers.get("x-forwarded-for", "")
        forwarded_ip = _client_ip_from_forwarded_for(
            forwarded_for,
            peer_ip,
            self.trusted_proxy_networks,
        )
        if forwarded_ip:
            return forwarded_ip

        peer = _parse_ip(peer_ip)
        if _is_trusted_proxy(peer, self.trusted_proxy_networks):
            real_ip = _parse_ip(request.headers.get("x-real-ip", ""))
            if real_ip:
                return str(real_ip)
            return None

        return peer_ip

    def _is_exempt_path(self, path: str) -> bool:
        return any(path == exempt or path.startswith(f"{exempt}/") for exempt in self.exempt_paths)

    @staticmethod
    def _resolve_user_id(request: Request) -> Optional[str]:
        """Best-effort user_id for per-user rate limiting.

        Middleware runs before FastAPI resolves route dependencies, so
        request.state.user_id is never set by the time dispatch() runs here
        — nothing populates it. Decode the bearer/cookie token directly with
        the same JWT verifier the real auth dependency uses. This must never
        raise or block the request: any failure (missing/expired/invalid
        token, no auth at all) just means this request falls back to
        per-IP-only limiting, exactly like today; actual auth enforcement
        still happens in the route's own auth dependency afterward.
        """
        token = None
        auth_header = request.headers.get("authorization", "")
        if auth_header.lower().startswith("bearer "):
            token = auth_header[7:].strip()
        if not token:
            token = request.cookies.get("access_token")
        if not token:
            return None

        try:
            from siorf.api.auth.jwt_handler import get_current_user

            user = get_current_user(token)
            return user.get("user_id")
        except Exception:
            return None

    async def dispatch(self, request: Request, call_next):
        """Process request and check rate limits."""
        # Skip rate limiting for OPTIONS preflight requests (CORS)
        if request.method == "OPTIONS" or self._is_exempt_path(request.url.path):
            return await call_next(request)
        
        # Cleanup old entries of the in-memory limiter (interval-gated; it is
        # also used while Redis is unreachable)
        self.redis_limiter._cleanup_old_entries()

        # Get client IP, respecting trusted reverse proxy headers. None means
        # this request's peer is an internal/trusted hop with no real client
        # IP to attribute (e.g. the frontend container's own server-side
        # calls to the API).
        client_ip = self._get_client_ip(request)
        # Skipping the IP limit is only safe when the per-user limit applies.
        # Anonymous requests are counted against the peer address instead.
        if client_ip is None and not self._resolve_user_id(request):
            client_ip = request.client.host if request.client else "unknown"

        if client_ip is not None:
            ip_allowed, ip_remaining = await self.redis_limiter.check_rate_limit(
                client_ip,
                self.per_ip_limit,
                key_prefix="ip"
            )

            if not ip_allowed:
                logger.warning(f"Rate limit exceeded for IP: {client_ip}")
                return JSONResponse(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    content={
                        "error": "Rate limit exceeded",
                        "detail": f"Too many requests from IP {client_ip}. Limit: {self.per_ip_limit} requests per minute."
                    },
                    headers={
                        "X-RateLimit-Limit": str(self.per_ip_limit),
                        "X-RateLimit-Remaining": "0",
                        "X-RateLimit-Reset": str(int(time.time()) + 60),
                        "Retry-After": "60"
                    }
                )
        else:
            ip_remaining = self.per_ip_limit

        # Check user rate limit if authenticated. request.state.user_id is
        # never set by anything upstream of this middleware (dependency
        # injection for the real auth check hasn't run yet at this point in
        # the ASGI pipeline), so resolve it here directly — best-effort,
        # never raises.
        user_id = self._resolve_user_id(request)
        if user_id:
            request.state.user_id = user_id
            user_allowed, user_remaining = await self.redis_limiter.check_rate_limit(
                user_id,
                self.per_user_limit,
                key_prefix="user"
            )
            
            if not user_allowed:
                logger.warning(f"Rate limit exceeded for user: {user_id}")
                return JSONResponse(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    content={
                        "error": "Rate limit exceeded",
                        "detail": f"Too many requests. Limit: {self.per_user_limit} requests per minute."
                    },
                    headers={
                        "X-RateLimit-Limit": str(self.per_user_limit),
                        "X-RateLimit-Remaining": "0",
                        "X-RateLimit-Reset": str(int(time.time()) + 60),
                        "Retry-After": "60"
                    }
                )
            
            # Add rate limit headers for user
            response = await call_next(request)
            response.headers["X-RateLimit-Limit"] = str(self.per_user_limit)
            response.headers["X-RateLimit-Remaining"] = str(user_remaining - 1)
            response.headers["X-RateLimit-Reset"] = str(int(time.time()) + 60)
            return response
        
        # Add rate limit headers for IP
        response = await call_next(request)
        response.headers["X-RateLimit-Limit"] = str(self.per_ip_limit)
        response.headers["X-RateLimit-Remaining"] = str(ip_remaining - 1)
        response.headers["X-RateLimit-Reset"] = str(int(time.time()) + 60)
        return response
