"""
Request timeout middleware.

Enforces maximum request duration to prevent long-running requests
from blocking the server.
"""

import asyncio
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from fastapi import status
import os

from siorf.utils.logger import Logger
from siorf.config import get_config

logger = Logger.get_logger(__name__)


class TimeoutMiddleware(BaseHTTPMiddleware):
    """
    Middleware to enforce request timeouts.
    
    Prevents long-running requests from blocking the server
    by cancelling requests that exceed the timeout.
    """
    
    # Upload / long-running analysis endpoints that must NOT be killed by the
    # global request timeout: a multi-GB code-audit zip (or a deep scan) can
    # legitimately take far longer than a normal API call just to be received
    # and queued. The global timeout still guards every other endpoint.
    # Matched as path prefixes; extendable via SIORF_REQUEST_TIMEOUT_EXEMPT_PREFIXES
    # (comma-separated). Trailing slashes are used where a bare prefix would
    # collide with a sibling route (e.g. "/sca/" must not match "/scans").
    DEFAULT_EXEMPT_PREFIXES = (
        "/api/v1/code-audit/analyze",
        "/api/v1/code-audit/import-workbook",
        "/api/v1/code-audit/analyze-git",
        "/api/v1/binary-analysis/",
        "/api/v1/sca/",
        "/api/v1/cspm/",
        "/api/v1/mobile/",
        "/api/v1/container/",
        "/api/v1/repo-review/",
        "/api/v1/saas-intake-discovery/",
        "/api/v1/sast",
        "/api/v1/secrets",
        "/api/v1/cspm",
        "/api/v1/ssdlc/",
        # Anaveshak Sakha runs a local CPU LLM; replies (and streamed token
        # responses) legitimately take far longer than 30s and must stream
        # through without the global cap buffering or cancelling them.
        "/api/v1/assistant/",
    )

    def __init__(self, app, timeout: float = None):
        """
        Initialize timeout middleware.

        Args:
            app: ASGI application
            timeout: Request timeout in seconds (default: 30s from env)
        """
        super().__init__(app)
        if timeout is not None:
            self.timeout = timeout
        else:
            config = get_config()
            self.timeout = config.get("timeouts.request", 30.0)

        extra = os.getenv("SIORF_REQUEST_TIMEOUT_EXEMPT_PREFIXES", "")
        extra_prefixes = tuple(p.strip() for p in extra.split(",") if p.strip())
        self.exempt_prefixes = self.DEFAULT_EXEMPT_PREFIXES + extra_prefixes

    def _is_exempt(self, path: str) -> bool:
        return any(path.startswith(prefix) for prefix in self.exempt_prefixes)

    async def dispatch(self, request: Request, call_next):
        """Process request with timeout."""
        # Long-running upload/analysis endpoints run without the global cap so
        # large inputs can be received and queued no matter how long it takes.
        if self._is_exempt(request.url.path):
            return await call_next(request)
        try:
            # Wrap request in timeout
            response = await asyncio.wait_for(
                call_next(request),
                timeout=self.timeout
            )
            return response
        except asyncio.TimeoutError:
            logger.warning(
                f"Request timeout after {self.timeout}s: {request.method} {request.url.path}"
            )
            return JSONResponse(
                status_code=status.HTTP_504_GATEWAY_TIMEOUT,
                content={
                    "error": "Request timeout",
                    "detail": f"Request exceeded maximum duration of {self.timeout} seconds"
                }
            )

