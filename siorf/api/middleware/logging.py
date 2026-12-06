"""
Request logging middleware.

Logs all API requests with structured logging for monitoring and debugging.
"""

import time
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

from siorf.utils.logger import Logger
from .correlation import get_correlation_id

logger = Logger.get_logger(__name__)


class RequestLoggingMiddleware(BaseHTTPMiddleware):
    """
    Middleware to log all API requests.
    
    Logs:
    - Request method, path, status code
    - Response time
    - Correlation ID
    - User ID (if authenticated)
    - IP address
    """
    
    async def dispatch(self, request: Request, call_next):
        """Process request and log details."""
        start_time = time.time()
        
        # Get request details
        method = request.method
        path = request.url.path
        client_ip = request.client.host if request.client else "unknown"
        correlation_id = get_correlation_id(request)
        
        # Get user ID if authenticated. Populated by RateLimitMiddleware,
        # which runs before this middleware in the ASGI stack (registered
        # earlier via add_middleware => executes later/more-inner is
        # backwards — Starlette's stack is LIFO, so the middleware added
        # first here executes *after* ones added later; RateLimitMiddleware
        # is added after this one, so it wraps this one and its dispatch()
        # runs first, setting request.state.user_id before we get here).
        user_id = getattr(request.state, "user_id", None)
        
        # Process request
        try:
            response = await call_next(request)
            status_code = response.status_code
        except Exception as e:
            status_code = 500
            logger.error(f"Request failed: {e}", exc_info=True)
            raise
        finally:
            # Calculate response time
            response_time = time.time() - start_time
            
            # Log request
            log_data = {
                "method": method,
                "path": path,
                "status_code": status_code,
                "response_time_ms": round(response_time * 1000, 2),
                "correlation_id": correlation_id,
                "client_ip": client_ip,
            }
            
            if user_id:
                log_data["user_id"] = user_id
            
            # Log level based on status code
            if status_code >= 500:
                logger.error(f"Request: {method} {path} - {status_code}", extra=log_data)
            elif status_code >= 400:
                logger.warning(f"Request: {method} {path} - {status_code}", extra=log_data)
            else:
                logger.info(f"Request: {method} {path} - {status_code}", extra=log_data)
        
        return response

