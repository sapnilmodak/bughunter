"""
Correlation ID middleware.

Adds a unique correlation ID to each request for tracing and debugging.
"""

import uuid
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)


class CorrelationIDMiddleware(BaseHTTPMiddleware):
    """
    Middleware to add correlation ID to requests and responses.
    
    The correlation ID is:
    - Generated if not present in request headers
    - Added to response headers as X-Correlation-ID
    - Stored in request state for use in handlers
    """
    
    async def dispatch(self, request: Request, call_next):
        """Process request and add correlation ID."""
        # Get correlation ID from request header or generate new one
        correlation_id = request.headers.get("X-Correlation-ID")
        if not correlation_id:
            correlation_id = str(uuid.uuid4())
        
        # Store in request state for use in handlers
        request.state.correlation_id = correlation_id
        
        # Process request
        response = await call_next(request)
        
        # Add correlation ID to response header
        response.headers["X-Correlation-ID"] = correlation_id
        
        return response


def get_correlation_id(request: Request) -> str:
    """
    Get correlation ID from request state.
    
    Args:
        request: FastAPI request object
        
    Returns:
        Correlation ID string
    """
    return getattr(request.state, "correlation_id", "unknown")

