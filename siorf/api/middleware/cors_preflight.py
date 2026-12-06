"""
CORS Preflight Middleware

Handles OPTIONS preflight requests before FastAPI routing rejects them.
This ensures CORS preflight requests are always handled correctly.
"""

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response
import os

from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)


class CORSPreflightMiddleware(BaseHTTPMiddleware):
    """
    Middleware to handle OPTIONS preflight requests.
    
    This middleware intercepts OPTIONS requests BEFORE they reach routing
    and returns 200 OK with basic CORS headers, allowing CORS middleware
    to add the full set of headers.
    """
    
    def __init__(self, app):
        super().__init__(app)
        # Get allowed origins for this middleware
        self.allowed_origins = self._get_allowed_origins()
    
    def _get_allowed_origins(self):
        """Get allowed origins from environment or use defaults."""
        cors_origins_str = os.getenv("CORS_ORIGINS", "")
        environment = os.getenv("ENVIRONMENT", "development")
        is_production = environment == "production"
        
        if cors_origins_str:
            origins = [origin.strip() for origin in cors_origins_str.split(",") if origin.strip()]
            if not is_production:
                # Add localhost origins in development
                localhost_origins = [
                    "http://localhost:3000",
                    "http://localhost:3001",
                    "http://127.0.0.1:3000",
                    "http://127.0.0.1:3001"
                ]
                for origin in localhost_origins:
                    if origin not in origins:
                        origins.append(origin)
            return origins
        elif not is_production:
            return [
                "http://localhost:3000",
                "http://localhost:3001",
                "http://127.0.0.1:3000",
                "http://127.0.0.1:3001"
            ]
        return []
    
    async def dispatch(self, request: Request, call_next):
        """Process request and handle OPTIONS preflight."""
        # Intercept OPTIONS preflight requests BEFORE routing
        if request.method == "OPTIONS":
            origin = request.headers.get("Origin", "")
            path = request.url.path
            logger.info(f"CORSPreflightMiddleware: Intercepting OPTIONS request for {path} from {origin}")
            
            # Create response with CORS headers
            response = Response(status_code=200)
            
            # Add CORS headers manually
            if origin:
                if origin in self.allowed_origins:
                    response.headers["Access-Control-Allow-Origin"] = origin
                elif self.allowed_origins:
                    response.headers["Access-Control-Allow-Origin"] = self.allowed_origins[0]
                    logger.warning(f"Origin {origin} not in allowed list, using {self.allowed_origins[0]}")
                else:
                    response.headers["Access-Control-Allow-Origin"] = origin
            elif self.allowed_origins:
                response.headers["Access-Control-Allow-Origin"] = self.allowed_origins[0]
            else:
                response.headers["Access-Control-Allow-Origin"] = "*"
            
            response.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE, PATCH, OPTIONS, HEAD"
            response.headers["Access-Control-Allow-Headers"] = "Authorization, Content-Type, Accept, Origin, X-Requested-With, X-Correlation-ID, X-Workspace-Id, Access-Control-Request-Method, Access-Control-Request-Headers"
            response.headers["Access-Control-Allow-Credentials"] = "true"
            response.headers["Access-Control-Max-Age"] = "3600"
            
            requested_method = request.headers.get("Access-Control-Request-Method", "")
            if requested_method:
                response.headers["Access-Control-Allow-Methods"] = requested_method
            
            logger.info(f"CORSPreflightMiddleware: Returning 200 OK with CORS headers for {path}")
            return response
        
        # For all other requests, proceed normally
        return await call_next(request)

