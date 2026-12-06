"""
Backward Compatibility Middleware

Handles old /api/* routes and forwards them to /api/v1/* endpoints.
"""

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Match
from fastapi.encoders import jsonable_encoder
from typing import Callable, Optional, Dict, Any
import os

from siorf.utils.logger import Logger
from siorf.config import get_config
from siorf.api.exceptions import ErrorCode, create_error_response
from siorf.api.auth.rbac import Permission, check_permission
from siorf.api.middleware.correlation import get_correlation_id

logger = Logger.get_logger(__name__)


class BackwardCompatMiddleware(BaseHTTPMiddleware):
    """Middleware to handle backward compatibility for old API routes."""
    
    async def _get_current_user_or_none(self, request: Request) -> Optional[Dict[str, Any]]:
        """Get current user or None if not authenticated. Used for backward compat routes."""
        try:
            from siorf.api.auth.dependencies import get_current_user_dependency
            from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
            
            # Try to get credentials
            credentials = None
            token = request.cookies.get("access_token")
            auth_header = request.headers.get("Authorization", "")
            if auth_header.startswith("Bearer "):
                token = auth_header[7:]
            
            if token:
                security = HTTPBearer(auto_error=False)
                credentials = await security(request)
            
            if credentials or token:
                try:
                    return await get_current_user_dependency(request, credentials)
                except Exception:
                    pass
            
            # Check if anonymous access is allowed
            config = get_config()
            allow_anonymous = config.get("api.anonymous_access", False)
            dev_user_enabled = config.get("api.dev_user_enabled", False)
            environment = os.getenv("ENVIRONMENT", "development")
            is_production = environment == "production"
            
            # Only allow dev user in development mode and if explicitly enabled
            # In production, dev user is completely disabled
            if not is_production and allow_anonymous and dev_user_enabled:
                from siorf.api.auth.rbac import Role, get_permissions_for_role
                admin_permissions = [p.value for p in get_permissions_for_role(Role.ADMIN.value)]
                dev_user_id = config.get("api.dev_user_id")
                dev_username = config.get("api.dev_username")
                
                # Require env vars in development - fail if not set
                if not dev_user_id or not dev_username:
                    logger.warning(
                        "Dev user enabled but ANAVESHAK_DEV_USER_ID or ANAVESHAK_DEV_USERNAME not set. "
                        "Set these environment variables in development mode."
                    )
                    return None
                
                return {
                    "user_id": dev_user_id,
                    "username": dev_username,
                    "role": Role.ADMIN.value,
                    "permissions": admin_permissions
                }
            
            return None
        except Exception:
            return None
    
    async def dispatch(self, request: Request, call_next: Callable):
        """Process request and handle backward compatibility."""
        path = request.url.path
        
        # Check if this is a backward compatibility route
        is_backward_compat = (
            path in ["/api/status", "/api/stats"] or 
            (path.startswith("/api/scans") and not path.startswith("/api/v1/scans")) or
            (path.startswith("/api/findings") and not path.startswith("/api/v1/findings"))
        )
        
        if is_backward_compat:
            # Get current user or require authentication in production
            current_user = await self._get_current_user_or_none(request)
            if not current_user:
                correlation_id = get_correlation_id(request)
                return JSONResponse(
                    status_code=401,
                    content=create_error_response(
                        error_code=ErrorCode.AUTH_REQUIRED,
                        message="Authentication required",
                        correlation_id=correlation_id
                    ),
                    headers={"X-Correlation-ID": correlation_id}
                )

            # The status handlers are called directly below, so their route
            # dependencies do not run: apply the same permission here.
            if path in ("/api/status", "/api/stats") and not check_permission(
                current_user.get("permissions", []), Permission.SCANS_READ
            ):
                return JSONResponse(status_code=403, content={"detail": "Permission denied: scans:read required"})

            # Check if route exists by trying to match it
            route_matched = False
            try:
                for route in request.app.routes:
                    if hasattr(route, 'matches'):
                        match, _ = route.matches(request.scope)
                        if match == Match.FULL:
                            route_matched = True
                            break
            except Exception:
                pass
            
            # If no route matched, handle backward compatibility BEFORE calling next
            if not route_matched:
                try:
                    logger.debug(f"Handling backward compat route: {path}")
                    if path == "/api/status":
                        from siorf.api.routers.status import get_system_status
                        result = jsonable_encoder(await get_system_status(current_user=current_user))
                        return JSONResponse(status_code=200, content=result)
                    
                    elif path == "/api/stats":
                        from siorf.api.routers.status import get_statistics
                        result = jsonable_encoder(await get_statistics(current_user=current_user))
                        return JSONResponse(status_code=200, content=result)
                    
                    elif path.startswith("/api/scans"):
                        from siorf.api.routers.scans import list_scans
                        status = request.query_params.get("status")
                        limit = int(request.query_params.get("limit", 50))
                        offset = int(request.query_params.get("offset", 0))
                        result = await list_scans(
                            status=status, 
                            limit=limit, 
                            offset=offset, 
                            current_user=current_user
                        )
                        return JSONResponse(status_code=200, content=result)
                    
                    elif path.startswith("/api/findings"):
                        from siorf.api.routers.findings import get_all_findings
                        severity = request.query_params.get("severity")
                        vuln_type = request.query_params.get("vuln_type")
                        limit = int(request.query_params.get("limit", 50))
                        offset = int(request.query_params.get("offset", 0))
                        result = await get_all_findings(
                            severity=severity, 
                            type=vuln_type, 
                            limit=limit, 
                            offset=offset, 
                            current_user=current_user
                        )
                        return JSONResponse(status_code=200, content=result)
                except Exception as e:
                    logger.warning(f"Backward compat failed for {path}: {e}", exc_info=True)
                    # Fall through to normal processing
        
        # Process request normally
        response = await call_next(request)
        
        # Also check response status code as fallback
        if response.status_code == 404 and is_backward_compat:
            # Get current user or require authentication in production
            current_user = await self._get_current_user_or_none(request)
            if not current_user:
                correlation_id = get_correlation_id(request)
                return JSONResponse(
                    status_code=401,
                    content=create_error_response(
                        error_code=ErrorCode.AUTH_REQUIRED,
                        message="Authentication required",
                        correlation_id=correlation_id
                    ),
                    headers={"X-Correlation-ID": correlation_id}
                )
            
            try:
                logger.debug(f"Intercepting 404 for backward compat route: {path}")
                if path == "/api/status":
                    from siorf.api.routers.status import get_system_status
                    result = jsonable_encoder(await get_system_status(current_user=current_user))
                    return JSONResponse(status_code=200, content=result)
                
                elif path == "/api/stats":
                    from siorf.api.routers.status import get_statistics
                    result = jsonable_encoder(await get_statistics(current_user=current_user))
                    return JSONResponse(status_code=200, content=result)
                
                elif path.startswith("/api/scans"):
                    from siorf.api.routers.scans import list_scans
                    status = request.query_params.get("status")
                    limit = int(request.query_params.get("limit", 50))
                    offset = int(request.query_params.get("offset", 0))
                    result = await list_scans(
                        status=status, 
                        limit=limit, 
                        offset=offset, 
                        current_user=current_user
                    )
                    return JSONResponse(status_code=200, content=result)
                
                elif path.startswith("/api/findings"):
                    from siorf.api.routers.findings import get_all_findings
                    severity = request.query_params.get("severity")
                    vuln_type = request.query_params.get("vuln_type")
                    limit = int(request.query_params.get("limit", 50))
                    offset = int(request.query_params.get("offset", 0))
                    result = await get_all_findings(
                        severity=severity, 
                        type=vuln_type, 
                        limit=limit, 
                        offset=offset, 
                        current_user=current_user
                    )
                    return JSONResponse(status_code=200, content=result)
            except Exception as e:
                logger.warning(f"Backward compat failed for {path}: {e}", exc_info=True)
        
        return response

