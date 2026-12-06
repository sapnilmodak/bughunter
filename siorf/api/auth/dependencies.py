"""
FastAPI dependencies for authentication.

Provides dependencies that can be used in route handlers to require authentication
and authorization.
"""

import hashlib
import json
import os
import time
from typing import Optional, Dict, Any
from fastapi import Depends, HTTPException, status, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

from .jwt_handler import verify_token, get_current_user
from .rbac import get_permissions_for_role, Permission, Role, check_permission, check_role

security = HTTPBearer(auto_error=False)

# Check if we're in development mode
ENVIRONMENT = os.getenv("ENVIRONMENT", "development")
IS_DEVELOPMENT = ENVIRONMENT == "development"


async def _is_session_revoked(user_id: str, iat: Any) -> bool:
    """True if cg_user_revocations says tokens issued at/before `iat` for this user are void. A database failure propagates -> the caller answers 401 (fail closed)."""
    from siorf.api.dependencies import get_database          # lazy: avoids an import cycle with the API dependency module
    from siorf.campaigns.identity import is_revoked
    return await is_revoked(await get_database(), str(user_id), iat)


API_KEY_PREFIX = "siorf_"


def _api_key_path_allowed(path: str) -> bool:
    """API keys are for automation, so they work only under these path prefixes."""
    prefixes = os.getenv("SIORF_API_KEY_PATH_PREFIXES", "/api/v1/ssdlc").split(",")
    for prefix in (p.strip().rstrip("/") for p in prefixes):
        if prefix and (path == prefix or path.startswith(prefix + "/")):
            return True
    return False


async def _authenticate_api_key(token: str, path: str) -> Dict[str, Any]:
    """Resolve a ``siorf_`` API key. Every failure is closed.

    The key gets only the permissions that are both listed on it and still held by
    its owner's current role. The returned role is ``api_key`` so that role-based
    administrator bypasses never apply to a key.
    """
    from siorf.storage.shared_db import shared_database  # lazy: avoids an import cycle

    denied = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    if not _api_key_path_allowed(path):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="API keys are not accepted on this endpoint"
        )
    try:
        db = shared_database()
        row = await db.fetchone(
            "SELECT * FROM api_keys WHERE key_hash = ?", (hashlib.sha256(token.encode()).hexdigest(),)
        )
        if not row:
            raise denied
        record = dict(row)
        if record.get("expires_at") and time.time() > float(record["expires_at"]):
            raise denied
        user = await db.get_user(record["user_id"])
        if not user or not user.get("active", False):
            raise denied
        if await _is_session_revoked(record["user_id"], record.get("created_at")):
            raise denied
        granted = record.get("permissions") or []
        if isinstance(granted, str):
            granted = json.loads(granted)
        role_permissions = {p.value for p in get_permissions_for_role(user.get("role", "viewer"))}
        permissions = sorted(role_permissions.intersection(granted))
        if not permissions:
            raise denied
        await db.execute(
            "UPDATE api_keys SET last_used = ?, usage_count = usage_count + 1 WHERE key_id = ?",
            (time.time(), record["key_id"]),
        )
        return {
            "user_id": record["user_id"],
            "username": user.get("username"),
            "role": "api_key",
            "permissions": permissions,
            "api_key_id": record["key_id"],
        }
    except HTTPException:
        raise
    except Exception:
        raise denied


async def get_current_user_dependency(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security)
) -> Dict[str, Any]:
    """
    FastAPI dependency to get current authenticated user from JWT token.
    
    Supports both Authorization header and cookie-based authentication.
    In development mode, returns a default admin user if no token is provided.
    
    Args:
        request: FastAPI request object
        credentials: Optional HTTP Bearer credentials
        
    Returns:
        User information dictionary
        
    Raises:
        HTTPException: If authentication fails (in production)
    """
    token: Optional[str] = None
    
    # Try to get token from Authorization header
    if credentials:
        token = credentials.credentials
    else:
        # Try to get token from cookie
        token = request.cookies.get("access_token")
    
    # In development mode, return dev user if enabled and no token provided
    # In production, dev user is completely disabled
    if not token and IS_DEVELOPMENT:
        from siorf.config import get_config
        config = get_config()
        dev_user_enabled = config.get("api.dev_user_enabled", False)
        
        if dev_user_enabled:
            from .rbac import Role
            admin_permissions = [p.value for p in get_permissions_for_role(Role.ADMIN.value)]
            dev_user_id = config.get("api.dev_user_id")
            dev_username = config.get("api.dev_username")
            
            # Require env vars in development - fail if not set
            if not dev_user_id or not dev_username:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail=(
                        "Dev user enabled but ANAVESHAK_DEV_USER_ID or ANAVESHAK_DEV_USERNAME not set. "
                        "Set these environment variables in development mode."
                    ),
                    headers={"WWW-Authenticate": "Bearer"},
                )
            
            return {
                "user_id": dev_user_id,
                "username": dev_username,
                "role": Role.ADMIN.value,
                "permissions": admin_permissions
            }
    
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    if token.startswith(API_KEY_PREFIX):
        return await _authenticate_api_key(token, request.url.path)

    try:
        # Verify token and get user info
        payload = verify_token(token, token_type="access")
        user_id = payload.get("sub")
        username = payload.get("username")
        role = payload.get("role", "viewer")
        
        if not user_id:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid authentication credentials",
            )
        
        # Session revocation (Phase 4): an administrator can invalidate every access token a user already holds.
        if await _is_session_revoked(user_id, payload.get("iat")):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session has been revoked",
                headers={"WWW-Authenticate": "Bearer"},
            )

        # Get permissions for role
        permissions = [p.value for p in get_permissions_for_role(role)]

        return {
            "user_id": user_id,
            "username": username,
            "role": role,
            "permissions": permissions
        }
        
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate credentials",
        )


def require_permission(permission: Permission):
    """
    Dependency factory to require a specific permission.
    
    Args:
        permission: Required permission
        
    Returns:
        Dependency function
    """
    async def permission_checker(
        current_user: Dict[str, Any] = Depends(get_current_user_dependency)
    ) -> Dict[str, Any]:
        user_permissions = current_user.get("permissions", [])
        
        if not check_permission(user_permissions, permission):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Permission denied: {permission.value} required"
            )
        
        return current_user
    
    return permission_checker


def require_role(role: Role):
    """
    Dependency factory to require a specific role.
    
    Args:
        role: Required role
        
    Returns:
        Dependency function
    """
    async def role_checker(
        current_user: Dict[str, Any] = Depends(get_current_user_dependency)
    ) -> Dict[str, Any]:
        user_role = current_user.get("role", "viewer")
        
        if not check_role(user_role, role):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role {role.value} required"
            )

        return current_user

    return role_checker


def require_admin_or_ciso():
    """Dependency: allow ONLY the ADMIN and CISO roles.

    This is a governance gate, not a hierarchy gate. ``require_role`` is a
    linear ladder (VIEWER<AUDITOR/CISO<OPERATOR<ADMIN), so it cannot express
    "exactly admin or ciso" — an OPERATOR would pass an AUDITOR/CISO-level
    ``require_role`` yet must NOT reach an admin/CISO-only action. We therefore
    check the role set explicitly. A system-admin permission still passes.
    """

    async def checker(
        current_user: Dict[str, Any] = Depends(get_current_user_dependency)
    ) -> Dict[str, Any]:
        role = str(current_user.get("role", "viewer"))
        perms = [str(p) for p in (current_user.get("permissions", []) or [])]
        if (
            role in (Role.ADMIN.value, Role.CISO.value)
            or "system:admin" in perms
            or Permission.SYSTEM_ADMIN.value in perms
        ):
            return current_user
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This action is restricted to the ADMIN and CISO roles",
        )

    return checker

