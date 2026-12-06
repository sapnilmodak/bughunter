"""
API Keys Router - API key management endpoints

Allows users to create and manage API keys for programmatic access.
"""

from typing import Optional, List, Dict
from fastapi import APIRouter, HTTPException, Query, Depends, Body
from pydantic import BaseModel, Field
import secrets
import hashlib
import time
import json

from siorf.api.models import ErrorResponse
from siorf.api.auth.dependencies import require_permission, get_current_user_dependency
from siorf.api.auth.rbac import Permission
from siorf.api.auth.events import record_auth_event
from siorf.storage.shared_db import shared_database
from siorf.utils.logger import Logger


router = APIRouter(prefix="/api/v1", tags=["api-keys"])
logger = Logger.get_logger(__name__)


class APIKeyCreate(BaseModel):
    """API key creation model"""
    name: str = Field(..., description="API key name/description")
    permissions: Optional[List[str]] = Field(default=None, description="Optional permissions list")
    expires_at: Optional[float] = Field(None, description="Optional expiration timestamp")


class APIKeyResponse(BaseModel):
    """API key response model"""
    key_id: str
    name: str
    key_prefix: str
    permissions: Optional[List[str]]
    created_at: float
    expires_at: Optional[float]
    last_used: Optional[float]
    usage_count: int


def generate_api_key() -> tuple[str, str]:
    """
    Generate a new API key.
    
    Returns:
        Tuple of (full_key, key_hash)
    """
    # Generate random key
    key = f"siorf_{secrets.token_urlsafe(32)}"
    
    # Hash the key for storage
    key_hash = hashlib.sha256(key.encode()).hexdigest()
    
    return key, key_hash


@router.post("/api-keys", status_code=201)
async def create_api_key(
    key_data: APIKeyCreate = Body(...),
    current_user: Dict = Depends(require_permission(Permission.SETTINGS_UPDATE))
):
    """
    Create a new API key.
    
    Args:
        key_data: API key creation data
        
    Returns:
        Created API key (full key shown only once)
    """
    try:
        db = shared_database()
        user_id = current_user.get("user_id")
        
        # Generate key
        full_key, key_hash = generate_api_key()
        key_id = f"key_{int(time.time())}_{user_id}"
        key_prefix = full_key[:20] + "..."  # Show first 20 chars
        
        # Store in database
        await db.execute(
            """
            INSERT INTO api_keys (
                key_id, user_id, name, key_hash, permissions, created_at, expires_at, usage_count
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                key_id,
                user_id,
                key_data.name,
                key_hash,
                json.dumps(key_data.permissions or []),
                time.time(),
                key_data.expires_at,
                0
            )
        )
        
        await record_auth_event(db, user_id, "auth.api_key.created", {
            "key_id": key_id, "name": key_data.name[:200],
            "permissions": key_data.permissions or [], "expires_at": key_data.expires_at,
        })

        # Return full key (only time it's shown)
        return {
            "key_id": key_id,
            "name": key_data.name,
            "api_key": full_key,  # Only shown once
            "key_prefix": key_prefix,
            "permissions": key_data.permissions or [],
            "created_at": time.time(),
            "expires_at": key_data.expires_at,
            "warning": "Store this API key securely. It will not be shown again."
        }
        
    except Exception as e:
        logger.error(f"Failed to create API key: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to create API key. Please check logs.")


@router.get("/api-keys", response_model=List[APIKeyResponse])
async def list_api_keys(
    current_user: Dict = Depends(get_current_user_dependency)
):
    """
    List API keys for current user.
    
    Returns:
        List of API keys (without full key values)
    """
    try:
        db = shared_database()
        user_id = current_user.get("user_id")
        
        keys = await db.fetchall(
            "SELECT * FROM api_keys WHERE user_id = ? ORDER BY created_at DESC",
            (user_id,)
        )
        
        result = []
        for key in keys:
            result.append(APIKeyResponse(
                key_id=key.get("key_id"),
                name=key.get("name"),
                key_prefix=key.get("key_hash", "")[:20] + "...",
                permissions=json.loads(key.get("permissions", "[]")),
                created_at=key.get("created_at", 0),
                expires_at=key.get("expires_at"),
                last_used=key.get("last_used"),
                usage_count=key.get("usage_count", 0)
            ))
        
        return result
        
    except Exception as e:
        logger.error(f"Failed to list API keys: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to list API keys. Please check logs.")


@router.get("/api-keys/{key_id}", response_model=APIKeyResponse)
async def get_api_key(
    key_id: str,
    current_user: Dict = Depends(get_current_user_dependency)
):
    """
    Get API key details.
    
    Args:
        key_id: API key ID
        
    Returns:
        API key details
    """
    try:
        db = shared_database()
        user_id = current_user.get("user_id")
        
        key = await db.fetchone(
            "SELECT * FROM api_keys WHERE key_id = ? AND user_id = ?",
            (key_id, user_id)
        )
        
        if not key:
            raise HTTPException(status_code=404, detail="API key not found")
        
        return APIKeyResponse(
            key_id=key.get("key_id"),
            name=key.get("name"),
            key_prefix=key.get("key_hash", "")[:20] + "...",
            permissions=json.loads(key.get("permissions", "[]")),
            created_at=key.get("created_at", 0),
            expires_at=key.get("expires_at"),
            last_used=key.get("last_used"),
            usage_count=key.get("usage_count", 0)
        )
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get API key: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get API key. Please check logs.")


@router.delete("/api-keys/{key_id}", status_code=200)
async def revoke_api_key(
    key_id: str,
    current_user: Dict = Depends(require_permission(Permission.SETTINGS_UPDATE))
):
    """
    Revoke (delete) an API key.
    
    Args:
        key_id: API key ID
        
    Returns:
        Success message
    """
    try:
        db = shared_database()
        user_id = current_user.get("user_id")
        
        result = await db.execute(
            "DELETE FROM api_keys WHERE key_id = ? AND user_id = ?",
            (key_id, user_id)
        )
        
        if result.rowcount == 0:
            raise HTTPException(status_code=404, detail="API key not found")

        await record_auth_event(db, user_id, "auth.api_key.revoked", {"key_id": key_id})
        return {"message": f"API key {key_id} revoked"}
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to revoke API key: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to revoke API key. Please check logs.")


async def validate_api_key(api_key: str) -> Optional[Dict]:
    """
    Validate an API key and return user info.
    
    Args:
        api_key: API key to validate
        
    Returns:
        User dictionary if valid, None otherwise
    """
    try:
        db = shared_database()
        
        # Hash the provided key
        key_hash = hashlib.sha256(api_key.encode()).hexdigest()
        
        # Find matching key
        key_record = await db.fetchone(
            "SELECT * FROM api_keys WHERE key_hash = ?",
            (key_hash,)
        )
        
        if not key_record:
            return None
        
        # Check expiration
        if key_record.get("expires_at") and time.time() > key_record.get("expires_at"):
            return None
        
        # Update usage stats
        await db.execute(
            """
            UPDATE api_keys SET
                last_used = ?,
                usage_count = usage_count + 1
            WHERE key_id = ?
            """,
            (time.time(), key_record.get("key_id"))
        )
        
        # Get user
        user = await db.get_user(key_record.get("user_id"))
        if not user:
            return None
        
        # Return user with API key permissions if specified
        user_dict = {
            "user_id": user.get("user_id"),
            "username": user.get("username"),
            "email": user.get("email"),
            "role": user.get("role", "user"),
            "permissions": json.loads(key_record.get("permissions", "[]")) or user.get("permissions", []),
            "api_key_id": key_record.get("key_id")
        }
        
        return user_dict
        
    except Exception as e:
        logger.error(f"Failed to validate API key: {e}", exc_info=True)
        return None

