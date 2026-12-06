"""
JWT token handling for authentication.

Provides access tokens (short-lived) and refresh tokens (long-lived)
for secure authentication.
"""

import os
import time
import secrets
from datetime import datetime, timedelta
from typing import Optional, Dict, Any
from jose import JWTError, jwt
from fastapi import HTTPException, status

from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

# JWT configuration from environment
JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY", None)
JWT_ALGORITHM = os.getenv("JWT_ALGORITHM", "HS256")
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "15"))
REFRESH_TOKEN_EXPIRE_DAYS = int(os.getenv("REFRESH_TOKEN_EXPIRE_DAYS", "7"))

# Generate temporary secret for development if not set
if not JWT_SECRET_KEY:
    import secrets
    environment = os.getenv("ENVIRONMENT", "development")
    is_production = environment == "production"
    if is_production:
        raise ValueError(
            "JWT_SECRET_KEY must be set in production. "
            "Set JWT_SECRET_KEY environment variable to a strong random string."
        )
    else:
        JWT_SECRET_KEY = secrets.token_urlsafe(32)
        logger.warning(
            "JWT_SECRET_KEY not set. Generated temporary secret for development. "
            "Set JWT_SECRET_KEY environment variable for production use."
        )


def validate_jwt_secret_key() -> None:
    """
    Validate JWT secret key configuration.
    
    Raises:
        ValueError: If JWT_SECRET_KEY is not set or is the default value in production
    """
    environment = os.getenv("ENVIRONMENT", "development")
    is_production = environment == "production"
    
    if is_production:
        if not JWT_SECRET_KEY:
            raise ValueError(
                "JWT_SECRET_KEY must be set to a secure value in production. "
                "Set JWT_SECRET_KEY environment variable to a strong random string."
            )
        
        from siorf.config import Config
        if Config.is_placeholder_secret(JWT_SECRET_KEY):
            raise ValueError(
                "JWT_SECRET_KEY is a published example value. "
                "Set JWT_SECRET_KEY environment variable to a strong random string."
            )

        # Additional validation: secret should be at least 32 characters
        if len(JWT_SECRET_KEY) < 32:
            logger.warning(
                "JWT_SECRET_KEY is less than 32 characters. "
                "Consider using a longer secret for better security."
            )


def create_access_token(data: Dict[str, Any], expires_delta: Optional[timedelta] = None) -> str:
    """
    Create a JWT access token.
    
    Args:
        data: Data to encode in token (typically user_id, username, role)
        expires_delta: Optional custom expiration time
        
    Returns:
        Encoded JWT token string
    """
    to_encode = data.copy()
    
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    
    to_encode.update({
        "exp": expire,
        "iat": datetime.utcnow(),
        "type": "access"
    })
    
    encoded_jwt = jwt.encode(to_encode, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)
    return encoded_jwt


def create_refresh_token(data: Dict[str, Any]) -> str:
    """
    Create a JWT refresh token.
    
    Args:
        data: Data to encode in token (typically user_id)
        
    Returns:
        Encoded JWT refresh token string
    """
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS)
    
    to_encode.update({
        "exp": expire,
        "iat": datetime.utcnow(),
        "jti": secrets.token_urlsafe(16),
        "type": "refresh"
    })
    
    encoded_jwt = jwt.encode(to_encode, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)
    return encoded_jwt


def create_mfa_token(user_id: str, enroll: bool) -> str:
    """
    Short-lived proof that the password step succeeded. Its type is "mfa", so it is
    rejected everywhere an access or refresh token is expected.
    """
    return jwt.encode(
        {"sub": user_id, "enroll": enroll, "type": "mfa", "jti": secrets.token_urlsafe(16),
         "iat": datetime.utcnow(), "exp": datetime.utcnow() + timedelta(minutes=5)},
        JWT_SECRET_KEY, algorithm=JWT_ALGORITHM,
    )


def verify_token(token: str, token_type: str = "access") -> Dict[str, Any]:
    """
    Verify and decode a JWT token.
    
    Args:
        token: JWT token string
        token_type: Expected token type ("access" or "refresh")
        
    Returns:
        Decoded token payload
        
    Raises:
        HTTPException: If token is invalid or expired
    """
    try:
        payload = jwt.decode(token, JWT_SECRET_KEY, algorithms=[JWT_ALGORITHM])
        
        # Verify token type
        if payload.get("type") != token_type:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid token type"
            )
        
        return payload
        
    except JWTError as e:
        logger.warning(f"JWT verification failed: {e}")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )


def get_current_user(token: str) -> Dict[str, Any]:
    """
    Get current user from access token.
    
    Args:
        token: JWT access token
        
    Returns:
        User information from token
        
    Raises:
        HTTPException: If token is invalid
    """
    payload = verify_token(token, token_type="access")
    
    user_id = payload.get("sub")
    if user_id is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    return {
        "user_id": user_id,
        "username": payload.get("username"),
        "role": payload.get("role", "viewer"),
        "permissions": payload.get("permissions", [])
    }

