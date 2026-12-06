"""
API Exceptions - Standardized error handling.

Provides consistent error response format across the API.
"""

from enum import Enum
from typing import Optional, Dict, Any
from fastapi import HTTPException, status


class ErrorCode(str, Enum):
    """Standard error codes for API responses."""
    
    # Authentication errors
    AUTH_REQUIRED = "AUTH_REQUIRED"
    AUTH_INVALID = "AUTH_INVALID"
    AUTH_EXPIRED = "AUTH_EXPIRED"
    
    # Authorization errors
    PERMISSION_DENIED = "PERMISSION_DENIED"
    ROLE_INSUFFICIENT = "ROLE_INSUFFICIENT"
    
    # Validation errors
    VALIDATION_ERROR = "VALIDATION_ERROR"
    INVALID_INPUT = "INVALID_INPUT"
    
    # Resource errors
    NOT_FOUND = "NOT_FOUND"
    ALREADY_EXISTS = "ALREADY_EXISTS"
    CONFLICT = "CONFLICT"
    
    # Rate limiting
    RATE_LIMIT_EXCEEDED = "RATE_LIMIT_EXCEEDED"
    
    # Server errors
    INTERNAL_ERROR = "INTERNAL_ERROR"
    SERVICE_UNAVAILABLE = "SERVICE_UNAVAILABLE"
    DATABASE_ERROR = "DATABASE_ERROR"
    
    # File errors
    FILE_TOO_LARGE = "FILE_TOO_LARGE"
    FILE_TYPE_INVALID = "FILE_TYPE_INVALID"
    FILE_NOT_FOUND = "FILE_NOT_FOUND"
    
    # Scan errors
    SCAN_NOT_FOUND = "SCAN_NOT_FOUND"
    SCAN_INVALID_STATE = "SCAN_INVALID_STATE"


class APIException(HTTPException):
    """
    Standardized API exception.
    
    Provides consistent error response format with error codes.
    """
    
    def __init__(
        self,
        error_code: ErrorCode,
        message: str,
        status_code: int = status.HTTP_500_INTERNAL_SERVER_ERROR,
        detail: Optional[Dict[str, Any]] = None
    ):
        """
        Initialize API exception.
        
        Args:
            error_code: Error code enum
            message: Human-readable error message
            status_code: HTTP status code
            detail: Additional error details
        """
        self.error_code = error_code
        self.message = message
        self.detail = detail or {}
        
        super().__init__(
            status_code=status_code,
            detail={
                "code": error_code.value,
                "message": message,
                "detail": self.detail
            }
        )


def create_error_response(
    error_code: ErrorCode,
    message: str,
    correlation_id: Optional[str] = None,
    detail: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    """
    Create standardized error response.
    
    Args:
        error_code: Error code
        message: Error message
        correlation_id: Request correlation ID
        detail: Additional details
        
    Returns:
        Error response dictionary
    """
    response = {
        "success": False,
        "error": {
            "code": error_code.value,
            "message": message
        }
    }
    
    if correlation_id:
        response["error"]["correlation_id"] = correlation_id
    
    if detail:
        response["error"]["detail"] = detail
    
    return response

