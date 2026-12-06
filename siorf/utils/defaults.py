"""
Default value utilities.

Provides utilities for handling default/unknown values with proper logging.
"""

from typing import Optional, Any
from .logger import Logger

logger = Logger.get_logger(__name__)


def get_unknown_value(field_type: str, context: Optional[str] = None) -> str:
    """
    Get appropriate default value for unknown fields.
    
    Args:
        field_type: Type of field (e.g., "vulnerability", "test_id", "context", "ip", "resource")
        context: Optional context for logging
        
    Returns:
        Default value string
    """
    # Log when unknown is used to track missing data
    if context:
        logger.debug(f"Using unknown value for {field_type} in context: {context}")
    else:
        logger.debug(f"Using unknown value for {field_type}")
    
    # Return "unknown" as default
    # In production, consider using None where appropriate
    return "unknown"


def get_default_confidence() -> float:
    """Get default confidence value from config."""
    from siorf.config import get_config
    config = get_config()
    return config.get("detection.confidence_defaults.default", 0.5)


def get_default_vuln_type() -> str:
    """Get default vulnerability type."""
    return get_unknown_value("vulnerability")


def get_default_test_id() -> str:
    """Get default test ID."""
    return get_unknown_value("test_id")


def get_default_context() -> str:
    """Get default context."""
    return get_unknown_value("context")


def get_default_ip() -> str:
    """Get default IP address."""
    return get_unknown_value("ip")


def get_default_resource() -> str:
    """Get default resource."""
    return get_unknown_value("resource")

