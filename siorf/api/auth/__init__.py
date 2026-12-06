"""
Authentication module for SIORF API.

Provides JWT-based authentication with refresh tokens and password hashing.
"""

from .jwt_handler import create_access_token, create_refresh_token, verify_token, get_current_user
from .password import hash_password, verify_password
from .dependencies import get_current_user_dependency, require_role, require_permission
from .rbac import Permission, Role, check_permission, check_role, enforce_workspace

__all__ = [
    "create_access_token",
    "create_refresh_token",
    "verify_token",
    "get_current_user",
    "hash_password",
    "verify_password",
    "get_current_user_dependency",
    "require_role",
    "require_permission",
    "Permission",
    "Role",
    "check_permission",
    "check_role",
    "enforce_workspace",
]

