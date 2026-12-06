"""
Password hashing utilities using Argon2.

Argon2 is the winner of the Password Hashing Competition and is more secure
than bcrypt for modern systems.
"""

import os
from typing import Optional
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, HashingError

from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

# Global password hasher instance
_hasher: Optional[PasswordHasher] = None


def get_hasher() -> PasswordHasher:
    """
    Get or create password hasher instance.
    
    Returns:
        PasswordHasher instance
    """
    global _hasher
    if _hasher is None:
        # Argon2 parameters (production-safe defaults)
        # time_cost: number of iterations (higher = more secure, slower)
        # memory_cost: memory usage in KB (higher = more secure, slower)
        # parallelism: number of threads
        _hasher = PasswordHasher(
            time_cost=3,  # 3 iterations (good balance)
            memory_cost=65536,  # 64 MB
            parallelism=4,  # 4 threads
            hash_len=32,  # 32 byte hash
            salt_len=16  # 16 byte salt
        )
    return _hasher


def hash_password(password: str) -> str:
    """
    Hash a password using Argon2.
    
    Args:
        password: Plain text password
        
    Returns:
        Hashed password string
        
    Raises:
        HashingError: If hashing fails
    """
    try:
        hasher = get_hasher()
        return hasher.hash(password)
    except HashingError as e:
        logger.error(f"Password hashing failed: {e}")
        raise


def verify_password(password: str, hashed: str) -> bool:
    """
    Verify a password against a hash.
    
    Args:
        password: Plain text password
        hashed: Hashed password string
        
    Returns:
        True if password matches, False otherwise
    """
    try:
        hasher = get_hasher()
        hasher.verify(hashed, password)
        return True
    except VerifyMismatchError:
        return False
    except Exception as e:
        logger.error(f"Password verification error: {e}")
        return False


def needs_rehash(hashed: str) -> bool:
    """
    Check if a hash needs to be rehashed (e.g., after parameter changes).
    
    Args:
        hashed: Hashed password string
        
    Returns:
        True if hash needs rehashing
    """
    try:
        hasher = get_hasher()
        return hasher.check_needs_rehash(hashed)
    except Exception:
        return True

