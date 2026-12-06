"""
Anti-Bruteforce Shield - Prevent brute-force and credential testing

Blocks brute-force attacks, credential testing, and password spraying
per HackerOne rules.
"""

import re
from typing import Optional, Dict, Any, List, Tuple
from collections import defaultdict
from datetime import datetime, timedelta

from siorf.utils.logger import Logger


class AntiBruteforceShield:
    """
    Anti-bruteforce shield for HackerOne compliance.
    
    Prevents:
    - Brute-force attacks
    - Credential testing
    - Password spraying
    - MFA testing
    - Login attempts > 3 per minute
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize anti-bruteforce shield.
        
        Args:
            config: Configuration dictionary
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        
        # Blocked operations
        self.blocked_operations = [
            "bruteforce",
            "credential_testing",
            "password_spraying",
            "mfa_testing",
            "login_enumeration"
        ]
        
        # Login attempt tracking (per endpoint)
        self.login_attempts: Dict[str, List[datetime]] = defaultdict(list)
        self.max_login_attempts = self.config.get("max_login_attempts", 3)
        self.login_window_minutes = self.config.get("login_window_minutes", 1)
        
        # Password list patterns
        self.password_patterns = [
            r'password.*list',
            r'common.*password',
            r'wordlist',
            r'dictionary.*attack'
        ]
        
        # Credential rotation patterns
        self.credential_rotation_patterns = [
            r'credential.*rotation',
            r'password.*rotation',
            r'username.*enumeration'
        ]
        
        # Fuzzing length threshold (likely password testing if > 20 chars)
        self.max_fuzz_length = self.config.get("max_fuzz_length", 20)
        
        # Blocked count
        self.blocked_count = 0
        
        # Shield enabled
        self.shield_enabled = self.config.get("enabled", True)
    
    def check_payload(self, payload: str, endpoint: str) -> Tuple[bool, str]:
        """
        Check if payload is a brute-force attempt.
        
        Args:
            payload: Payload to check
            endpoint: Target endpoint
            
        Returns:
            (is_blocked, reason) tuple
        """
        if not self.shield_enabled:
            return False, ""
        
        # Check password list patterns
        for pattern in self.password_patterns:
            if re.search(pattern, payload.lower()):
                self._block_operation(endpoint, "Password list detected in payload")
                return True, "Brute-force blocked: Password list detected"
        
        # Check credential rotation patterns
        for pattern in self.credential_rotation_patterns:
            if re.search(pattern, payload.lower()):
                self._block_operation(endpoint, "Credential rotation detected")
                return True, "Brute-force blocked: Credential rotation detected"
        
        # Check fuzzing length (likely password testing)
        if len(payload) > self.max_fuzz_length:
            # Check if it looks like a password (alphanumeric, common patterns)
            if self._looks_like_password(payload):
                self._block_operation(endpoint, f"Long payload ({len(payload)} chars) likely password testing")
                return True, f"Brute-force blocked: Payload length ({len(payload)} chars) exceeds threshold"
        
        return False, ""
    
    def check_login_attempt(self, endpoint: str) -> Tuple[bool, str]:
        """
        Check if login attempt should be blocked.
        
        HackerOne rule: No brute-force, max 3 attempts per minute.
        
        Args:
            endpoint: Login endpoint
            
        Returns:
            (is_blocked, reason) tuple
        """
        if not self.shield_enabled:
            return False, ""
        
        now = datetime.now()
        window_start = now - timedelta(minutes=self.login_window_minutes)
        
        # Clean old attempts
        self.login_attempts[endpoint] = [
            attempt for attempt in self.login_attempts[endpoint]
            if attempt > window_start
        ]
        
        # Check attempt count
        if len(self.login_attempts[endpoint]) >= self.max_login_attempts:
            self._block_operation(endpoint, f"Login attempts ({len(self.login_attempts[endpoint])}) exceed limit ({self.max_login_attempts})")
            return True, f"Brute-force blocked: Login attempts exceed {self.max_login_attempts} per {self.login_window_minutes} minute(s)"
        
        # Record attempt
        self.login_attempts[endpoint].append(now)
        
        return False, ""
    
    def check_operation(self, operation_type: str, endpoint: str, payload: Optional[str] = None) -> Tuple[bool, str]:
        """
        Check if operation should be blocked.
        
        Args:
            operation_type: Type of operation (bruteforce, credential_testing, etc.)
            endpoint: Target endpoint
            payload: Optional payload
            
        Returns:
            (is_blocked, reason) tuple
        """
        if not self.shield_enabled:
            return False, ""
        
        # Check blocked operations
        if operation_type.lower() in self.blocked_operations:
            self._block_operation(endpoint, f"Blocked operation type: {operation_type}")
            return True, f"Brute-force blocked: {operation_type} is forbidden per HackerOne rules"
        
        # Check payload if provided
        if payload:
            is_blocked, reason = self.check_payload(payload, endpoint)
            if is_blocked:
                return True, reason
        
        # Check login attempts for login endpoints
        if "login" in endpoint.lower() or "auth" in endpoint.lower():
            is_blocked, reason = self.check_login_attempt(endpoint)
            if is_blocked:
                return True, reason
        
        return False, ""
    
    def _looks_like_password(self, payload: str) -> bool:
        """
        Check if payload looks like a password.
        
        Args:
            payload: Payload to check
            
        Returns:
            True if looks like password
        """
        # Check length
        if len(payload) < 8 or len(payload) > 128:
            return False
        
        # Check if it's mostly alphanumeric (passwords often are)
        alnum_ratio = sum(1 for c in payload if c.isalnum()) / len(payload)
        if alnum_ratio > 0.8:
            return True
        
        # Check for common password patterns
        common_patterns = [
            r'password\d+',
            r'pass\d+',
            r'admin\d+',
            r'user\d+',
            r'test\d+'
        ]
        
        for pattern in common_patterns:
            if re.search(pattern, payload.lower()):
                return True
        
        return False
    
    def _block_operation(self, endpoint: str, reason: str) -> None:
        """
        Block operation.
        
        Args:
            endpoint: Blocked endpoint
            reason: Reason for blocking
        """
        self.blocked_count += 1
        self.logger.warning(
            f"⚠️ BRUTE-FORCE BLOCKED: {endpoint}\n"
            f"⚠️ Reason: {reason}\n"
            f"⚠️ Operation STOPPED per HackerOne rules"
        )
    
    def get_blocked_count(self) -> int:
        """Get count of blocked operations."""
        return self.blocked_count
    
    def reset_login_attempts(self, endpoint: Optional[str] = None) -> None:
        """
        Reset login attempts counter.
        
        Args:
            endpoint: Optional specific endpoint, or None for all
        """
        if endpoint:
            self.login_attempts[endpoint] = []
        else:
            self.login_attempts.clear()

