"""
Password Service - Password policy enforcement

Handles password complexity rules, history, expiration, and strength validation.
"""

import hashlib
import time
from typing import Optional, Dict, Any, List
from datetime import datetime, timedelta

from siorf.utils.logger import Logger
from siorf.storage.database_factory import create_database


class PasswordService:
    """
    Service for password policy enforcement.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize password service.
        
        Args:
            config: Configuration dictionary with:
                - min_length: Minimum password length (default: 8)
                - require_uppercase: Require uppercase letters (default: True)
                - require_lowercase: Require lowercase letters (default: True)
                - require_numbers: Require numbers (default: True)
                - require_special: Require special characters (default: True)
                - max_history: Maximum password history to check (default: 5)
                - expiration_days: Password expiration in days (default: 90)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        
        self.min_length = self.config.get("min_length", 8)
        self.require_uppercase = self.config.get("require_uppercase", True)
        self.require_lowercase = self.config.get("require_lowercase", True)
        self.require_numbers = self.config.get("require_numbers", True)
        self.require_special = self.config.get("require_special", True)
        self.max_history = self.config.get("max_history", 5)
        self.expiration_days = self.config.get("expiration_days", 90)
    
    def validate_password(self, password: str) -> tuple[bool, Optional[str]]:
        """
        Validate password against complexity rules.
        
        Args:
            password: Password to validate
            
        Returns:
            Tuple of (is_valid, error_message)
        """
        if len(password) < self.min_length:
            return False, f"Password must be at least {self.min_length} characters long"
        
        if self.require_uppercase and not any(c.isupper() for c in password):
            return False, "Password must contain at least one uppercase letter"
        
        if self.require_lowercase and not any(c.islower() for c in password):
            return False, "Password must contain at least one lowercase letter"
        
        if self.require_numbers and not any(c.isdigit() for c in password):
            return False, "Password must contain at least one number"
        
        if self.require_special and not any(c in "!@#$%^&*()_+-=[]{}|;:,.<>?" for c in password):
            return False, "Password must contain at least one special character"
        
        return True, None
    
    def calculate_strength(self, password: str) -> Dict[str, Any]:
        """
        Calculate password strength score.
        
        Args:
            password: Password to evaluate
            
        Returns:
            Dictionary with strength score and details
        """
        score = 0
        feedback = []
        
        # Length
        if len(password) >= 12:
            score += 2
        elif len(password) >= 8:
            score += 1
        
        # Character variety
        has_upper = any(c.isupper() for c in password)
        has_lower = any(c.islower() for c in password)
        has_number = any(c.isdigit() for c in password)
        has_special = any(c in "!@#$%^&*()_+-=[]{}|;:,.<>?" for c in password)
        
        variety_count = sum([has_upper, has_lower, has_number, has_special])
        score += variety_count
        
        # Determine strength level
        if score >= 6:
            strength = "strong"
        elif score >= 4:
            strength = "medium"
        else:
            strength = "weak"
        
        return {
            "score": score,
            "strength": strength,
            "max_score": 6,
            "feedback": feedback
        }
    
    async def check_password_history(
        self,
        user_id: str,
        new_password: str
    ) -> tuple[bool, Optional[str]]:
        """
        Check if password was recently used.
        
        Args:
            user_id: User ID
            new_password: New password
            
        Returns:
            Tuple of (is_allowed, error_message)
        """
        try:
            db = create_database()
            
            # Hash new password
            password_hash = hashlib.sha256(new_password.encode()).hexdigest()
            
            # Get password history
            history = await db.fetchall(
                """
                SELECT password_hash FROM password_history
                WHERE user_id = ?
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (user_id, self.max_history)
            )
            
            # Check if password matches any in history
            for entry in history:
                if entry.get("password_hash") == password_hash:
                    return False, "Password was recently used. Please choose a different password."
            
            return True, None
            
        except Exception as e:
            self.logger.error(f"Failed to check password history: {e}")
            return True, None  # Allow on error
    
    async def save_password_history(self, user_id: str, password: str):
        """
        Save password to history.
        
        Args:
            user_id: User ID
            password: Password to save
        """
        try:
            db = create_database()
            
            # Hash password
            password_hash = hashlib.sha256(password.encode()).hexdigest()
            
            # Save to history
            await db.execute(
                """
                INSERT INTO password_history (user_id, password_hash, created_at)
                VALUES (?, ?, ?)
                """,
                (user_id, password_hash, time.time())
            )
            
            # Clean old history (keep only max_history)
            await db.execute(
                """
                DELETE FROM password_history
                WHERE user_id = ? AND created_at NOT IN (
                    SELECT created_at FROM password_history
                    WHERE user_id = ?
                    ORDER BY created_at DESC
                    LIMIT ?
                )
                """,
                (user_id, user_id, self.max_history)
            )
            
        except Exception as e:
            self.logger.error(f"Failed to save password history: {e}")
    
    async def check_password_expiration(self, user_id: str) -> tuple[bool, Optional[float]]:
        """
        Check if password has expired.
        
        Args:
            user_id: User ID
            
        Returns:
            Tuple of (is_expired, days_until_expiration)
        """
        try:
            db = create_database()
            
            # Get user's password change date
            user = await db.get_user(user_id)
            if not user:
                return False, None
            
            password_changed_at = user.get("password_changed_at")
            if not password_changed_at:
                return False, None
            
            # Calculate expiration
            expiration_date = password_changed_at + (self.expiration_days * 24 * 60 * 60)
            current_time = time.time()
            
            if current_time >= expiration_date:
                return True, 0
            
            days_remaining = (expiration_date - current_time) / (24 * 60 * 60)
            return False, days_remaining
            
        except Exception as e:
            self.logger.error(f"Failed to check password expiration: {e}")
            return False, None
    
    async def update_password_changed_date(self, user_id: str):
        """
        Update password changed date for user.
        
        Args:
            user_id: User ID
        """
        try:
            db = create_database()
            
            await db.execute(
                """
                UPDATE users SET password_changed_at = ? WHERE user_id = ?
                """,
                (time.time(), user_id)
            )
            
        except Exception as e:
            self.logger.error(f"Failed to update password changed date: {e}")


def get_password_service(config: Optional[Dict[str, Any]] = None) -> PasswordService:
    """
    Get password service instance.
    
    Args:
        config: Optional configuration
        
    Returns:
        PasswordService instance
    """
    return PasswordService(config)

