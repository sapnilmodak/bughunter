"""
Attack Engine Base - Base class for all attack engines with HackerOne integration

Provides common HackerOne compliance features:
- Scope validation before testing
- Sensitive data detection
- Rate limiting
- Auto-stop mechanisms
"""

from typing import Optional, Dict, Any
from urllib.parse import urlparse

from siorf.utils.logger import Logger
from siorf.utils.scope_validator import ScopeValidator
from siorf.utils.http_client import HTTPClient
from .sensitive_data_detector import SensitiveDataDetector
from .out_of_scope_detector import OutOfScopeDetector


class AttackEngineBase:
    """
    Base class for all attack engines with HackerOne compliance.
    
    Provides:
    - Scope validation
    - Sensitive data detection
    - Rate limiting
    - Auto-stop mechanisms
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize base attack engine.
        
        Args:
            config: Configuration dictionary
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        
        # HTTP client (with HackerOne support)
        self.http_client = HTTPClient(config=self.config.get("http", {}))
        
        # HackerOne components
        hackerone_config = self.config.get("hackerone", {})
        self.hackerone_enabled = hackerone_config.get("enabled", False)
        
        # Scope validator
        scope_config = self.config.get("scope", {})
        if scope_config:
            self.scope_validator = ScopeValidator(config={"scope": scope_config})
            if self.hackerone_enabled:
                self.scope_validator.config["hackerone_mode"] = True
        else:
            self.scope_validator = None
        
        # Sensitive data detector
        if self.hackerone_enabled:
            self.sensitive_data_detector = SensitiveDataDetector(
                config=hackerone_config.get("sensitive_data", {})
            )
        else:
            self.sensitive_data_detector = None
        
        # Out-of-scope detector
        if self.hackerone_enabled:
            self.out_of_scope_detector = OutOfScopeDetector(
                config=hackerone_config.get("out_of_scope", {})
            )
        else:
            self.out_of_scope_detector = None
    
    async def validate_scope(self, url: str) -> tuple[bool, str]:
        """
        Validate if URL is in scope (HackerOne compliance).
        
        Args:
            url: URL to validate
            
        Returns:
            (is_valid, reason) tuple
        """
        # Check scope validator
        if self.scope_validator:
            # Only enforce if rules are actually configured
            has_rules = (self.scope_validator.allowed_domains or 
                        self.scope_validator.allowed_paths)
            
            if has_rules:
                allowed, reason = self.scope_validator.validate_url(url)
                if not allowed:
                    return False, reason
            # If no rules configured, allow by default (skip validation)
        
        # Check out-of-scope patterns
        if self.out_of_scope_detector:
            is_out_of_scope, oos_reason = self.out_of_scope_detector.check_out_of_scope(url)
            if is_out_of_scope:
                return False, oos_reason
        
        return True, "In scope"
    
    async def check_sensitive_data(self, content: str, url: str) -> tuple[bool, str]:
        """
        Check for sensitive data in response (HackerOne compliance).
        
        Args:
            content: Response content
            url: URL where content was found
            
        Returns:
            (should_stop, reason) tuple
        """
        if not self.sensitive_data_detector:
            return False, ""
        
        should_stop, reason = self.sensitive_data_detector.should_stop_testing(content, url)
        if should_stop:
            self.logger.critical(f"HackerOne: STOP TESTING - {reason}")
            return True, reason
        
        return False, ""
    
    def should_continue_testing(self, url: str) -> bool:
        """
        Check if testing should continue (scope validation).
        
        Args:
            url: URL to check
            
        Returns:
            True if should continue
        """
        # This is a sync wrapper - actual validation is async
        # Engines should call validate_scope before testing
        return True  # Default allow, actual check in validate_scope
    
    async def cleanup(self) -> None:
        """
        Cleanup resources, including HTTP client session.
        
        Should be called when the engine is no longer needed.
        """
        if hasattr(self, 'http_client') and self.http_client:
            try:
                await self.http_client.close()
                self.logger.debug("HTTPClient closed in AttackEngineBase")
            except Exception as e:
                self.logger.warning(f"Error closing HTTPClient: {e}")
    
    async def close(self) -> None:
        """Alias for cleanup() for consistency."""
        await self.cleanup()

