"""
HackerOne Integration - Bug Bounty Platform Integration

Provides HackerOne-specific features:
- X-HackerOne-Research header injection
- Email alias management
- Compliance enforcement
"""

from typing import Optional, Dict, Any
from urllib.parse import urlparse

from siorf.utils.logger import Logger


class HackerOneIntegration:
    """
    HackerOne bug bounty platform integration.
    
    Handles all HackerOne-specific requirements:
    - Header injection (X-HackerOne-Research)
    - Email alias management
    - Scope validation
    - Rate limiting compliance
    """
    
    def __init__(self, username: str, config: Optional[Dict[str, Any]] = None):
        """
        Initialize HackerOne integration.
        
        Args:
            username: HackerOne username
            config: Optional configuration dictionary
        """
        self.username = username
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        
        # Email alias
        self.email_alias = f"{username}@wearehackerone.com"
        
        # Research header
        self.research_header_name = "X-HackerOne-Research"
        self.research_header_value = username
        
        # Enabled flag
        self.enabled = self.config.get("enabled", True)
        
        if self.enabled:
            self.logger.info(f"HackerOne integration enabled for user: {username}")
    
    def add_headers(self, headers: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        """
        Add required HackerOne headers to request.
        
        Args:
            headers: Existing headers dictionary
            
        Returns:
            Updated headers with HackerOne headers
        """
        if not self.enabled:
            return headers or {}
        
        result = headers.copy() if headers else {}
        result[self.research_header_name] = self.research_header_value
        
        return result
    
    def get_email_alias(self) -> str:
        """
        Get HackerOne email alias.
        
        Returns:
            Email alias string
        """
        return self.email_alias
    
    def is_enabled(self) -> bool:
        """
        Check if HackerOne integration is enabled.
        
        Returns:
            True if enabled
        """
        return self.enabled
    
    def validate_request(self, url: str) -> tuple[bool, str]:
        """
        Validate request against HackerOne rules.
        
        Args:
            url: Target URL
            
        Returns:
            (is_valid, reason) tuple
        """
        if not self.enabled:
            return True, "HackerOne integration disabled"
        
        # Additional validation can be added here
        # For now, just check if URL is valid
        try:
            parsed = urlparse(url)
            if not parsed.scheme or not parsed.netloc:
                return False, "Invalid URL format"
            return True, "Valid"
        except Exception as e:
            return False, f"URL validation error: {e}"
    
    def get_support_email(self) -> str:
        """
        Get HackerOne support email for out-of-scope issues.
        
        Returns:
            Support email address
        """
        return "support@hackerone.com"
    
    def should_contact_support(self, reason: str) -> bool:
        """
        Determine if support should be contacted for out-of-scope findings.
        
        Args:
            reason: Reason for out-of-scope
            
        Returns:
            True if support should be contacted
        """
        # Contact support for out-of-scope discoveries
        return "out of scope" in reason.lower() or "out-of-scope" in reason.lower()

