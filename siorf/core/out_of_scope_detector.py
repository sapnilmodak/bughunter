"""
Out-of-Scope Detector - Pattern-based out-of-scope detection

Detects out-of-scope targets based on patterns and keywords,
per HackerOne guidelines.
"""

import re
from typing import Tuple, List, Optional, Dict, Any
from urllib.parse import urlparse

from siorf.utils.logger import Logger


class OutOfScopeDetector:
    """
    Detects out-of-scope targets based on patterns.
    
    Per HackerOne rules: Certain services and patterns are out of scope
    unless explicitly listed.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize out-of-scope detector.
        
        Args:
            config: Optional configuration dictionary
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        
        # Out-of-scope patterns (from HackerOne rules)
        self.out_of_scope_patterns = [
            # CustomerCare Portal
            (r'customer.*care', 'CustomerCare Portal'),
            (r'customercare', 'CustomerCare Portal'),
            (r'support.*portal', 'Support Portal'),
            
            # Third-party vendors (case-by-case)
            (r'chatbot', 'Third-party chatbot'),
            (r'ada.*ai', 'Ada AI chatbot'),
            (r'zendesk', 'Zendesk integration'),
            (r'braintree', 'Braintree payment'),
            (r'google.*maps.*api', 'Google Maps API'),
            (r'third.*party', 'Third-party service'),
            
            # Common out-of-scope indicators
            (r'vendor', 'Third-party vendor'),
            (r'external.*service', 'External service'),
        ]
        
        # Compile patterns
        self.compiled_patterns = [
            (re.compile(pattern, re.IGNORECASE), description)
            for pattern, description in self.out_of_scope_patterns
        ]
        
        # Case-by-case review flag
        self.flag_for_review = self.config.get("flag_for_review", True)
    
    def check_out_of_scope(self, url: str, content: Optional[str] = None) -> Tuple[bool, str]:
        """
        Check if target is out of scope.
        
        Args:
            url: Target URL
            content: Optional response content
            
        Returns:
            (is_out_of_scope, reason) tuple
        """
        url_lower = url.lower()
        
        # Check URL patterns
        for pattern, description in self.compiled_patterns:
            if pattern.search(url_lower):
                reason = f"Out of scope: {description} (URL pattern matched)"
                self.logger.warning(f"Out-of-scope detected: {reason}")
                return True, reason
        
        # Check content patterns if provided
        if content:
            content_lower = content.lower()
            for pattern, description in self.compiled_patterns:
                if pattern.search(content_lower):
                    reason = f"Out of scope: {description} (content pattern matched)"
                    self.logger.warning(f"Out-of-scope detected: {reason}")
                    return True, reason
        
        # Check domain characteristics
        try:
            parsed = urlparse(url)
            domain = parsed.netloc.lower()
            
            # Check for third-party indicators in domain
            third_party_indicators = [
                'vendor', 'external', 'third-party', 'partner',
                'integration', 'api-gateway', 'cdn'
            ]
            
            for indicator in third_party_indicators:
                if indicator in domain:
                    reason = f"Out of scope: Third-party domain indicator '{indicator}' in {domain}"
                    if self.flag_for_review:
                        reason += " (case-by-case review recommended)"
                    self.logger.warning(f"Out-of-scope detected: {reason}")
                    return True, reason
        except Exception as e:
            self.logger.debug(f"Error parsing URL for out-of-scope check: {e}")
        
        return False, ""
    
    def should_contact_support(self, reason: str) -> bool:
        """
        Determine if support should be contacted.
        
        Args:
            reason: Out-of-scope reason
            
        Returns:
            True if support should be contacted
        """
        # Contact support for out-of-scope discoveries
        return "out of scope" in reason.lower() or "out-of-scope" in reason.lower()
    
    def get_review_recommendation(self, url: str, reason: str) -> Dict[str, Any]:
        """
        Get review recommendation for out-of-scope finding.
        
        Args:
            url: Target URL
            reason: Out-of-scope reason
            
        Returns:
            Review recommendation dictionary
        """
        return {
            "type": "out_of_scope",
            "url": url,
            "reason": reason,
            "action": "contact_support",
            "support_email": "support@hackerone.com",
            "note": "Per HackerOne rules: Contact support@hackerone.com before submitting out-of-scope findings",
            "case_by_case": self.flag_for_review and "third-party" in reason.lower()
        }

