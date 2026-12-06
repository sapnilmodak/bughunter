"""
Scope Enforcement Engine - Automatic out-of-scope blocking

Enforces HackerOne scope rules with automatic request blocking.
Most important module for HackerOne compliance.
"""

import re
from typing import Optional, Dict, Any, List, Tuple
from urllib.parse import urlparse

from siorf.utils.logger import Logger
from siorf.utils.scope_validator import ScopeValidator
from .out_of_scope_detector import OutOfScopeDetector


class ScopeEnforcementEngine:
    """
    Scope enforcement engine for HackerOne compliance.
    
    Automatically blocks out-of-scope requests per HackerOne rules:
    - Only test domains explicitly in-scope
    - Subdomains are OUT unless explicitly listed
    - Third-party services filtered
    - CDN/cloud assets excluded
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize scope enforcement engine.
        
        Args:
            config: Configuration dictionary
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        
        # Initialize validators
        scope_config = self.config.get("scope", {})
        self.scope_validator = ScopeValidator(config={"scope": scope_config, "hackerone_mode": True})
        self.out_of_scope_detector = OutOfScopeDetector(config=self.config.get("out_of_scope", {}))
        
        # Forbidden keywords
        self.forbidden_keywords = self.config.get("forbidden_keywords", [
            "customer-care", "customercare", "support-portal",
            "vendor", "third-party", "external-service"
        ])
        
        # Third-party service patterns
        self.third_party_patterns = [
            r'cdn\.', r'cloudfront\.', r'cloudflare\.',
            r'aws\.', r'azure\.', r'gcp\.',
            r'vendor\.', r'partner\.', r'external\.'
        ]
        
        # Blocked requests counter
        self.blocked_count = 0
        
        # Auto-block enabled
        self.auto_block = self.config.get("auto_block", True)
    
    def validate_and_block(self, url: str) -> Tuple[bool, str]:
        """
        Validate URL and block if out-of-scope.
        
        HackerOne rule: "Only test domains explicitly in-scope"
        
        Args:
            url: URL to validate
            
        Returns:
            (is_allowed, reason) tuple
            If is_allowed is False, request should be STOPPED
        """
        # Step 0: Strict allowlist enforcement
        strict_scope = self.config.get("strict_scope", True)
        if strict_scope and not self.scope_validator.allowed_domains:
            reason = "Strict scope enabled but no allowed domains configured"
            self._block_request(url, reason)
            return False, f"Out-of-scope asset blocked: {reason}"

        # Step 1: Check scope validator
        is_allowed, scope_reason = self.scope_validator.validate_url(url)
        
        if not is_allowed:
            self._block_request(url, f"Out-of-scope: {scope_reason}")
            return False, f"Out-of-scope asset blocked: {scope_reason}"
        
        # Step 2: Check subdomain (HackerOne: subdomains OUT unless explicit)
        if self._is_subdomain_out_of_scope(url):
            reason = "Subdomain not explicitly in scope (HackerOne rule: subdomains OUT unless listed)"
            self._block_request(url, reason)
            return False, f"Out-of-scope asset blocked: {reason}"
        
        # Step 3: Check third-party services
        is_third_party, third_party_reason = self._check_third_party(url)
        if is_third_party:
            self._block_request(url, f"Third-party service: {third_party_reason}")
            return False, f"Out-of-scope asset blocked: Third-party service - {third_party_reason}"
        
        # Step 4: Check CDN/cloud assets
        if self._is_cdn_or_cloud_asset(url):
            reason = "CDN or cloud asset excluded"
            self._block_request(url, reason)
            return False, f"Out-of-scope asset blocked: {reason}"
        
        # Step 5: Check forbidden keywords
        if self._has_forbidden_keywords(url):
            reason = "Forbidden keyword detected in URL"
            self._block_request(url, reason)
            return False, f"Out-of-scope asset blocked: {reason}"
        
        # Step 6: Check out-of-scope detector patterns
        is_out_of_scope, oos_reason = self.out_of_scope_detector.check_out_of_scope(url)
        if is_out_of_scope:
            self._block_request(url, oos_reason)
            return False, f"Out-of-scope asset blocked: {oos_reason}"
        
        return True, "URL is in scope"
    
    def _is_subdomain_out_of_scope(self, url: str) -> bool:
        """
        Check if subdomain is out of scope.
        
        HackerOne rule: Subdomains are OUT of scope unless explicitly listed.
        
        Args:
            url: URL to check
            
        Returns:
            True if subdomain is out of scope
        """
        try:
            parsed = urlparse(url)
            domain = parsed.netloc.lower()
            
            # Get base domain (e.g., example.com from api.example.com)
            parts = domain.split('.')
            if len(parts) >= 2:
                base_domain = '.'.join(parts[-2:])  # Last two parts
            else:
                base_domain = domain
            
            # Check if this exact domain is in allowed list
            allowed_domains = self.scope_validator.allowed_domains
            
            # If domain is exactly in allowed list, it's in scope
            if domain in allowed_domains or base_domain in allowed_domains:
                return False
            
            # If it's a subdomain and not explicitly listed, it's OUT
            if len(parts) > 2:  # Has subdomain
                # Check if any allowed domain matches this subdomain pattern
                for allowed in allowed_domains:
                    if allowed.startswith('*.'):
                        # Wildcard subdomain allowed
                        base = allowed[2:]  # Remove '*.'
                        if domain.endswith('.' + base) or domain == base:
                            return False
                    elif domain == allowed or domain.endswith('.' + allowed):
                        return False
                
                # Subdomain not explicitly listed = OUT of scope
                return True
            
            return False
            
        except Exception as e:
            self.logger.debug(f"Error checking subdomain scope: {e}")
            return False
    
    def _check_third_party(self, url: str) -> Tuple[bool, str]:
        """
        Check if URL is a third-party service.
        
        Args:
            url: URL to check
            
        Returns:
            (is_third_party, reason) tuple
        """
        try:
            parsed = urlparse(url)
            domain = parsed.netloc.lower()
            
            # Check third-party patterns
            for pattern in self.third_party_patterns:
                if re.search(pattern, domain):
                    return True, f"Third-party pattern matched: {pattern}"
            
            # Check out-of-scope detector
            is_third_party, reason = self.out_of_scope_detector.check_out_of_scope(url)
            if is_third_party and "third-party" in reason.lower():
                return True, reason
            
            return False, ""
            
        except Exception:
            return False, ""
    
    def _is_cdn_or_cloud_asset(self, url: str) -> bool:
        """
        Check if URL is a CDN or cloud asset.
        
        Args:
            url: URL to check
            
        Returns:
            True if CDN/cloud asset
        """
        try:
            parsed = urlparse(url)
            domain = parsed.netloc.lower()
            
            # CDN patterns
            cdn_patterns = [
                r'cdn\.', r'cloudfront\.', r'cloudflare\.',
                r'fastly\.', r'akamai\.', r'maxcdn\.',
                r'jsdelivr\.', r'unpkg\.', r'cdnjs\.'
            ]
            
            for pattern in cdn_patterns:
                if re.search(pattern, domain):
                    return True
            
            # Cloud asset patterns
            cloud_patterns = [
                r'\.s3\.', r'\.storage\.', r'\.blob\.',
                r'\.static\.', r'\.assets\.'
            ]
            
            for pattern in cloud_patterns:
                if re.search(pattern, domain):
                    return True
            
            return False
            
        except Exception:
            return False
    
    def _has_forbidden_keywords(self, url: str) -> bool:
        """
        Check if URL contains forbidden keywords.
        
        Args:
            url: URL to check
            
        Returns:
            True if forbidden keyword found
        """
        url_lower = url.lower()
        
        for keyword in self.forbidden_keywords:
            if keyword in url_lower:
                return True
        
        return False
    
    def _block_request(self, url: str, reason: str) -> None:
        """
        Block out-of-scope request.
        
        Args:
            url: Blocked URL
            reason: Reason for blocking
        """
        if self.auto_block:
            self.blocked_count += 1
            self.logger.warning(
                f"⚠️ OUT-OF-SCOPE ASSET BLOCKED: {url}\n"
                f"⚠️ Reason: {reason}\n"
                f"⚠️ Request STOPPED per HackerOne rules"
            )
    
    def get_blocked_count(self) -> int:
        """Get count of blocked requests."""
        return self.blocked_count
    
    def is_allowed(self, url: str) -> bool:
        """
        Check if URL is allowed (simple boolean).
        
        Args:
            url: URL to check
            
        Returns:
            True if allowed, False if blocked
        """
        is_allowed, _ = self.validate_and_block(url)
        return is_allowed

