"""
Sensitive Data Detector - Auto-stop on sensitive data detection

Detects sensitive data in responses and automatically stops testing
per HackerOne guidelines.
"""

import re
from typing import Tuple, List, Optional, Dict, Any

from siorf.utils.logger import Logger


class SensitiveDataDetector:
    """
    Detects sensitive data in responses.
    
    Per HackerOne rules: Stop testing immediately if sensitive data is found
    and report it.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize sensitive data detector.
        
        Args:
            config: Optional configuration dictionary
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        
        # Detection patterns
        self.patterns = [
            # Passwords
            (r'password["\s:=]+([^\s"<>{}\[\]]+)', 'password'),
            (r'passwd["\s:=]+([^\s"<>{}\[\]]+)', 'password'),
            (r'pwd["\s:=]+([^\s"<>{}\[\]]+)', 'password'),
            
            # Email addresses
            (r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b', 'email'),
            (r'email["\s:=]+([^\s"<>{}\[\]]+@[^\s"<>{}\[\]]+)', 'email'),
            (r'e[_-]?mail["\s:=]+([^\s"<>{}\[\]]+@[^\s"<>{}\[\]]+)', 'email'),
            
            # API Keys
            (r'api[_-]?key["\s:=]+([^\s"<>{}\[\]]+)', 'api_key'),
            (r'apikey["\s:=]+([^\s"<>{}\[\]]+)', 'api_key'),
            (r'access[_-]?key["\s:=]+([^\s"<>{}\[\]]+)', 'api_key'),
            (r'secret[_-]?key["\s:=]+([^\s"<>{}\[\]]+)', 'api_key'),
            
            # Secrets
            (r'secret["\s:=]+([^\s"<>{}\[\]]+)', 'secret'),
            (r'token["\s:=]+([^\s"<>{}\[\]]+)', 'token'),
            (r'auth[_-]?token["\s:=]+([^\s"<>{}\[\]]+)', 'token'),
            (r'session[_-]?cookie["\s:=]+([^\s"<>{}\[\]]+)', 'session_cookie'),
            (r'sessionid["\s:=]+([^\s"<>{}\[\]]+)', 'session_cookie'),
            
            # Credit Cards
            (r'\b\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b', 'credit_card'),
            (r'credit[_-]?card["\s:=]+([^\s"<>{}\[\]]+)', 'credit_card'),
            
            # SSN
            (r'\b\d{3}-\d{2}-\d{4}\b', 'ssn'),
            (r'ssn["\s:=]+([^\s"<>{}\[\]]+)', 'ssn'),
            (r'social[_-]?security["\s:=]+([^\s"<>{}\[\]]+)', 'ssn'),
            
            # Government IDs (Driver's License, Passport, etc.)
            (r'driver[_-]?license["\s:=]+([^\s"<>{}\[\]]+)', 'gov_id'),
            (r'dl[_-]?number["\s:=]+([^\s"<>{}\[\]]+)', 'gov_id'),
            (r'passport[_-]?number["\s:=]+([^\s"<>{}\[\]]+)', 'gov_id'),
            (r'gov[_-]?id["\s:=]+([^\s"<>{}\[\]]+)', 'gov_id'),
            
            # Address (street address patterns)
            (r'\d+\s+[A-Za-z0-9\s]+(?:Street|St|Avenue|Ave|Road|Rd|Drive|Dr|Lane|Ln|Boulevard|Blvd|Court|Ct|Place|Pl)', 'address'),
            (r'address["\s:=]+([^\s"<>{}\[\]]{10,})', 'address'),
            
            # AWS Credentials
            (r'AWS_ACCESS_KEY_ID["\s:=]+([^\s"<>{}\[\]]+)', 'aws_credentials'),
            (r'AWS_SECRET_ACCESS_KEY["\s:=]+([^\s"<>{}\[\]]+)', 'aws_credentials'),
            (r'AKIA[0-9A-Z]{16}', 'aws_credentials'),  # AWS access key pattern
            
            # Database credentials
            (r'database[_-]?password["\s:=]+([^\s"<>{}\[\]]+)', 'db_credentials'),
            (r'db[_-]?pass["\s:=]+([^\s"<>{}\[\]]+)', 'db_credentials'),
        ]
        
        # Compile patterns
        self.compiled_patterns = [
            (re.compile(pattern, re.IGNORECASE), data_type)
            for pattern, data_type in self.patterns
        ]
        
        # Auto-stop configuration
        self.auto_stop = self.config.get("auto_stop_on_detection", True)
        self.report_immediately = self.config.get("report_immediately", True)
    
    def detect(self, content: str, url: Optional[str] = None) -> Tuple[bool, str, str]:
        """
        Detect sensitive data in content.
        
        Args:
            content: Response content to check
            url: Optional URL for context
            
        Returns:
            (detected, data_type, reason) tuple
        """
        content_lower = content.lower()
        
        for pattern, data_type in self.compiled_patterns:
            matches = pattern.findall(content)
            if matches:
                # Filter out false positives (common words, empty matches)
                valid_matches = [
                    m for m in matches 
                    if m and len(m) > 3 and not self._is_false_positive(m, data_type)
                ]
                
                if valid_matches:
                    reason = f"Sensitive data detected: {data_type} (found {len(valid_matches)} instances)"
                    self.logger.critical(f"SENSITIVE DATA DETECTED: {reason} at {url or 'unknown'}")
                    return True, data_type, reason
        
        return False, "", ""
    
    def _is_false_positive(self, match: str, data_type: str) -> bool:
        """
        Check if match is likely a false positive.
        
        Args:
            match: Matched string
            data_type: Type of sensitive data
            
        Returns:
            True if likely false positive
        """
        # Common false positives
        false_positives = [
            'password', 'passwd', 'pwd',  # Just the word "password"
            'api', 'key', 'secret', 'token',  # Just keywords
            'example', 'test', 'demo', 'sample',  # Test data
            'null', 'none', 'undefined',  # Programming values
        ]
        
        match_lower = match.lower().strip()
        
        # If it's just a keyword, likely false positive
        if match_lower in false_positives:
            return True
        
        # If too short, likely false positive
        if len(match_lower) < 4:
            return True
        
        return False
    
    def should_stop_testing(self, content: str, url: Optional[str] = None) -> Tuple[bool, str]:
        """
        Determine if testing should stop due to sensitive data.
        
        Args:
            content: Response content
            url: Optional URL for context
            
        Returns:
            (should_stop, reason) tuple
        """
        if not self.auto_stop:
            return False, ""
        
        detected, data_type, reason = self.detect(content, url)
        
        if detected:
            return True, reason
        
        return False, ""
    
    def get_detection_report(self, content: str, url: str) -> Optional[Dict[str, Any]]:
        """
        Generate detection report for sensitive data.
        
        Args:
            content: Response content
            url: URL where data was found
            
        Returns:
            Report dictionary or None
        """
        detected, data_type, reason = self.detect(content, url)
        
        if not detected:
            return None
        
        return {
            "type": "sensitive_data_detection",
            "data_type": data_type,
            "reason": reason,
            "url": url,
            "action_required": "STOP_TESTING_IMMEDIATELY",
            "contact": "support@hackerone.com",
            "note": "Per HackerOne rules: Stop testing immediately if sensitive data is encountered"
        }

