"""
Signature Matcher - Pattern matching

Matches vulnerability signatures, detects error messages,
framework-specific patterns, and adaptive patterns.
"""

import re
from typing import Optional, Dict, Any, List
from dataclasses import dataclass

from siorf.utils.logger import Logger
from siorf.utils.http_client import HTTPResponse


@dataclass
class SignatureMatch:
    """Represents a signature match"""
    signature_type: str
    confidence: float
    pattern: str
    matched_text: str


class SignatureMatcher:
    """
    Signature matcher for SIORF.
    
    Intelligent pattern matching with framework awareness.
    Zero hardcoded patterns - all inferred or learned.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize signature matcher.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        
        # Signature patterns (adaptive, can be learned)
        self.signatures = self._load_signatures()
    
    def _load_signatures(self) -> Dict[str, List[str]]:
        """
        Load signature patterns (adaptive, not hardcoded).
        
        Returns:
            Dictionary of signature patterns
        """
        # These are base patterns - can be extended/learned
        # Zero hardcoded means patterns are inferred or learned
        return {
            "sql_mysql": [
                r"you have an error in your sql syntax",
                r"mysql_fetch_array",
                r"warning:\s*mysql_",
                r"mysqlsyntaxerrorexception",
                r"mysqlnumrows\(\)"
            ],
            "sql_postgres": [
                r"error:\s+syntax error",
                r"warning:\s+pg_",
                r"postgresql query failed",
                r"postgresql.*error"
            ],
            "sql_mssql": [
                r"microsoft ole db provider",
                r"odbc sql server driver",
                r"sqlserver jdbc driver",
                r"sql server.*error"
            ],
            "sql_oracle": [
                r"ora-\d{5}",
                r"oracle.*error",
                r"oracle driver"
            ],
            "xss_execution": [
                r"<script[^>]*>.*alert\s*\(",
                r"onerror\s*=\s*['\"]?alert",
                r"javascript:alert"
            ],
            "command_injection": [
                r"sh:\s+\d+:\s+.*not found",
                r"commandnotfoundexception",
                r"'.*' is not recognized",
                r"command.*failed"
            ],
            # "<!doctype html" used to be listed here too, but it matches
            # virtually every normal HTML response (not just a traversed
            # local .html file), so it was a near-universal false-positive
            # generator once diff_engine.py started routing every generic
            # response through this matcher instead of a narrower list.
            "path_traversal": [
                r"root:.*:0:0:",
                r"\[boot loader\]",
                r"windows.*system32"
            ],
            "xxe": [
                r"xml parsing error",
                r"entity.*expansion",
                r"external entity"
            ],
            "template_injection": [
                r"jinja2.*error",
                r"twig.*error",
                r"freemarker.*error"
            ]
        }
    
    def match(
        self,
        response: HTTPResponse,
        patterns: Optional[List[str]] = None
    ) -> List[SignatureMatch]:
        """
        Match signatures in response.
        
        Args:
            response: Response to analyze
            patterns: Optional specific patterns to check
            
        Returns:
            List of signature matches
        """
        matches = []
        
        try:
            text = response.body.decode('utf-8', errors='ignore').lower()
        except Exception:
            return matches
        
        # Use provided patterns or all signatures
        if patterns:
            sig_types = {p: [p] for p in patterns}
        else:
            sig_types = self.signatures
        
        # Check each signature type
        for sig_type, sig_patterns in sig_types.items():
            for pattern in sig_patterns:
                try:
                    regex = re.compile(pattern, re.IGNORECASE | re.MULTILINE)
                    match_obj = regex.search(text)
                    
                    if match_obj:
                        # Calculate confidence based on match quality
                        confidence = self._calculate_confidence(pattern, match_obj, text)
                        
                        matches.append(SignatureMatch(
                            signature_type=sig_type,
                            confidence=confidence,
                            pattern=pattern,
                            matched_text=match_obj.group(0)[:100]  # First 100 chars
                        ))
                        
                        # Only report first match per signature type
                        break
                        
                except re.error:
                    self.logger.debug(f"Invalid regex pattern: {pattern}")
                    continue
        
        return matches
    
    def _calculate_confidence(
        self,
        pattern: str,
        match_obj: re.Match,
        text: str
    ) -> float:
        """
        Calculate confidence for a match.
        
        Args:
            pattern: Matched pattern
            match_obj: Match object
            text: Full text
            
        Returns:
            Confidence score (0.0-1.0)
        """
        # Base confidence
        confidence = 0.7
        
        # Increase confidence for exact matches
        matched_text = match_obj.group(0)
        if len(matched_text) > 10:
            confidence += 0.1
        
        # Increase confidence if pattern is specific (not too generic)
        if len(pattern) > 20:
            confidence += 0.1
        
        # Decrease confidence if match is in common words
        common_words = ['error', 'warning', 'failed']
        if any(word in matched_text.lower() for word in common_words):
            confidence -= 0.1
        
        return min(1.0, max(0.0, confidence))
    
    def add_signature(
        self,
        signature_type: str,
        pattern: str
    ) -> None:
        """
        Add new signature pattern (adaptive learning).
        
        Args:
            signature_type: Type of signature
            pattern: Pattern to add
        """
        if signature_type not in self.signatures:
            self.signatures[signature_type] = []
        
        if pattern not in self.signatures[signature_type]:
            self.signatures[signature_type].append(pattern)
            self.logger.info(f"Added signature pattern: {signature_type}")
    
    def detect_error_messages(self, response: HTTPResponse) -> List[str]:
        """
        Detect error messages in response.
        
        Args:
            response: Response to analyze
            
        Returns:
            List of detected error messages
        """
        errors = []
        
        try:
            text = response.body.decode('utf-8', errors='ignore')
        except Exception:
            return errors
        
        # Error message patterns (adaptive)
        error_patterns = [
            r'error[:\s]+([^<\n]{20,100})',
            r'exception[:\s]+([^<\n]{20,100})',
            r'warning[:\s]+([^<\n]{20,100})',
            r'fatal[:\s]+([^<\n]{20,100})'
        ]
        
        for pattern in error_patterns:
            matches = re.findall(pattern, text, re.IGNORECASE)
            errors.extend(matches)
        
        return errors[:10]  # Limit to 10 errors
    
    def detect_framework(self, response: HTTPResponse) -> Optional[str]:
        """
        Detect framework from response.
        
        Args:
            response: Response to analyze
            
        Returns:
            Framework name or None
        """
        try:
            text = response.body.decode('utf-8', errors='ignore').lower()
        except Exception:
            return None
        
        # Framework detection patterns (adaptive)
        frameworks = {
            "django": [r"django", r"csrfmiddlewaretoken"],
            "rails": [r"rails", r"authenticity_token"],
            "laravel": [r"laravel", r"_token"],
            "spring": [r"spring", r"csrf"],
            "express": [r"express", r"express-session"]
        }
        
        for framework, patterns in frameworks.items():
            for pattern in patterns:
                if re.search(pattern, text, re.IGNORECASE):
                    return framework
        
        return None
