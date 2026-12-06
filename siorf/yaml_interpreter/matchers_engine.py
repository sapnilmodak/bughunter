"""
Matchers Engine - YAML matcher evaluation

Evaluates matchers (status-code, body contains, regex, time-delta) from YAML config.
Supports boolean logic (AND/OR/NOT). Zero hardcoded patterns.
"""

import re
from typing import Optional, Dict, Any, List
from dataclasses import dataclass

from siorf.utils.logger import Logger
from siorf.utils.http_client import HTTPResponse


@dataclass
class MatchResult:
    """Represents a matcher evaluation result"""
    matcher_type: str
    matched: bool
    confidence: float  # 0.0-1.0
    extracted_value: Optional[Any] = None
    details: Optional[str] = None


class MatchersEngine:
    """
    Matchers engine for SIORF YAML tests.
    
    Evaluates all types of matchers from YAML configuration.
    Zero hardcoded patterns - all from YAML.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize matchers engine.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
    
    def evaluate_matchers(
        self,
        response: HTTPResponse,
        matchers_config: List[Dict[str, Any]]
    ) -> List[MatchResult]:
        """
        Evaluate all matchers against response.
        
        Args:
            response: HTTP response
            matchers_config: List of matcher configurations from YAML
            
        Returns:
            List of MatchResult instances
        """
        results = []
        
        for matcher_config in matchers_config:
            matcher_type = matcher_config.get("type", "status-code")
            
            try:
                if matcher_type == "status-code":
                    result = self.match_status_code(response.status_code, matcher_config)
                elif matcher_type == "body":
                    result = self.match_body_contains(response, matcher_config)
                elif matcher_type == "regex":
                    result = self.extract_regex(response, matcher_config)
                elif matcher_type == "time-delta":
                    result = self.match_time_delta(response.elapsed_time, matcher_config)
                elif matcher_type == "header":
                    result = self.match_header(response, matcher_config)
                elif matcher_type == "size":
                    result = self.match_size(response, matcher_config)
                else:
                    self.logger.warning(f"Unknown matcher type: {matcher_type}")
                    continue
                
                results.append(result)
            
            except Exception as e:
                self.logger.debug(f"Matcher evaluation failed: {e}")
                continue
        
        return results
    
    def match_status_code(
        self,
        status_code: int,
        matcher: Dict[str, Any]
    ) -> MatchResult:
        """
        Match status code.
        
        Args:
            status_code: Response status code
            matcher: Matcher configuration
            
        Returns:
            MatchResult instance
        """
        expected_statuses = matcher.get("status", [])
        
        if isinstance(expected_statuses, int):
            expected_statuses = [expected_statuses]
        elif isinstance(expected_statuses, str):
            # Parse range like "200-299" or single "200"
            if "-" in expected_statuses:
                start, end = expected_statuses.split("-", 1)
                expected_statuses = list(range(int(start), int(end) + 1))
            else:
                expected_statuses = [int(expected_statuses)]
        
        matched = status_code in expected_statuses
        confidence = 1.0 if matched else 0.0
        
        return MatchResult(
            matcher_type="status-code",
            matched=matched,
            confidence=confidence,
            details=f"Status {status_code} {'in' if matched else 'not in'} {expected_statuses}"
        )
    
    def match_body_contains(
        self,
        response: HTTPResponse,
        matcher: Dict[str, Any]
    ) -> MatchResult:
        """
        Match body contains patterns.
        
        Args:
            response: HTTP response
            matcher: Matcher configuration
            
        Returns:
            MatchResult instance
        """
        try:
            body_text = response.body.decode('utf-8', errors='ignore')
        except Exception:
            body_text = ""
        
        patterns = matcher.get("contains", [])
        if isinstance(patterns, str):
            patterns = [patterns]
        
        matched_count = 0
        matched_patterns = []
        
        for pattern in patterns:
            if pattern.lower() in body_text.lower():
                matched_count += 1
                matched_patterns.append(pattern)
        
        # Match if any pattern found (OR logic)
        # Or match if all patterns found (AND logic) - configurable
        match_all = matcher.get("match_all", False)
        
        if match_all:
            matched = matched_count == len(patterns)
        else:
            matched = matched_count > 0
        
        confidence = matched_count / len(patterns) if patterns else 0.0
        
        return MatchResult(
            matcher_type="body",
            matched=matched,
            confidence=confidence,
            details=f"Found {matched_count}/{len(patterns)} patterns: {matched_patterns}"
        )
    
    def extract_regex(
        self,
        response: HTTPResponse,
        matcher: Dict[str, Any]
    ) -> MatchResult:
        """
        Extract value using regex.
        
        Args:
            response: HTTP response
            matcher: Matcher configuration
            
        Returns:
            MatchResult instance
        """
        try:
            body_text = response.body.decode('utf-8', errors='ignore')
        except Exception:
            body_text = ""
        
        pattern = matcher.get("pattern", "")
        name = matcher.get("name", "extracted")
        
        if not pattern:
            return MatchResult(
                matcher_type="regex",
                matched=False,
                confidence=0.0,
                details="No pattern provided"
            )
        
        try:
            regex = re.compile(pattern, re.IGNORECASE | re.MULTILINE | re.DOTALL)
            match_obj = regex.search(body_text)
            
            if match_obj:
                # Extract first capture group if exists, else full match
                extracted = match_obj.group(1) if match_obj.lastindex else match_obj.group(0)
                
                return MatchResult(
                    matcher_type="regex",
                    matched=True,
                    confidence=1.0,
                    extracted_value=extracted,
                    details=f"Extracted {name}: {extracted[:50]}"
                )
            else:
                return MatchResult(
                    matcher_type="regex",
                    matched=False,
                    confidence=0.0,
                    details=f"Pattern not found: {pattern}"
                )
        
        except re.error as e:
            self.logger.debug(f"Invalid regex pattern: {pattern}, error: {e}")
            return MatchResult(
                matcher_type="regex",
                matched=False,
                confidence=0.0,
                details=f"Invalid regex: {e}"
            )
    
    def match_time_delta(
        self,
        elapsed_time: float,
        matcher: Dict[str, Any]
    ) -> MatchResult:
        """
        Match time delta.
        
        Args:
            elapsed_time: Response elapsed time in seconds
            matcher: Matcher configuration
            
        Returns:
            MatchResult instance
        """
        condition = matcher.get("condition", "> 0")
        threshold = matcher.get("threshold", 5.0)
        
        # Parse condition
        matched = False
        
        if ">" in condition:
            threshold_value = float(threshold)
            matched = elapsed_time > threshold_value
        elif "<" in condition:
            threshold_value = float(threshold)
            matched = elapsed_time < threshold_value
        elif ">=" in condition:
            threshold_value = float(threshold)
            matched = elapsed_time >= threshold_value
        elif "<=" in condition:
            threshold_value = float(threshold)
            matched = elapsed_time <= threshold_value
        elif "==" in condition or "=" in condition:
            threshold_value = float(threshold)
            # Allow small tolerance for timing
            matched = abs(elapsed_time - threshold_value) < 0.1
        else:
            # Default: greater than threshold
            matched = elapsed_time > float(threshold)
        
        # Calculate confidence based on how far from threshold
        if matched:
            confidence = min(1.0, elapsed_time / max(threshold, 1.0))
        else:
            confidence = 0.0
        
        return MatchResult(
            matcher_type="time-delta",
            matched=matched,
            confidence=confidence,
            details=f"Time {elapsed_time}s {condition} {threshold}s"
        )
    
    def match_header(
        self,
        response: HTTPResponse,
        matcher: Dict[str, Any]
    ) -> MatchResult:
        """
        Match header value.
        
        Args:
            response: HTTP response
            matcher: Matcher configuration
            
        Returns:
            MatchResult instance
        """
        header_name = matcher.get("header", "")
        expected_value = matcher.get("value", "")
        contains = matcher.get("contains", "")
        
        header_value = response.headers.get(header_name, "")
        
        if not header_value:
            return MatchResult(
                matcher_type="header",
                matched=False,
                confidence=0.0,
                details=f"Header {header_name} not found"
            )
        
        if expected_value:
            matched = header_value == expected_value
        elif contains:
            matched = contains.lower() in header_value.lower()
        else:
            # Just check if header exists
            matched = True
        
        confidence = 1.0 if matched else 0.0
        
        return MatchResult(
            matcher_type="header",
            matched=matched,
            confidence=confidence,
            details=f"Header {header_name}: {header_value}"
        )
    
    def match_size(
        self,
        response: HTTPResponse,
        matcher: Dict[str, Any]
    ) -> MatchResult:
        """
        Match response size.
        
        Args:
            response: HTTP response
            matcher: Matcher configuration
            
        Returns:
            MatchResult instance
        """
        response_size = len(response.body)
        condition = matcher.get("condition", "> 0")
        threshold = matcher.get("threshold", 0)
        
        matched = False
        
        if ">" in condition:
            matched = response_size > threshold
        elif "<" in condition:
            matched = response_size < threshold
        elif ">=" in condition:
            matched = response_size >= threshold
        elif "<=" in condition:
            matched = response_size <= threshold
        else:
            matched = response_size > threshold
        
        confidence = 1.0 if matched else 0.0
        
        return MatchResult(
            matcher_type="size",
            matched=matched,
            confidence=confidence,
            details=f"Size {response_size} bytes {condition} {threshold} bytes"
        )
    
    def evaluate_boolean_logic(
        self,
        results: List[MatchResult],
        logic: str = "AND"
    ) -> MatchResult:
        """
        Evaluate boolean logic on matcher results.
        
        Args:
            results: List of MatchResult instances
            logic: Logic operator (AND, OR, NOT)
            
        Returns:
            Combined MatchResult
        """
        if not results:
            return MatchResult(
                matcher_type="boolean",
                matched=False,
                confidence=0.0
            )
        
        logic_upper = logic.upper()
        
        if logic_upper == "AND":
            matched = all(r.matched for r in results)
            confidence = sum(r.confidence for r in results) / len(results) if results else 0.0
        elif logic_upper == "OR":
            matched = any(r.matched for r in results)
            confidence = max(r.confidence for r in results) if results else 0.0
        elif logic_upper == "NOT":
            # NOT logic: all must be false
            matched = not any(r.matched for r in results)
            confidence = 1.0 - (sum(r.confidence for r in results) / len(results)) if results else 0.0
        else:
            # Default to AND
            matched = all(r.matched for r in results)
            confidence = sum(r.confidence for r in results) / len(results) if results else 0.0
        
        return MatchResult(
            matcher_type="boolean",
            matched=matched,
            confidence=confidence,
            details=f"{logic} logic: {matched}"
        )

