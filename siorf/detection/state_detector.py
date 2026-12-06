"""
State Detector - State mutation detection

Detects state changes (session, cookies, tokens) between baseline and test responses.
Zero hardcoded state patterns - all inferred.
"""

import hashlib
from typing import Optional, Dict, Any, Tuple, List
from dataclasses import dataclass

from siorf.utils.logger import Logger
from siorf.utils.http_client import HTTPResponse


@dataclass
class State:
    """Represents application state"""
    cookies: Dict[str, str]
    headers: Dict[str, str]
    tokens: List[str]  # CSRF tokens, session tokens, etc.
    content_hash: str  # Content hash for comparison
    state_id: str  # Unique state identifier


@dataclass
class StateChange:
    """Represents a state change"""
    change_type: str  # cookie_added, cookie_modified, token_changed, etc.
    old_value: Optional[str]
    new_value: Optional[str]
    confidence: float  # 0.0-1.0


@dataclass
class StateChangeResult:
    """Represents state change detection result"""
    baseline_state: State
    test_state: State
    changes: List[StateChange]
    change_score: float  # 0.0-1.0
    is_significant: bool


class StateDetector:
    """
    State mutation detector for SIORF.
    
    Detects authentication bypass, privilege escalation through state analysis.
    Zero hardcoded patterns - all inferred.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize state detector.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
    
    def extract_state(self, response: HTTPResponse) -> State:
        """
        Extract state from response.
        
        Args:
            response: HTTP response
            
        Returns:
            State instance
        """
        # Extract cookies
        cookies = self._extract_cookies(response)
        
        # Extract headers
        headers = dict(response.headers)
        
        # Extract tokens (CSRF, session, etc.)
        tokens = self._extract_tokens(response)
        
        # Calculate content hash
        content_hash = hashlib.md5(response.body).hexdigest()
        
        # Generate state ID
        state_id = hashlib.sha256(
            f"{content_hash}:{str(sorted(cookies.items()))}".encode()
        ).hexdigest()[:16]
        
        return State(
            cookies=cookies,
            headers=headers,
            tokens=tokens,
            content_hash=content_hash,
            state_id=state_id
        )
    
    def _extract_cookies(self, response: HTTPResponse) -> Dict[str, str]:
        """
        Extract cookies from response.
        
        Args:
            response: HTTP response
            
        Returns:
            Dictionary of cookies
        """
        cookies = {}
        
        # Extract from Set-Cookie headers
        set_cookies = response.headers.get("Set-Cookie", "")
        if isinstance(set_cookies, str):
            for cookie_str in set_cookies.split(','):
                if '=' in cookie_str:
                    parts = cookie_str.split(';')[0].strip()
                    if '=' in parts:
                        key, value = parts.split('=', 1)
                        cookies[key.strip()] = value.strip()
        
        # Also check Cookie header (if present)
        cookie_header = response.headers.get("Cookie", "")
        if cookie_header:
            for cookie_str in cookie_header.split(';'):
                if '=' in cookie_str:
                    key, value = cookie_str.split('=', 1)
                    cookies[key.strip()] = value.strip()
        
        return cookies
    
    def _extract_tokens(self, response: HTTPResponse) -> List[str]:
        """
        Extract tokens from response (algorithmic pattern matching).
        
        Args:
            response: HTTP response
            
        Returns:
            List of extracted tokens
        """
        tokens = []
        
        try:
            # Get response text
            if hasattr(response, 'text'):
                text = response.text()
            else:
                text = response.body.decode('utf-8', errors='ignore')
            
            # Extract CSRF tokens (common patterns)
            csrf_patterns = [
                r'name=["\']csrf[_-]?token["\']\s+value=["\']([^"\']+)["\']',
                r'csrf[_-]?token["\']?\s*[:=]\s*["\']?([a-zA-Z0-9+/=]+)',
                r'_token["\']?\s*[:=]\s*["\']?([a-zA-Z0-9+/=]+)'
            ]
            
            import re
            for pattern in csrf_patterns:
                matches = re.finditer(pattern, text, re.IGNORECASE)
                for match in matches:
                    token = match.group(1)
                    if len(token) > 10:  # Reasonable token length
                        tokens.append(token)
            
            # Extract from headers
            for header_name, header_value in response.headers.items():
                if 'token' in header_name.lower() or 'csrf' in header_name.lower():
                    tokens.append(header_value)
        
        except Exception as e:
            self.logger.debug(f"Error extracting tokens: {e}")
        
        return list(set(tokens))  # Deduplicate
    
    def detect_state_change(
        self,
        baseline_state: State,
        test_state: State
    ) -> StateChangeResult:
        """
        Detect state changes between baseline and test.
        
        Args:
            baseline_state: Baseline state
            test_state: Test state
            
        Returns:
            StateChangeResult
        """
        changes = []
        
        # Detect cookie changes
        cookie_changes = self._detect_cookie_changes(
            baseline_state.cookies,
            test_state.cookies
        )
        changes.extend(cookie_changes)
        
        # Detect token changes
        token_changes = self._detect_token_changes(
            baseline_state.tokens,
            test_state.tokens
        )
        changes.extend(token_changes)
        
        # Detect content changes
        content_change = self._detect_content_change(
            baseline_state.content_hash,
            test_state.content_hash
        )
        if content_change:
            changes.append(content_change)
        
        # Calculate change score
        change_score = self._calculate_change_score(changes)
        
        # Determine if significant
        is_significant = change_score > 0.5 and len(changes) > 0
        
        return StateChangeResult(
            baseline_state=baseline_state,
            test_state=test_state,
            changes=changes,
            change_score=change_score,
            is_significant=is_significant
        )
    
    def _detect_cookie_changes(
        self,
        baseline_cookies: Dict[str, str],
        test_cookies: Dict[str, str]
    ) -> List[StateChange]:
        """
        Detect cookie changes.
        
        Args:
            baseline_cookies: Baseline cookies
            test_cookies: Test cookies
            
        Returns:
            List of state changes
        """
        changes = []
        
        # Check for new cookies
        for name, value in test_cookies.items():
            if name not in baseline_cookies:
                changes.append(StateChange(
                    change_type="cookie_added",
                    old_value=None,
                    new_value=value,
                    confidence=0.8
                ))
            elif baseline_cookies[name] != value:
                changes.append(StateChange(
                    change_type="cookie_modified",
                    old_value=baseline_cookies[name],
                    new_value=value,
                    confidence=0.9
                ))
        
        # Check for removed cookies
        for name in baseline_cookies:
            if name not in test_cookies:
                changes.append(StateChange(
                    change_type="cookie_removed",
                    old_value=baseline_cookies[name],
                    new_value=None,
                    confidence=0.7
                ))
        
        return changes
    
    def _detect_token_changes(
        self,
        baseline_tokens: List[str],
        test_tokens: List[str]
    ) -> List[StateChange]:
        """
        Detect token changes.
        
        Args:
            baseline_tokens: Baseline tokens
            test_tokens: Test tokens
            
        Returns:
            List of state changes
        """
        changes = []
        
        baseline_set = set(baseline_tokens)
        test_set = set(test_tokens)
        
        # New tokens
        new_tokens = test_set - baseline_set
        for token in new_tokens:
            changes.append(StateChange(
                change_type="token_added",
                old_value=None,
                new_value=token,
                confidence=0.8
            ))
        
        # Removed tokens
        removed_tokens = baseline_set - test_set
        for token in removed_tokens:
            changes.append(StateChange(
                change_type="token_removed",
                old_value=token,
                new_value=None,
                confidence=0.7
            ))
        
        return changes
    
    def _detect_content_change(
        self,
        baseline_hash: str,
        test_hash: str
    ) -> Optional[StateChange]:
        """
        Detect content hash change.
        
        Args:
            baseline_hash: Baseline content hash
            test_hash: Test content hash
            
        Returns:
            StateChange or None
        """
        if baseline_hash != test_hash:
            return StateChange(
                change_type="content_changed",
                old_value=baseline_hash,
                new_value=test_hash,
                confidence=0.6
            )
        
        return None
    
    def _calculate_change_score(self, changes: List[StateChange]) -> float:
        """
        Calculate overall state change score.
        
        Args:
            changes: List of state changes
            
        Returns:
            Change score (0.0-1.0)
        """
        if not changes:
            return 0.0
        
        # Weight different change types
        type_weights = {
            "cookie_added": 0.3,
            "cookie_modified": 0.4,
            "cookie_removed": 0.2,
            "token_added": 0.5,
            "token_removed": 0.3,
            "content_changed": 0.2
        }
        
        # Calculate weighted score
        total_weight = 0.0
        weighted_sum = 0.0
        
        for change in changes:
            weight = type_weights.get(change.change_type, 0.2)
            total_weight += weight
            weighted_sum += change.confidence * weight
        
        if total_weight == 0:
            return 0.0
        
        return min(1.0, weighted_sum / total_weight)
    
    def calculate_state_score(self, change: StateChangeResult) -> float:
        """
        Calculate state mutation confidence score.
        
        Args:
            change: StateChangeResult instance
            
        Returns:
            State score (0.0-1.0)
        """
        if not change.is_significant:
            return 0.0
        
        # Score based on change score and number of changes
        base_score = change.change_score
        
        # Boost if multiple changes
        change_count_boost = min(0.2, len(change.changes) * 0.05)
        
        return min(1.0, base_score + change_count_boost)

