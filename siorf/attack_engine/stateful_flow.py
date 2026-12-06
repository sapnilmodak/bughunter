"""
Stateful Flow - Stateful attack flow management

Manages state across multiple requests for stateful attacks.
Zero hardcoded state management - all adaptive.
"""

from typing import Optional, Dict, Any, List
from dataclasses import dataclass, field

from siorf.utils.logger import Logger
from siorf.utils.http_client import HTTPResponse


@dataclass
class FlowState:
    """Represents flow state"""
    session_id: Optional[str] = None
    cookies: Dict[str, str] = field(default_factory=dict)
    tokens: Dict[str, str] = field(default_factory=dict)
    headers: Dict[str, str] = field(default_factory=dict)
    context: Dict[str, Any] = field(default_factory=dict)


class StatefulFlow:
    """
    Stateful attack flow manager for SIORF.
    
    Manages state across multiple requests.
    Zero hardcoded state management.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize stateful flow.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        self.state = FlowState()
    
    async def execute_step(
        self,
        step: Dict[str, Any],
        state: FlowState,
        http_client: Any
    ) -> HTTPResponse:
        """
        Execute step with state management.
        
        Args:
            step: Step configuration
            state: Current flow state
            step: HTTP client instance
            
        Returns:
            HTTP response
        """
        # Build request with state
        method = step.get("method", "GET")
        url = step.get("url", "")
        headers = step.get("headers", {})
        data = step.get("data", {})
        
        # Merge state into request
        headers.update(state.headers)
        
        # Add cookies
        if state.cookies:
            cookie_header = "; ".join([f"{k}={v}" for k, v in state.cookies.items()])
            headers["Cookie"] = cookie_header
        
        # Add tokens (CSRF, etc.)
        for token_name, token_value in state.tokens.items():
            if token_name.lower() == "csrf_token":
                headers["X-CSRF-Token"] = token_value
                if data:
                    data["csrf_token"] = token_value
        
        # Execute request
        if method.upper() == "GET":
            response = await http_client.get(
                url,
                headers=headers,
                session_id=state.session_id
            )
        else:
            response = await http_client.post(
                url,
                data=data,
                headers=headers,
                session_id=state.session_id
            )
        
        # Update state from response
        updated_state = self.update_state(state, response)
        
        return response
    
    def update_state(
        self,
        state: FlowState,
        response: HTTPResponse
    ) -> FlowState:
        """
        Update state from response.
        
        Args:
            state: Current state
            response: HTTP response
            
        Returns:
            Updated state
        """
        # Extract cookies
        if hasattr(response, 'cookies'):
            state.cookies.update(dict(response.cookies))
        
        # Extract Set-Cookie headers
        set_cookies = response.headers.get("Set-Cookie", "")
        if isinstance(set_cookies, str):
            for cookie_str in set_cookies.split(','):
                if '=' in cookie_str:
                    parts = cookie_str.split(';')[0].strip()
                    if '=' in parts:
                        key, value = parts.split('=', 1)
                        state.cookies[key.strip()] = value.strip()
        
        # Extract tokens from response body
        if hasattr(response, 'text'):
            text = response.text()
            tokens = self._extract_tokens(text)
            state.tokens.update(tokens)
        
        # Extract session ID if present
        if "session" in state.cookies:
            state.session_id = state.cookies.get("session")
        
        return state
    
    def _extract_tokens(self, text: str) -> Dict[str, str]:
        """
        Extract tokens from response text (algorithmic).
        
        Args:
            text: Response text
            
        Returns:
            Dictionary of token_name -> token_value
        """
        tokens = {}
        
        import re
        
        # Extract CSRF tokens
        csrf_patterns = [
            r'name=["\']csrf[_-]?token["\']\s+value=["\']([^"\']+)["\']',
            r'csrf[_-]?token["\']?\s*[:=]\s*["\']?([a-zA-Z0-9+/=]+)',
            r'_token["\']?\s*[:=]\s*["\']?([a-zA-Z0-9+/=]+)'
        ]
        
        for pattern in csrf_patterns:
            matches = re.finditer(pattern, text, re.IGNORECASE)
            for match in matches:
                token_value = match.group(1)
                if len(token_value) > 10:
                    tokens["csrf_token"] = token_value
                    break
        
        # Extract session tokens
        session_patterns = [
            r'session[_-]?id["\']?\s*[:=]\s*["\']?([a-zA-Z0-9+/=]+)',
            r'session["\']?\s*[:=]\s*["\']?([a-zA-Z0-9+/=]+)'
        ]
        
        for pattern in session_patterns:
            matches = re.finditer(pattern, text, re.IGNORECASE)
            for match in matches:
                token_value = match.group(1)
                if len(token_value) > 10:
                    tokens["session_token"] = token_value
                    break
        
        return tokens
    
    def reset_state(self):
        """Reset flow state."""
        self.state = FlowState()
    
    def get_state(self) -> FlowState:
        """Get current state."""
        return self.state

