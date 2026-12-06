"""
Variable Resolver - YAML variable resolution

Resolves variables like {{BaseURL}}, {{path}}, {{payload}} in YAML templates.
Supports variable extraction from responses and nested variables.
Zero hardcoded patterns - all inferred algorithmically.
"""

import re
import time
import random
import string
from typing import Optional, Dict, Any, List
from urllib.parse import urlparse

from siorf.utils.logger import Logger
from siorf.utils.http_client import HTTPResponse


class VariableResolver:
    """
    Variable resolver for SIORF YAML tests.
    
    Resolves variables in templates and extracts variables from responses.
    Zero hardcoded patterns - all algorithmic.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize variable resolver.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        
        # Variable storage
        self.variables: Dict[str, Any] = {}
        
        # Built-in variable generators
        self.generators = {
            "random": self._generate_random,
            "timestamp": self._generate_timestamp,
            "uuid": self._generate_uuid,
            "random_int": self._generate_random_int,
            "random_string": self._generate_random_string
        }
    
    def resolve_variables(
        self,
        template: str,
        context: Optional[Dict[str, Any]] = None
    ) -> str:
        """
        Resolve all variables in template.
        
        Args:
            template: Template string with variables {{var}}
            context: Context dictionary with variable values
            
        Returns:
            Resolved string
        """
        if not template:
            return template
        
        # Update variables from context
        if context:
            self.variables.update(context)
        
        # Find all variable patterns {{var}} or {{var.subvar}}
        pattern = r'\{\{([^}]+)\}\}'
        matches = re.finditer(pattern, template)
        
        resolved = template
        for match in reversed(list(matches)):  # Reverse to maintain positions
            var_expr = match.group(1).strip()
            var_value = self._resolve_variable_expression(var_expr)
            
            if var_value is not None:
                resolved = resolved[:match.start()] + str(var_value) + resolved[match.end():]
            else:
                self.logger.warning(f"Variable {var_expr} not found, leaving as-is")
        
        return resolved
    
    def _resolve_variable_expression(self, expr: str) -> Optional[str]:
        """
        Resolve a variable expression.
        
        Args:
            expr: Variable expression (e.g., "BaseURL", "random", "step1.token")
            
        Returns:
            Resolved value or None
        """
        # Handle nested variables (step1.token, response.body)
        if '.' in expr:
            parts = expr.split('.')
            base_var = parts[0]
            path = '.'.join(parts[1:])
            
            # Get base variable
            base_value = self.get_variable(base_var)
            if base_value is None:
                return None
            
            # Navigate nested structure
            return self._navigate_nested(base_value, path)
        
        # Check if it's a generator function
        if expr in self.generators:
            return self.generators[expr]()
        
        # Check stored variables
        return self.get_variable(expr)
    
    def _navigate_nested(self, obj: Any, path: str) -> Optional[Any]:
        """
        Navigate nested structure (dict/list/object).
        
        Args:
            obj: Object to navigate
            path: Path like "token" or "body.data.id"
            
        Returns:
            Value at path or None
        """
        parts = path.split('.')
        current = obj
        
        for part in parts:
            if isinstance(current, dict):
                current = current.get(part)
            elif isinstance(current, list):
                try:
                    index = int(part)
                    current = current[index] if 0 <= index < len(current) else None
                except ValueError:
                    return None
            elif hasattr(current, part):
                current = getattr(current, part)
            else:
                return None
            
            if current is None:
                return None
        
        return current
    
    def extract_variables(
        self,
        response: HTTPResponse,
        extractors: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """
        Extract variables from response using extractors.
        
        Args:
            response: HTTP response
            extractors: List of extractor configurations
            
        Returns:
            Dictionary of extracted variables
        """
        extracted = {}
        
        try:
            response_text = response.body.decode('utf-8', errors='ignore')
        except Exception:
            response_text = ""
        
        for extractor in extractors:
            extractor_type = extractor.get("type", "regex")
            var_name = extractor.get("name", "extracted")
            
            if extractor_type == "regex":
                pattern = extractor.get("pattern", "")
                if pattern:
                    value = self._extract_regex(response_text, pattern)
                    if value:
                        extracted[var_name] = value
            
            elif extractor_type == "json":
                json_path = extractor.get("path", "")
                if json_path:
                    value = self._extract_json(response, json_path)
                    if value:
                        extracted[var_name] = value
            
            elif extractor_type == "header":
                header_name = extractor.get("header", "")
                if header_name:
                    value = response.headers.get(header_name)
                    if value:
                        extracted[var_name] = value
            
            elif extractor_type == "cookie":
                cookie_name = extractor.get("cookie", "")
                if cookie_name:
                    # Extract from Set-Cookie header
                    set_cookies = response.headers.get("Set-Cookie", "")
                    if isinstance(set_cookies, str):
                        for cookie_str in set_cookies.split(','):
                            if f"{cookie_name}=" in cookie_str:
                                parts = cookie_str.split(';')[0].strip()
                                if '=' in parts:
                                    _, value = parts.split('=', 1)
                                    extracted[var_name] = value
                                    break
        
        # Store extracted variables
        for name, value in extracted.items():
            self.set_variable(name, value)
        
        return extracted
    
    def _extract_regex(self, text: str, pattern: str) -> Optional[str]:
        """
        Extract value using regex.
        
        Args:
            text: Text to search
            pattern: Regex pattern (with capture group)
            
        Returns:
            Extracted value or None
        """
        try:
            match = re.search(pattern, text, re.IGNORECASE | re.MULTILINE | re.DOTALL)
            if match:
                # Return first capture group if exists, else full match
                return match.group(1) if match.lastindex else match.group(0)
        except re.error as e:
            self.logger.debug(f"Invalid regex pattern: {pattern}, error: {e}")
        
        return None
    
    def _extract_json(self, response: HTTPResponse, json_path: str) -> Optional[Any]:
        """
        Extract value from JSON response.
        
        Args:
            response: HTTP response
            json_path: JSON path (e.g., "data.token", "users[0].id")
            
        Returns:
            Extracted value or None
        """
        try:
            import json
            data = json.loads(response.body.decode('utf-8', errors='ignore'))
            return self._navigate_nested(data, json_path)
        except Exception as e:
            self.logger.debug(f"JSON extraction failed: {e}")
        
        return None
    
    def set_variable(self, name: str, value: Any) -> None:
        """
        Set variable value.
        
        Args:
            name: Variable name
            value: Variable value
        """
        self.variables[name] = value
        self.logger.debug(f"Set variable {name} = {value}")
    
    def get_variable(self, name: str) -> Optional[Any]:
        """
        Get variable value.
        
        Args:
            name: Variable name
            
        Returns:
            Variable value or None
        """
        return self.variables.get(name)
    
    def set_base_url(self, url: str) -> None:
        """
        Set BaseURL variable from target URL.
        
        Args:
            url: Target URL
        """
        parsed = urlparse(url)
        base_url = f"{parsed.scheme}://{parsed.netloc}"
        self.set_variable("BaseURL", base_url)
        self.set_variable("Host", parsed.netloc)
        self.set_variable("Scheme", parsed.scheme)
    
    def set_path(self, path: str) -> None:
        """
        Set path variable.
        
        Args:
            path: Endpoint path
        """
        self.set_variable("path", path)
    
    def set_payload(self, payload: str) -> None:
        """
        Set payload variable.
        
        Args:
            payload: Payload value
        """
        self.set_variable("payload", payload)
    
    def clear_variables(self) -> None:
        """Clear all variables."""
        self.variables.clear()
    
    def get_all_variables(self) -> Dict[str, Any]:
        """
        Get all variables.
        
        Returns:
            Dictionary of all variables
        """
        return self.variables.copy()
    
    # Built-in generators
    def _generate_random(self) -> str:
        """Generate random string."""
        return ''.join(random.choices(string.ascii_letters + string.digits, k=10))
    
    def _generate_timestamp(self) -> str:
        """Generate current timestamp."""
        return str(int(time.time()))
    
    def _generate_uuid(self) -> str:
        """Generate UUID-like string."""
        import uuid
        return str(uuid.uuid4())
    
    def _generate_random_int(self, min_val: int = 1, max_val: int = 1000000) -> str:
        """Generate random integer."""
        return str(random.randint(min_val, max_val))
    
    def _generate_random_string(self, length: int = 10) -> str:
        """Generate random string."""
        return ''.join(random.choices(string.ascii_letters, k=length))

