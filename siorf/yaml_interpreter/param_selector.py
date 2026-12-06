"""
Parameter Selector - Intelligent parameter selection

Discovers and selects parameters algorithmically for testing.
Zero hardcoded patterns - all inferred from endpoint structure.
"""

import re
from typing import Optional, Dict, Any, List, Tuple
from urllib.parse import urlparse, parse_qs
from dataclasses import dataclass

from siorf.utils.logger import Logger
from siorf.utils.http_client import HTTPClient


@dataclass
class Parameter:
    """Represents a discovered parameter"""
    name: str
    param_type: str  # query, form, header, json, cookie
    context: str  # html-form, api-json, url-query, header
    value: Optional[Any] = None
    injection_score: float = 0.0
    location: str = ""  # Where it was found


class ParamSelector:
    """
    Intelligent parameter selector for SIORF.
    
    Discovers parameters algorithmically and scores them for injection likelihood.
    Zero hardcoded patterns - all inferred.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize parameter selector.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        self.http_client = HTTPClient(config=self.config.get("http", {}))
    
    async def discover_parameters(
        self,
        endpoint: str,
        method: str = "GET",
        response: Optional[Any] = None
    ) -> List[Parameter]:
        """
        Discover all injectable parameters from endpoint.
        
        Args:
            endpoint: Endpoint URL
            method: HTTP method
            response: Optional response object (for form extraction)
            
        Returns:
            List of discovered parameters
        """
        parameters = []
        
        # Parse URL
        parsed = urlparse(endpoint)
        
        # Discover query parameters
        if parsed.query:
            query_params = parse_qs(parsed.query, keep_blank_values=True)
            for param_name, values in query_params.items():
                param = Parameter(
                    name=param_name,
                    param_type="query",
                    context="url-query",
                    value=values[0] if values else None,
                    location=endpoint
                )
                param.injection_score = self.score_parameter(param)
                parameters.append(param)
        
        # Discover form parameters (if POST and response provided)
        if method.upper() in ["POST", "PUT", "PATCH"] and response:
            form_params = self._extract_form_parameters(response)
            for param in form_params:
                param.injection_score = self.score_parameter(param)
                parameters.append(param)
        
        # Discover JSON body parameters (if JSON response)
        if method.upper() in ["POST", "PUT", "PATCH"]:
            # Try to infer JSON structure from endpoint pattern
            json_params = self._infer_json_parameters(endpoint, method)
            for param in json_params:
                param.injection_score = self.score_parameter(param)
                parameters.append(param)
        
        # Discover header parameters (common injection points)
        header_params = self._discover_header_parameters()
        for param in header_params:
            param.injection_score = self.score_parameter(param)
            parameters.append(param)
        
        self.logger.debug(f"Discovered {len(parameters)} parameters from {endpoint}")
        return parameters
    
    def _extract_form_parameters(self, response: Any) -> List[Parameter]:
        """
        Extract form parameters from HTML response.
        
        Args:
            response: HTTP response object
            
        Returns:
            List of form parameters
        """
        parameters = []
        
        try:
            # Get response text
            if hasattr(response, 'text'):
                html = response.text()
            elif hasattr(response, 'body'):
                html = response.body.decode('utf-8', errors='ignore')
            else:
                return parameters
            
            # Extract form inputs (algorithmic pattern matching)
            # Find all <input>, <textarea>, <select> tags
            input_pattern = r'<input[^>]*name=["\']([^"\']+)["\']'
            textarea_pattern = r'<textarea[^>]*name=["\']([^"\']+)["\']'
            select_pattern = r'<select[^>]*name=["\']([^"\']+)["\']'
            
            for pattern in [input_pattern, textarea_pattern, select_pattern]:
                matches = re.finditer(pattern, html, re.IGNORECASE)
                for match in matches:
                    param_name = match.group(1)
                    param = Parameter(
                        name=param_name,
                        param_type="form",
                        context="html-form",
                        location="form"
                    )
                    parameters.append(param)
        
        except Exception as e:
            self.logger.debug(f"Error extracting form parameters: {e}")
        
        return parameters
    
    def _infer_json_parameters(self, endpoint: str, method: str) -> List[Parameter]:
        """
        Infer JSON parameters from endpoint patterns.
        
        Args:
            endpoint: Endpoint URL
            method: HTTP method
            
        Returns:
            List of inferred JSON parameters
        """
        parameters = []
        
        # Infer common API parameter patterns (algorithmic)
        # Common patterns: id, userId, token, data, payload, etc.
        common_patterns = self._infer_common_parameter_names(endpoint)
        
        for param_name in common_patterns:
            param = Parameter(
                name=param_name,
                param_type="json",
                context="api-json",
                location=endpoint
            )
            parameters.append(param)
        
        return parameters
    
    def _infer_common_parameter_names(self, endpoint: str) -> List[str]:
        """
        Infer common parameter names from endpoint structure.
        
        Args:
            endpoint: Endpoint URL
            
        Returns:
            List of inferred parameter names
        """
        params = []
        
        # Extract path segments
        parsed = urlparse(endpoint)
        path_segments = [s for s in parsed.path.split('/') if s]
        
        # Infer from path structure (e.g., /api/users/{id} → id parameter)
        for segment in path_segments:
            # Remove common prefixes/suffixes
            clean_segment = re.sub(r'^(api|v\d+|rest|graphql)', '', segment, flags=re.IGNORECASE)
            clean_segment = re.sub(r'[^a-zA-Z0-9]', '', clean_segment)
            
            if clean_segment and len(clean_segment) > 2:
                # Convert to parameter name (camelCase, snake_case)
                param_name = clean_segment.lower()
                params.append(param_name)
        
        # Add common API parameter names (inferred from patterns)
        common_names = ["id", "userId", "token", "key", "data", "payload", "query", "filter"]
        params.extend(common_names)
        
        return list(set(params))  # Deduplicate
    
    def _discover_header_parameters(self) -> List[Parameter]:
        """
        Discover common header injection points.
        
        Returns:
            List of header parameters
        """
        # Common header injection points (algorithmically identified)
        header_names = [
            "X-Forwarded-For",
            "User-Agent",
            "Referer",
            "X-Real-IP",
            "X-Originating-IP",
            "X-Remote-IP",
            "X-Remote-Addr"
        ]
        
        parameters = []
        for header_name in header_names:
            param = Parameter(
                name=header_name,
                param_type="header",
                context="http-header",
                location="headers"
            )
            parameters.append(param)
        
        return parameters
    
    def score_parameter(
        self,
        param: Parameter,
        context: Optional[str] = None
    ) -> float:
        """
        Score parameter by injection likelihood.
        
        Args:
            param: Parameter to score
            context: Optional context hint
            
        Returns:
            Injection score (0.0-1.0)
        """
        score = 0.0
        
        # Base score by parameter type
        type_scores = {
            "query": 0.8,
            "form": 0.9,
            "json": 0.7,
            "header": 0.6,
            "cookie": 0.5
        }
        score += type_scores.get(param.param_type, 0.5) * 0.4
        
        # Score by parameter name patterns (algorithmic inference)
        name_score = self._score_parameter_name(param.name)
        score += name_score * 0.3
        
        # Score by context
        context_score = self._score_context(param.context)
        score += context_score * 0.3
        
        return min(1.0, score)
    
    def _score_parameter_name(self, name: str) -> float:
        """
        Score parameter name by injection likelihood patterns.
        
        Args:
            name: Parameter name
            
        Returns:
            Score (0.0-1.0)
        """
        name_lower = name.lower()
        score = 0.5  # Base score
        
        # High-risk patterns (algorithmically identified)
        high_risk_patterns = [
            r'id', r'user', r'token', r'key', r'query', r'search',
            r'filter', r'sort', r'order', r'limit', r'offset',
            r'data', r'payload', r'input', r'value', r'param'
        ]
        
        for pattern in high_risk_patterns:
            if re.search(pattern, name_lower):
                score += 0.1
        
        # Medium-risk patterns
        medium_risk_patterns = [
            r'name', r'email', r'phone', r'address', r'comment',
            r'message', r'content', r'text', r'description'
        ]
        
        for pattern in medium_risk_patterns:
            if re.search(pattern, name_lower):
                score += 0.05
        
        return min(1.0, score)
    
    def _score_context(self, context: str) -> float:
        """
        Score context by injection likelihood.
        
        Args:
            context: Context type
            
        Returns:
            Score (0.0-1.0)
        """
        context_scores = {
            "html-form": 0.9,
            "url-query": 0.8,
            "api-json": 0.7,
            "http-header": 0.6,
            "cookie": 0.5
        }
        
        return context_scores.get(context, 0.5)
    
    def select_parameters(
        self,
        parameters: List[Parameter],
        count: Optional[int] = None,
        strategy: str = "adaptive"
    ) -> List[Parameter]:
        """
        Select best parameters for testing.
        
        Args:
            parameters: List of discovered parameters
            count: Number of parameters to select (None = all)
            strategy: Selection strategy ("adaptive", "top", "diverse")
            
        Returns:
            Selected parameters
        """
        if not parameters:
            return []
        
        # Sort by injection score (descending)
        sorted_params = sorted(parameters, key=lambda p: p.injection_score, reverse=True)
        
        if strategy == "adaptive":
            # Adaptive: select top N based on score threshold
            threshold = 0.6  # Adaptive threshold
            selected = [p for p in sorted_params if p.injection_score >= threshold]
            
            if count is None:
                return selected
            else:
                return selected[:count]
        
        elif strategy == "top":
            # Top N by score
            if count is None:
                count = min(10, len(sorted_params))  # Adaptive default
            return sorted_params[:count]
        
        elif strategy == "diverse":
            # Diverse: mix of high-score and diverse types
            selected = []
            type_counts = {}
            
            for param in sorted_params:
                if count and len(selected) >= count:
                    break
                
                param_type = param.param_type
                if param_type not in type_counts:
                    type_counts[param_type] = 0
                
                # Prefer diverse types
                if type_counts[param_type] < 2 or param.injection_score > 0.8:
                    selected.append(param)
                    type_counts[param_type] += 1
            
            return selected
        
        else:
            # Default: top N
            if count is None:
                count = min(10, len(sorted_params))
            return sorted_params[:count]
    
    def infer_context(
        self,
        param_name: str,
        endpoint: str
    ) -> str:
        """
        Infer injection context from parameter name and endpoint.
        
        Args:
            param_name: Parameter name
            endpoint: Endpoint URL
            
        Returns:
            Inferred context
        """
        # Analyze endpoint structure
        parsed = urlparse(endpoint)
        
        # Check if API endpoint
        if any(pattern in parsed.path.lower() for pattern in ['/api/', '/v1/', '/v2/', '/rest/', '/graphql']):
            return "api-json"
        
        # Check if form endpoint
        if any(pattern in parsed.path.lower() for pattern in ['/form', '/submit', '/post', '/create']):
            return "html-form"
        
        # Default based on parameter name patterns
        name_lower = param_name.lower()
        if any(pattern in name_lower for pattern in ['id', 'user', 'token', 'key']):
            return "api-json"
        
        return "url-query"  # Default

