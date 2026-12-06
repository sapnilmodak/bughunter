"""
Target Mapper - Dynamic target mapping

Maps YAML target patterns to discovered endpoints algorithmically.
Zero hardcoded patterns - all inferred from discovery layer.
"""

import re
from typing import Optional, Dict, Any, List, Tuple
from urllib.parse import urlparse, urljoin
from dataclasses import dataclass

from siorf.utils.logger import Logger
from siorf.core.models import Endpoint


@dataclass
class MappedTarget:
    """Represents a mapped target"""
    endpoint: str
    method: str
    parameters: List[str]
    priority: float
    source: str  # Where it was discovered


class TargetMapper:
    """
    Target mapper for SIORF.
    
    Maps YAML target patterns to discovered endpoints.
    Zero hardcoded patterns - all from discovery layer.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize target mapper.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
    
    async def map_targets(
        self,
        yaml_target: Dict[str, Any],
        discovered_endpoints: List[Endpoint],
        base_url: str = ""
    ) -> List[MappedTarget]:
        """
        Map YAML target patterns to discovered endpoints.
        
        Args:
            yaml_target: YAML target configuration
            discovered_endpoints: List of discovered endpoints
            base_url: Base URL for resolving relative URLs
            
        Returns:
            List of mapped targets
        """
        mapped_targets = []
        
        # Get target patterns from YAML
        endpoint_pattern = yaml_target.get("endpoint", "*")
        method_patterns = yaml_target.get("method", ["GET", "POST"])
        param_patterns = yaml_target.get("parameters", ["*"])
        priority = self._parse_priority(yaml_target.get("priority", "P0"))
        
        # Convert method patterns to list if string
        if isinstance(method_patterns, str):
            method_patterns = [method_patterns]
        
        # Convert param patterns to list if string
        if isinstance(param_patterns, str):
            param_patterns = [param_patterns]
        
        # Match endpoints
        for endpoint in discovered_endpoints:
            # Match endpoint pattern
            if self.match_endpoint(endpoint_pattern, endpoint.url):
                # Match methods
                for method_pattern in method_patterns:
                    if self.match_method(method_pattern, endpoint.method):
                        # Match parameters
                        matched_params = self.match_parameters(
                            param_patterns,
                            endpoint.parameters
                        )
                        
                        if matched_params:
                            mapped = MappedTarget(
                                endpoint=endpoint.url,
                                method=endpoint.method,
                                parameters=matched_params,
                                priority=priority,
                                source=endpoint.url
                            )
                            mapped_targets.append(mapped)
        
        # If no endpoints discovered, create from YAML patterns
        if not mapped_targets and endpoint_pattern != "*":
            mapped_targets = self._create_targets_from_patterns(
                endpoint_pattern,
                method_patterns,
                param_patterns,
                base_url,
                priority
            )
        
        # Prioritize targets
        mapped_targets = self.prioritize_endpoints(mapped_targets, yaml_target)
        
        self.logger.info(f"Mapped {len(mapped_targets)} targets from YAML patterns")
        return mapped_targets
    
    def match_endpoint(self, pattern: str, endpoint: str) -> bool:
        """
        Match endpoint pattern to endpoint URL.
        
        Args:
            pattern: Pattern from YAML (wildcard, regex, or exact)
            endpoint: Endpoint URL
            
        Returns:
            True if matches
        """
        if pattern == "*":
            return True
        
        # Regex pattern (starts and ends with /)
        if pattern.startswith('/') and pattern.endswith('/'):
            regex_pattern = pattern[1:-1]
            try:
                return bool(re.search(regex_pattern, endpoint, re.IGNORECASE))
            except re.error:
                return False
        
        # Wildcard pattern
        if '*' in pattern:
            # Convert wildcard to regex
            regex_pattern = re.escape(pattern).replace(r'\*', '.*')
            try:
                return bool(re.search(f"^{regex_pattern}$", endpoint, re.IGNORECASE))
            except re.error:
                return False
        
        # Exact match or prefix match
        if pattern.endswith('*'):
            prefix = pattern[:-1]
            return endpoint.startswith(prefix)
        
        return endpoint == pattern or endpoint.endswith(pattern)
    
    def match_method(self, pattern: str, method: str) -> bool:
        """
        Match method pattern to HTTP method.
        
        Args:
            pattern: Method pattern (wildcard or exact)
            method: HTTP method
            
        Returns:
            True if matches
        """
        if pattern == "*":
            return True
        
        return method.upper() == pattern.upper()
    
    def match_parameters(
        self,
        param_patterns: List[str],
        discovered_params: List[str]
    ) -> List[str]:
        """
        Match parameter patterns to discovered parameters.
        
        Args:
            param_patterns: Parameter patterns from YAML
            discovered_params: Discovered parameters
            
        Returns:
            List of matched parameters
        """
        matched = []
        
        for pattern in param_patterns:
            if pattern == "*":
                # Wildcard: return all discovered params
                return discovered_params
            
            # Match pattern to discovered params
            for param in discovered_params:
                if self._match_param_pattern(pattern, param):
                    if param not in matched:
                        matched.append(param)
        
        return matched
    
    def _match_param_pattern(self, pattern: str, param: str) -> bool:
        """
        Match parameter pattern to parameter name.
        
        Args:
            pattern: Parameter pattern
            param: Parameter name
            
        Returns:
            True if matches
        """
        if pattern == "*":
            return True
        
        # Regex pattern
        if pattern.startswith('/') and pattern.endswith('/'):
            regex_pattern = pattern[1:-1]
            try:
                return bool(re.search(regex_pattern, param, re.IGNORECASE))
            except re.error:
                return False
        
        # Wildcard pattern
        if '*' in pattern:
            regex_pattern = re.escape(pattern).replace(r'\*', '.*')
            try:
                return bool(re.search(f"^{regex_pattern}$", param, re.IGNORECASE))
            except re.error:
                return False
        
        # Exact match
        return param.lower() == pattern.lower()
    
    def _create_targets_from_patterns(
        self,
        endpoint_pattern: str,
        method_patterns: List[str],
        param_patterns: List[str],
        base_url: str,
        priority: float
    ) -> List[MappedTarget]:
        """
        Create targets from YAML patterns when no discovery data available.
        
        Args:
            endpoint_pattern: Endpoint pattern
            method_patterns: Method patterns
            param_patterns: Parameter patterns
            base_url: Base URL
            priority: Priority score
            
        Returns:
            List of created targets
        """
        targets = []
        
        # Resolve endpoint URL
        if endpoint_pattern.startswith('http'):
            endpoint_url = endpoint_pattern
        else:
            endpoint_url = urljoin(base_url, endpoint_pattern)
        
        # Infer parameters from patterns
        if "*" in param_patterns:
            # Wildcard: infer common parameters
            inferred_params = self._infer_parameters_from_endpoint(endpoint_url)
        else:
            inferred_params = param_patterns
        
        # Create targets for each method
        for method in method_patterns:
            target = MappedTarget(
                endpoint=endpoint_url,
                method=method,
                parameters=inferred_params,
                priority=priority,
                source="yaml_pattern"
            )
            targets.append(target)
        
        return targets
    
    def _infer_parameters_from_endpoint(self, endpoint: str) -> List[str]:
        """
        Infer parameters from endpoint structure.
        
        Args:
            endpoint: Endpoint URL
            
        Returns:
            List of inferred parameter names
        """
        params = []
        
        # Extract from URL path
        parsed = urlparse(endpoint)
        path_segments = [s for s in parsed.path.split('/') if s]
        
        # Infer from path structure
        for segment in path_segments:
            # Remove common prefixes
            clean = re.sub(r'^(api|v\d+|rest)', '', segment, flags=re.IGNORECASE)
            clean = re.sub(r'[^a-zA-Z0-9]', '', clean)
            
            if clean and len(clean) > 2:
                params.append(clean.lower())
        
        # Add common parameter names
        common = ["id", "q", "query", "search", "filter", "sort", "page", "limit"]
        params.extend(common)
        
        return list(set(params))  # Deduplicate
    
    def build_endpoint_graph(
        self,
        discovered_data: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        Build endpoint graph from discovered data.
        
        Args:
            discovered_data: Discovered endpoints, links, forms
            
        Returns:
            Endpoint graph structure
        """
        graph = {
            "nodes": [],
            "edges": []
        }
        
        # Add endpoint nodes
        endpoints = discovered_data.get("endpoints", [])
        for endpoint in endpoints:
            node = {
                "id": endpoint.url,
                "type": "endpoint",
                "method": endpoint.method,
                "parameters": endpoint.parameters,
                "priority": getattr(endpoint, 'priority', 0.5)
            }
            graph["nodes"].append(node)
        
        # Add edges (links, forms, redirects)
        links = discovered_data.get("links", [])
        for link in links:
            edge = {
                "from": link.get("from"),
                "to": link.get("to"),
                "type": "link"
            }
            graph["edges"].append(edge)
        
        forms = discovered_data.get("forms", [])
        for form in forms:
            edge = {
                "from": form.get("page"),
                "to": form.get("action"),
                "type": "form",
                "method": form.get("method", "POST")
            }
            graph["edges"].append(edge)
        
        return graph
    
    def prioritize_endpoints(
        self,
        targets: List[MappedTarget],
        yaml_target: Dict[str, Any]
    ) -> List[MappedTarget]:
        """
        Prioritize endpoints adaptively.
        
        Args:
            targets: List of mapped targets
            yaml_target: YAML target configuration
            
        Returns:
            Prioritized targets
        """
        # Get priority from YAML
        yaml_priority = self._parse_priority(yaml_target.get("priority", "P0"))
        
        # Adjust priorities based on endpoint characteristics
        for target in targets:
            # Boost priority for common injection points
            if any(pattern in target.endpoint.lower() for pattern in ['/api/', '/search', '/query', '/filter']):
                target.priority += 0.1
            
            # Boost priority for POST endpoints (more likely to have forms)
            if target.method.upper() == "POST":
                target.priority += 0.05
            
            # Boost priority for endpoints with many parameters
            if len(target.parameters) > 3:
                target.priority += 0.05
            
            target.priority = min(1.0, target.priority)
        
        # Sort by priority (descending)
        return sorted(targets, key=lambda t: t.priority, reverse=True)
    
    def _parse_priority(self, priority: str) -> float:
        """
        Parse priority string to float.
        
        Args:
            priority: Priority string (P0, P1, P2, etc.)
            
        Returns:
            Priority score (0.0-1.0)
        """
        if isinstance(priority, (int, float)):
            return float(priority)
        
        if isinstance(priority, str):
            # Parse P0, P1, P2, etc.
            match = re.search(r'P(\d+)', priority.upper())
            if match:
                level = int(match.group(1))
                # P0 = 1.0, P1 = 0.8, P2 = 0.6, etc.
                return max(0.0, 1.0 - (level * 0.2))
        
        return 0.5  # Default

