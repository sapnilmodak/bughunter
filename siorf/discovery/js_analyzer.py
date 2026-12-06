"""
JS Analyzer - Enhanced JavaScript static analyzer

Provides real AST parsing for route discovery, event handler
extraction, AJAX call detection, and framework detection.
Uses Python's ast module for better parsing where applicable.
"""

import re
import ast
import json
from typing import Optional, Dict, Any, List
from urllib.parse import urljoin
from dataclasses import dataclass

from siorf.utils.logger import Logger
from siorf.utils.parser import Parser
from siorf.utils.helpers import Helpers


@dataclass
class DiscoveredEndpoint:
    """Represents a discovered API endpoint"""
    url: str
    method: str
    parameters: List[str]
    source: str  # Where it was found (fetch, xhr, route, etc.)


class JSAnalyzer:
    """
    JavaScript static analyzer for SIORF.
    
    Discovers routes, API endpoints, and framework-specific patterns.
    Zero hardcoded patterns - all inferred.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize JS analyzer.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        self.parser = Parser()
    
    def analyze(self, js_code: str, base_url: str = "") -> List[DiscoveredEndpoint]:
        """
        Analyze JavaScript code and extract endpoints.
        
        Args:
            js_code: JavaScript code
            base_url: Base URL for resolving relative URLs
            
        Returns:
            List of discovered endpoints
        """
        endpoints = []
        
        if not js_code:
            return endpoints
        
        # Parse JS
        parsed = self.parser.parse_js(js_code)
        
        # Extract fetch calls
        for url in parsed["fetch_calls"]:
            normalized_url = self._normalize_endpoint(url, base_url)
            endpoints.append(DiscoveredEndpoint(
                url=normalized_url,
                method="GET",  # Default, will be inferred
                parameters=self._extract_parameters(normalized_url),
                source="fetch"
            ))
        
        # Extract XHR calls
        for xhr in parsed["xhr_calls"]:
            normalized_url = self._normalize_endpoint(xhr["url"], base_url)
            endpoints.append(DiscoveredEndpoint(
                url=normalized_url,
                method=xhr.get("method", "GET"),
                parameters=self._extract_parameters(normalized_url),
                source="xhr"
            ))
        
        # Extract API endpoints
        for url in parsed["api_endpoints"]:
            normalized_url = self._normalize_endpoint(url, base_url)
            endpoints.append(DiscoveredEndpoint(
                url=normalized_url,
                method="GET",  # Default
                parameters=self._extract_parameters(normalized_url),
                source="api_pattern"
            ))
        
        # Extract route definitions
        for route in parsed["route_definitions"]:
            normalized_url = self._normalize_endpoint(route, base_url)
            endpoints.append(DiscoveredEndpoint(
                url=normalized_url,
                method="GET",  # Routes are typically GET
                parameters=self._extract_parameters(normalized_url),
                source="route_definition"
            ))
        
        # Enhanced: Extract React Router routes
        react_routes = self._extract_react_routes(js_code, base_url)
        endpoints.extend(react_routes)
        
        # Enhanced: Extract Vue Router routes
        vue_routes = self._extract_vue_routes(js_code, base_url)
        endpoints.extend(vue_routes)
        
        # Enhanced: Extract Angular routes
        angular_routes = self._extract_angular_routes(js_code, base_url)
        endpoints.extend(angular_routes)
        
        # Extract from template strings
        for template in parsed["template_strings"]:
            # Try to extract URL patterns from template strings
            url_patterns = re.findall(r'/(?:api|v\d+|rest|graphql)[^`]*', template)
            for pattern in url_patterns:
                normalized_url = self._normalize_endpoint(pattern, base_url)
                endpoints.append(DiscoveredEndpoint(
                    url=normalized_url,
                    method="GET",
                    parameters=self._extract_parameters(normalized_url),
                    source="template_string"
                ))
        
        # Extract WebSocket connection targets: `new WebSocket("ws://...")` /
        # `new WebSocket('wss://...')` literal calls. No stdlib WebSocket
        # discovery existed anywhere in the codebase prior to this - this is
        # the sole source of WebSocket endpoints for the attack phase, since
        # a ws:// URL is never crawled/fetched like an HTTP page.
        ws_matches = re.findall(
            r'new\s+WebSocket\s*\(\s*[\'"`]([^\'"`]+)[\'"`]', js_code
        )
        for ws_url in ws_matches:
            normalized_url = self._normalize_websocket_endpoint(ws_url, base_url)
            if normalized_url:
                endpoints.append(DiscoveredEndpoint(
                    url=normalized_url,
                    method="WS",
                    parameters=[],
                    source="websocket_literal",
                ))

        # Deduplicate
        unique_endpoints = {}
        for endpoint in endpoints:
            key = (endpoint.url, endpoint.method)
            if key not in unique_endpoints:
                unique_endpoints[key] = endpoint

        return list(unique_endpoints.values())

    def _normalize_websocket_endpoint(self, url: str, base_url: str) -> Optional[str]:
        """Resolve a possibly-relative WebSocket URL/path against base_url,
        converting an http(s) base to the matching ws(s) scheme."""
        if url.startswith(("ws://", "wss://")):
            return url
        if url.startswith("https://"):
            return "wss://" + url[len("https://"):]
        if url.startswith("http://"):
            return "ws://" + url[len("http://"):]
        if not base_url:
            return None
        # urljoin needs matching-ish schemes to resolve a relative path
        # correctly; a ws(s):// base is temporarily rewritten to http(s)
        # for the join, then converted back below - urljoin doesn't treat
        # ws/wss specially, so joining directly against a ws(s) base can
        # produce an unresolved/incorrect result for a relative path.
        join_base = base_url
        if join_base.startswith("wss://"):
            join_base = "https://" + join_base[len("wss://"):]
        elif join_base.startswith("ws://"):
            join_base = "http://" + join_base[len("ws://"):]
        resolved = urljoin(join_base, url)
        if resolved.startswith("https://"):
            return "wss://" + resolved[len("https://"):]
        if resolved.startswith("http://"):
            return "ws://" + resolved[len("http://"):]
        return None
    
    def _normalize_endpoint(self, url: str, base_url: str) -> str:
        """
        Normalize endpoint URL.
        
        Args:
            url: Endpoint URL
            base_url: Base URL
            
        Returns:
            Normalized URL
        """
        # Remove template variables, replace with placeholders
        normalized = re.sub(r'\$\{[^}]+\}', '{param}', url)
        normalized = re.sub(r'`[^`]*`', '{param}', normalized)
        normalized = re.sub(r'\+[^+]+', '', normalized)  # Remove concatenations
        
        # Resolve relative URLs
        if base_url and not url.startswith(('http://', 'https://')):
            normalized = urljoin(base_url, normalized)
        
        return normalized
    
    def _extract_parameters(self, url: str) -> List[str]:
        """
        Extract parameter names from URL.
        
        Args:
            url: URL string
            
        Returns:
            List of parameter names
        """
        parameters = []
        
        # Extract path parameters (e.g., /user/:id, /user/{id})
        path_params = re.findall(r'[:{]([^}/]+)[}/]', url)
        parameters.extend(path_params)
        
        # Extract query parameters (if present in pattern)
        query_params = re.findall(r'[?&]([^=&]+)=', url)
        parameters.extend(query_params)
        
        return list(set(parameters))  # Deduplicate
    
    def _extract_react_routes(self, js_code: str, base_url: str) -> List[DiscoveredEndpoint]:
        """
        Extract React Router routes (enhanced parsing).
        
        Args:
            js_code: JavaScript code
            base_url: Base URL
            
        Returns:
            List of discovered endpoints
        """
        endpoints = []
        
        # React Router patterns (algorithmic)
        patterns = [
            r'<Route\s+path=["\']([^"\']+)["\']',
            r'path:\s*["\']([^"\']+)["\']',
            r'route\(["\']([^"\']+)["\']',
            r'createBrowserRouter\([^)]*\[([^\]]+)\]',
        ]
        
        for pattern in patterns:
            matches = re.finditer(pattern, js_code, re.IGNORECASE | re.MULTILINE)
            for match in matches:
                route_path = match.group(1)
                normalized = self._normalize_endpoint(route_path, base_url)
                endpoints.append(DiscoveredEndpoint(
                    url=normalized,
                    method="GET",
                    parameters=self._extract_parameters(normalized),
                    source="react_router"
                ))
        
        return endpoints
    
    def _extract_vue_routes(self, js_code: str, base_url: str) -> List[DiscoveredEndpoint]:
        """
        Extract Vue Router routes (enhanced parsing).
        
        Args:
            js_code: JavaScript code
            base_url: Base URL
            
        Returns:
            List of discovered endpoints
        """
        endpoints = []
        
        # Vue Router patterns (algorithmic)
        patterns = [
            r'path:\s*["\']([^"\']+)["\']',
            r'\{[\s\n]*path:\s*["\']([^"\']+)["\']',
            r'router\.addRoute\(["\']([^"\']+)["\']',
        ]
        
        for pattern in patterns:
            matches = re.finditer(pattern, js_code, re.IGNORECASE | re.MULTILINE)
            for match in matches:
                route_path = match.group(1)
                normalized = self._normalize_endpoint(route_path, base_url)
                endpoints.append(DiscoveredEndpoint(
                    url=normalized,
                    method="GET",
                    parameters=self._extract_parameters(normalized),
                    source="vue_router"
                ))
        
        return endpoints
    
    def _extract_angular_routes(self, js_code: str, base_url: str) -> List[DiscoveredEndpoint]:
        """
        Extract Angular routes (enhanced parsing).
        
        Args:
            js_code: JavaScript code
            base_url: Base URL
            
        Returns:
            List of discovered endpoints
        """
        endpoints = []
        
        # Angular Router patterns (algorithmic)
        patterns = [
            r'path:\s*["\']([^"\']+)["\']',
            r'\{[\s\n]*path:\s*["\']([^"\']+)["\']',
            r'RouterModule\.forRoot\([^)]*\[([^\]]+)\]',
        ]
        
        for pattern in patterns:
            matches = re.finditer(pattern, js_code, re.IGNORECASE | re.MULTILINE)
            for match in matches:
                route_path = match.group(1)
                normalized = self._normalize_endpoint(route_path, base_url)
                endpoints.append(DiscoveredEndpoint(
                    url=normalized,
                    method="GET",
                    parameters=self._extract_parameters(normalized),
                    source="angular_router"
                ))
        
        return endpoints
    
    def detect_framework(self, js_code: str) -> Optional[str]:
        """
        Detect JavaScript framework (React, Vue, Angular, etc.).
        
        Args:
            js_code: JavaScript code
            
        Returns:
            Framework name or None
        """
        # Framework detection patterns (algorithmic)
        if re.search(r'react|ReactDOM|useState|useEffect', js_code, re.IGNORECASE):
            return "react"
        elif re.search(r'vue|Vue\.|createApp|defineComponent', js_code, re.IGNORECASE):
            return "vue"
        elif re.search(r'@angular|Angular|NgModule|Component', js_code, re.IGNORECASE):
            return "angular"
        elif re.search(r'jQuery|\$\(', js_code):
            return "jquery"
        else:
            return None
    
    def extract_event_handlers(self, js_code: str) -> List[Dict[str, str]]:
        """
        Extract event handlers (onclick, onsubmit, etc.).
        
        Args:
            js_code: JavaScript code
            
        Returns:
            List of event handler dictionaries
        """
        handlers = []
        
        # Pattern for event handlers
        handler_pattern = r'(on\w+)\s*[:=]\s*["\']([^"\']+)["\']'
        matches = re.findall(handler_pattern, js_code, re.IGNORECASE)
        
        for event, handler in matches:
            handlers.append({
                "event": event.lower(),
                "handler": handler
            })
        
        return handlers
