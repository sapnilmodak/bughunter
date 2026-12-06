"""
Parser - HTML/JS/JSON/XML parsers

Provides parsing for HTML5, JavaScript, JSON, and XML.
"""

import re
import json
from typing import Optional, Dict, Any, List, Tuple
from urllib.parse import urljoin, urlparse

from siorf.utils.logger import Logger
from siorf.utils.helpers import Helpers


class Parser:
    """
    Parser for HTML, JavaScript, JSON, and XML.
    """
    
    def __init__(self):
        """Initialize parser."""
        self.logger = Logger.get_logger(__name__)
    
    def parse_html(self, html: str) -> Dict[str, Any]:
        """
        Parse HTML and extract structure.
        
        Args:
            html: HTML content
            
        Returns:
            Dictionary with parsed elements
        """
        result = {
            "links": [],
            "forms": [],
            "scripts": [],
            "images": [],
            "meta": {}
        }
        
        if not html:
            return result
        
        # Extract links (a, link tags)
        link_pattern = r'<a[^>]+href=["\']([^"\']+)["\']'
        result["links"] = re.findall(link_pattern, html, re.IGNORECASE)
        
        # Extract script sources
        script_pattern = r'<script[^>]+src=["\']([^"\']+)["\']'
        result["scripts"] = re.findall(script_pattern, html, re.IGNORECASE)
        
        # Extract inline scripts
        inline_script_pattern = r'<script[^>]*>(.*?)</script>'
        inline_scripts = re.findall(inline_script_pattern, html, re.IGNORECASE | re.DOTALL)
        result["inline_scripts"] = inline_scripts
        
        # Extract images
        img_pattern = r'<img[^>]+src=["\']([^"\']+)["\']'
        result["images"] = re.findall(img_pattern, html, re.IGNORECASE)
        
        # Extract forms
        result["forms"] = self._extract_forms(html)
        
        # Extract meta tags
        meta_pattern = r'<meta[^>]+(?:name|property|http-equiv)=["\']([^"\']+)["\'][^>]+content=["\']([^"\']+)["\']'
        meta_matches = re.findall(meta_pattern, html, re.IGNORECASE)
        result["meta"] = {name: content for name, content in meta_matches}
        
        return result
    
    def _extract_forms(self, html: str) -> List[Dict[str, Any]]:
        """
        Extract forms from HTML.
        
        Args:
            html: HTML content
            
        Returns:
            List of form dictionaries
        """
        forms = []
        form_pattern = r'<form[^>]*>(.*?)</form>'
        form_matches = re.findall(form_pattern, html, re.IGNORECASE | re.DOTALL)
        
        for form_html in form_matches:
            form_data = {
                "action": "",
                "method": "GET",
                "inputs": [],
                "hidden": []
            }
            
            # Extract action
            action_match = re.search(r'action=["\']([^"\']+)["\']', form_html, re.IGNORECASE)
            if action_match:
                form_data["action"] = action_match.group(1)
            
            # Extract method
            method_match = re.search(r'method=["\']([^"\']+)["\']', form_html, re.IGNORECASE)
            if method_match:
                form_data["method"] = method_match.group(1).upper()
            
            # Extract inputs
            input_pattern = r'<input[^>]+>'
            inputs = re.findall(input_pattern, form_html, re.IGNORECASE)
            
            for input_tag in inputs:
                input_data = {}
                
                # Extract name
                name_match = re.search(r'name=["\']([^"\']+)["\']', input_tag, re.IGNORECASE)
                if name_match:
                    input_data["name"] = name_match.group(1)
                
                # Extract type
                type_match = re.search(r'type=["\']([^"\']+)["\']', input_tag, re.IGNORECASE)
                if type_match:
                    input_data["type"] = type_match.group(1)
                else:
                    input_data["type"] = "text"
                
                # Extract value
                value_match = re.search(r'value=["\']([^"\']+)["\']', input_tag, re.IGNORECASE)
                if value_match:
                    input_data["value"] = value_match.group(1)
                
                if input_data.get("type") == "hidden":
                    form_data["hidden"].append(input_data)
                else:
                    form_data["inputs"].append(input_data)
            
            forms.append(form_data)
        
        return forms
    
    def parse_js(self, js_code: str) -> Dict[str, Any]:
        """
        Parse JavaScript and extract patterns.
        
        Args:
            js_code: JavaScript code
            
        Returns:
            Dictionary with extracted patterns
        """
        result = {
            "fetch_calls": [],
            "xhr_calls": [],
            "api_endpoints": [],
            "route_definitions": [],
            "template_strings": []
        }
        
        if not js_code:
            return result
        
        # Extract fetch() calls
        fetch_pattern = r'fetch\s*\(\s*["\']([^"\']+)["\']'
        result["fetch_calls"] = re.findall(fetch_pattern, js_code, re.IGNORECASE)
        
        # Extract fetch with template strings
        fetch_template_pattern = r'fetch\s*\(\s*`([^`]+)`'
        result["fetch_calls"].extend(re.findall(fetch_template_pattern, js_code, re.IGNORECASE))
        
        # Extract XMLHttpRequest
        xhr_pattern = r'\.open\s*\(\s*["\']([^"\']+)["\']\s*,\s*["\']([^"\']+)["\']'
        xhr_matches = re.findall(xhr_pattern, js_code, re.IGNORECASE)
        result["xhr_calls"] = [{"method": m[0], "url": m[1]} for m in xhr_matches]
        
        # Extract API endpoints (common patterns)
        api_patterns = [
            r'["\'](/api/[^"\']+)["\']',
            r'["\'](/v\d+/[^"\']+)["\']',
            r'["\'](/rest/[^"\']+)["\']',
            r'["\'](/graphql[^"\']*)["\']'
        ]
        
        for pattern in api_patterns:
            matches = re.findall(pattern, js_code, re.IGNORECASE)
            result["api_endpoints"].extend(matches)
        
        # Extract template strings with variables
        template_pattern = r'`([^`]*\$\{[^}]+\}[^`]*)`'
        result["template_strings"] = re.findall(template_pattern, js_code)
        
        # Extract route definitions (React Router, Vue Router patterns)
        route_patterns = [
            r'path=["\']([^"\']+)["\']',
            r'path:\s*["\']([^"\']+)["\']',
            r'route:\s*["\']([^"\']+)["\']'
        ]
        
        for pattern in route_patterns:
            matches = re.findall(pattern, js_code, re.IGNORECASE)
            result["route_definitions"].extend(matches)
        
        return result
    
    def parse_json(self, json_str: str) -> Optional[Dict[str, Any]]:
        """
        Parse JSON string.
        
        Args:
            json_str: JSON string
            
        Returns:
            Parsed dictionary or None if invalid
        """
        try:
            return json.loads(json_str)
        except (json.JSONDecodeError, TypeError):
            return None
    
    def normalize_url(self, url: str, base_url: str) -> str:
        """
        Normalize URL relative to base.
        
        Args:
            url: URL to normalize
            base_url: Base URL
            
        Returns:
            Normalized absolute URL
        """
        return urljoin(base_url, url)
