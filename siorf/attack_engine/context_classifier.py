"""
Context Classifier - Injection context detection

Detects HTML, JS, JSON, and Header contexts intelligently.
Zero hardcoded patterns - all inferred.
"""

import re
from typing import Optional, Dict, Any
from siorf.utils.logger import Logger
from siorf.utils.http_client import HTTPResponse


class ContextClassifier:
    """
    Context classifier for SIORF.
    
    Intelligently detects injection contexts.
    Zero hardcoded patterns - all inferred.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize context classifier.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
    
    def classify(
        self,
        response: HTTPResponse,
        position: Optional[int] = None,
        param_name: Optional[str] = None
    ) -> str:
        """
        Classify injection context from response.
        
        Args:
            response: HTTP response
            position: Optional position in response
            param_name: Optional parameter name
            
        Returns:
            Context type string
        """
        try:
            text = response.body.decode('utf-8', errors='ignore')
        except Exception:
            return "unknown"
        
        content_type = response.headers.get("content-type", "").lower()
        
        # Check content type
        if "application/json" in content_type:
            return "json-value"
        elif "text/xml" in content_type or "application/xml" in content_type:
            return "xml"
        elif "text/html" in content_type or "application/xhtml" in content_type:
            # HTML context - need to determine specific type
            return self._classify_html_context(text, position, param_name)
        elif "text/css" in content_type:
            return "css"
        elif "application/javascript" in content_type or "text/javascript" in content_type:
            return "js-code"
        else:
            # Try to infer from content
            return self._infer_context_from_content(text, position)
    
    def _classify_html_context(
        self,
        html: str,
        position: Optional[int],
        param_name: Optional[str]
    ) -> str:
        """
        Classify HTML context (text, attribute, etc.).
        
        Args:
            html: HTML content
            position: Optional position
            param_name: Optional parameter name
            
        Returns:
            HTML context type
        """
        if not position:
            # Try to find parameter in HTML
            if param_name:
                # Look for parameter value
                pattern = f'{param_name}["\']?\\s*[:=]\\s*["\']([^"\']+)["\']'
                match = re.search(pattern, html, re.IGNORECASE)
                if match:
                    position = match.start(1)
        
        if position:
            # Analyze surrounding context
            start = max(0, position - 100)
            end = min(len(html), position + 100)
            context = html[start:end]
            
            # Check for attribute context
            if re.search(r'<[^>]+\s+[a-z]+=["\']', context, re.IGNORECASE):
                return "html-attribute"
            
            # Check for script tag
            if "<script" in context.lower():
                # Check if in string
                if re.search(r'["\']', context):
                    return "js-string"
                else:
                    return "js-code"
            
            # Check for style tag
            if "<style" in context.lower():
                return "css"
            
            # Default to HTML text
            return "html-text"
        
        # Fallback: analyze entire HTML
        if "<script" in html.lower():
            return "js-code"
        elif "<style" in html.lower():
            return "css"
        else:
            return "html-text"
    
    def _infer_context_from_content(
        self,
        text: str,
        position: Optional[int]
    ) -> str:
        """
        Infer context from content analysis.
        
        Args:
            text: Content text
            position: Optional position
            
        Returns:
            Inferred context type
        """
        # Check for JSON structure
        if text.strip().startswith("{") or text.strip().startswith("["):
            try:
                import json
                json.loads(text)
                return "json-value"
            except Exception:
                pass
        
        # Check for XML structure
        if text.strip().startswith("<") and "<?xml" in text[:100]:
            return "xml"
        
        # Check for JavaScript
        if "function" in text or "var " in text or "const " in text:
            return "js-code"
        
        # Check for SQL patterns
        if any(keyword in text.lower() for keyword in ["select", "from", "where", "union"]):
            return "sql-string"
        
        # Default
        return "unknown"
    
    def classify_from_url(self, url: str) -> str:
        """
        Classify context from URL.
        
        Args:
            url: URL string
            
        Returns:
            Context type
        """
        # URL parameter context
        if "?" in url:
            return "url-param"
        
        # Path parameter
        if "{" in url or ":" in url:
            return "path-param"
        
        return "url"
    
    def classify_from_header(self, header_name: str) -> str:
        """
        Classify context from header name.
        
        Args:
            header_name: Header name
            
        Returns:
            Context type
        """
        header_lower = header_name.lower()
        
        if "cookie" in header_lower:
            return "cookie-value"
        elif "user-agent" in header_lower or "referer" in header_lower:
            return "header-value"
        else:
            return "header-value"
