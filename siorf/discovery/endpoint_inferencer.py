"""
Endpoint Inferencer - Intelligent endpoint inference from URL patterns

Infers endpoints from URL patterns, common API patterns, and framework-specific patterns.
"""

from typing import List, Dict, Any, Optional
from urllib.parse import urlparse, urljoin

from siorf.utils.logger import Logger


class EndpointInferencer:
    """
    Endpoint inferencer for SIORF.
    
    Infers endpoints from URL patterns when discovery fails.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize endpoint inferencer.
        
        Args:
            config: Configuration dictionary
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
    
    def infer_endpoints(self, target_url: str) -> List[Dict[str, Any]]:
        """
        Infer endpoints from target URL.
        
        Args:
            target_url: Target URL
            
        Returns:
            List of inferred endpoint dictionaries
        """
        endpoints = []
        parsed = urlparse(target_url)
        base_url = f"{parsed.scheme}://{parsed.netloc}"
        
        # Common API patterns
        api_patterns = [
            "/api",
            "/api/v1",
            "/api/v2",
            "/api/v3",
            "/rest",
            "/rest/api",
            "/graphql",
            "/graphiql",
            "/v1",
            "/v2",
            "/v3"
        ]
        
        # Common endpoint patterns
        endpoint_patterns = [
            "/users",
            "/user",
            "/admin",
            "/login",
            "/auth",
            "/api/users",
            "/api/auth",
            "/api/login",
            "/api/admin",
            "/api/search",
            "/api/products",
            "/api/items"
        ]
        
        # Framework-specific patterns
        framework_patterns = {
            "django": ["/admin/", "/api/", "/api-auth/"],
            "rails": ["/api/", "/api/v1/"],
            "laravel": ["/api/", "/api/v1/"],
            "express": ["/api/", "/api/v1/"],
            "spring": ["/api/", "/actuator/"]
        }
        
        # Add base URL as endpoint
        endpoints.append({
            "url": target_url,
            "method": "GET",
            "parameters": ["q", "id", "page", "search", "query", "name", "email", "username"],
            "context": "html",
            "source": "inferred_base"
        })
        
        # Add common API patterns
        for pattern in api_patterns:
            endpoints.append({
                "url": urljoin(base_url, pattern),
                "method": "GET",
                "parameters": ["id", "limit", "offset", "page"],
                "context": "api",
                "source": "inferred_api_pattern"
            })
        
        # Add common endpoint patterns
        for pattern in endpoint_patterns:
            endpoints.append({
                "url": urljoin(base_url, pattern),
                "method": "GET",
                "parameters": ["id", "user_id", "q", "search"],
                "context": "api",
                "source": "inferred_endpoint_pattern"
            })
        
        # Add POST endpoints for common patterns
        post_endpoints = ["/login", "/auth", "/api/login", "/api/auth", "/api/users", "/api/register"]
        for pattern in post_endpoints:
            endpoints.append({
                "url": urljoin(base_url, pattern),
                "method": "POST",
                "parameters": ["username", "email", "password", "token", "data"],
                "context": "api",
                "source": "inferred_post_pattern"
            })
        
        self.logger.info(f"Inferred {len(endpoints)} endpoints from URL patterns")
        
        return endpoints

