"""
Surface Mapper - Attack surface mapping

Builds canonical graph (endpoint → params → resources),
maps contexts, scores priorities, and represents state machines.
"""

from typing import Optional, Dict, Any, List, Set
from dataclasses import dataclass, field
from collections import defaultdict

from siorf.utils.logger import Logger
from siorf.utils.helpers import Helpers


@dataclass
class Endpoint:
    """Represents an endpoint"""
    url: str
    method: str
    parameters: List[str] = field(default_factory=list)
    context: str = "unknown"  # html, js, json, header
    priority: float = 0.5
    discovered_from: str = "unknown"
    owner_params: List[str] = field(default_factory=list)
    resource_ids: List[str] = field(default_factory=list)
    likely_user_resource: bool = False
    status_code: Optional[int] = None
    confirmed: bool = False


@dataclass
class SurfaceModel:
    """Represents the attack surface model"""
    endpoints: List[Endpoint] = field(default_factory=list)
    graph: Dict[str, List[str]] = field(default_factory=dict)
    contexts: Dict[str, List[str]] = field(default_factory=dict)
    priorities: Dict[str, float] = field(default_factory=dict)


class SurfaceMapper:
    """
    Attack surface mapper for SIORF.
    
    Builds graph-based surface model with intelligent prioritization.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize surface mapper.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        
        self.endpoints: Dict[str, Endpoint] = {}
        self.graph: Dict[str, Set[str]] = defaultdict(set)
        self.contexts: Dict[str, List[str]] = defaultdict(list)
        # Index of base-path-tuple -> set of endpoint URLs sharing that base
        # path, so _add_to_graph can look up "similar endpoints" in O(1)
        # instead of scanning every existing endpoint per add (which made
        # build_surface O(n^2) on large crawls and made repeated
        # add_endpoint calls O(n^2) as well).
        self._base_path_index: Dict[tuple, Set[str]] = defaultdict(set)
    
    def build_surface(
        self,
        endpoints: List[Dict[str, Any]]
    ) -> SurfaceModel:
        """
        Build surface model from discovered endpoints.
        
        Args:
            endpoints: List of endpoint dictionaries
            
        Returns:
            SurfaceModel instance
        """
        # Process endpoints
        for ep_data in endpoints:
            endpoint = self._create_endpoint(ep_data)
            self.endpoints[endpoint.url] = endpoint
            
            # Add to context mapping
            self.contexts[endpoint.context].append(endpoint.url)
            
            # Build graph edges
            self._add_to_graph(endpoint)
        
        # Calculate priorities
        self._calculate_priorities()
        
        # Build graph structure
        graph_structure = {
            url: list(connections)
            for url, connections in self.graph.items()
        }
        
        return SurfaceModel(
            endpoints=list(self.endpoints.values()),
            graph=graph_structure,
            contexts=dict(self.contexts),
            priorities={ep.url: ep.priority for ep in self.endpoints.values()}
        )
    
    def _create_endpoint(self, ep_data: Dict[str, Any]) -> Endpoint:
        """
        Create Endpoint from data.
        
        Args:
            ep_data: Endpoint data dictionary
            
        Returns:
            Endpoint instance
        """
        url = ep_data.get("url", "")
        method = ep_data.get("method", "GET")
        parameters = ep_data.get("parameters", [])
        context = ep_data.get("context", "unknown")
        discovered_from = ep_data.get("source", "unknown")
        status_code = ep_data.get("status_code")
        try:
            status_code = int(status_code) if status_code is not None else None
        except (TypeError, ValueError):
            status_code = None
        confirmed = bool(ep_data.get("confirmed", status_code is not None and status_code < 400))
        
        # Normalize URL
        normalized_url = Helpers.normalize_url(url)
        
        owner_params, resource_ids, likely_user_resource = self._extract_resource_hints(normalized_url, parameters)

        return Endpoint(
            url=normalized_url,
            method=method,
            parameters=parameters,
            context=context,
            priority=0.5,  # Will be calculated
            discovered_from=discovered_from,
            owner_params=owner_params,
            resource_ids=resource_ids,
            likely_user_resource=likely_user_resource,
            status_code=status_code,
            confirmed=confirmed,
        )
    
    def _add_to_graph(self, endpoint: Endpoint) -> None:
        """
        Add endpoint to graph.

        Args:
            endpoint: Endpoint instance
        """
        # Extract base path
        from urllib.parse import urlparse
        parsed = urlparse(endpoint.url)
        base_path = tuple(parsed.path.split('/')[0:2])  # First two path segments

        if not base_path:
            return

        # Connect to endpoints sharing the same base path via the index
        # instead of scanning every existing endpoint (was O(n) per call,
        # O(n^2) overall across a full crawl's worth of add calls).
        siblings = self._base_path_index[base_path]
        for other_url in siblings:
            self.graph[endpoint.url].add(other_url)
            self.graph[other_url].add(endpoint.url)
        siblings.add(endpoint.url)
    
    def _calculate_priorities(self) -> None:
        """Calculate priorities for all endpoints (adaptive scoring)."""
        for endpoint in self.endpoints.values():
            endpoint.priority = self._score_priority(endpoint)

    @staticmethod
    def _score_priority(endpoint: Endpoint) -> float:
        """Score a single endpoint's priority. Factored out of
        _calculate_priorities so add_endpoint can score just the endpoint
        it added instead of recomputing every endpoint's priority on every
        single incremental add (was O(n) per add_endpoint call, O(n^2)
        overall across a full crawl)."""
        priority = 0.5  # Base priority

        # Increase priority for API endpoints
        if "/api/" in endpoint.url or "/v" in endpoint.url:
            priority += 0.2

        # Increase priority for POST/PUT/DELETE
        if endpoint.method in ("POST", "PUT", "DELETE", "PATCH"):
            priority += 0.2

        # Increase priority for parameters
        if endpoint.parameters:
            priority += 0.1 * min(len(endpoint.parameters), 3)

        # Increase priority for likely user-owned resources (IDOR risk)
        if endpoint.likely_user_resource:
            priority += 0.2

        # Increase priority for authentication endpoints
        if any(keyword in endpoint.url.lower() for keyword in ["login", "auth", "token", "session"]):
            priority += 0.3

        # Increase priority for admin endpoints
        if "admin" in endpoint.url.lower():
            priority += 0.3

        # Normalize to 0-1 range
        return min(priority, 1.0)

    def _extract_resource_hints(self, url: str, parameters: List[str]) -> tuple:
        """
        Extract ownership/resource hints for IDOR/ACL detection.
        """
        owner_keys = {"id", "user_id", "account_id", "owner_id", "profile_id", "customer_id", "uid", "user"}
        owner_params = [p for p in parameters if p.lower() in owner_keys or p.lower().endswith("_id")]

        # Extract resource identifiers from path
        import re
        resource_ids = []
        path_ids = re.findall(r"/([0-9]{2,}|[a-f0-9]{8,})", url.lower())
        resource_ids.extend(path_ids)

        likely_user_resource = bool(owner_params or resource_ids)
        return owner_params, resource_ids, likely_user_resource
    
    def get_high_priority_endpoints(self, threshold: float = 0.7) -> List[Endpoint]:
        """
        Get high priority endpoints.
        
        Args:
            threshold: Priority threshold
            
        Returns:
            List of high priority endpoints
        """
        return [
            ep for ep in self.endpoints.values()
            if ep.priority >= threshold
        ]
    
    def get_endpoints_by_context(self, context: str) -> List[Endpoint]:
        """
        Get endpoints by context.
        
        Args:
            context: Context type (html, js, json, header)
            
        Returns:
            List of endpoints
        """
        urls = self.contexts.get(context, [])
        return [
            self.endpoints[url] for url in urls
            if url in self.endpoints
        ]
    
    def get_endpoints_by_method(self, method: str) -> List[Endpoint]:
        """
        Get endpoints by HTTP method.
        
        Args:
            method: HTTP method
            
        Returns:
            List of endpoints
        """
        return [
            ep for ep in self.endpoints.values()
            if ep.method.upper() == method.upper()
        ]
    
    def add_endpoint(
        self,
        url: str,
        method: str = "GET",
        parameters: Optional[List[str]] = None,
        context: str = "unknown",
        discovered_from: str = "unknown"
    ) -> None:
        """
        Add endpoint to surface model.
        
        Args:
            url: Endpoint URL
            method: HTTP method
            parameters: List of parameters
            context: Context type
            discovered_from: Discovery source
        """
        endpoint = Endpoint(
            url=Helpers.normalize_url(url),
            method=method,
            parameters=parameters or [],
            context=context,
            discovered_from=discovered_from
        )
        
        self.endpoints[endpoint.url] = endpoint
        self.contexts[context].append(endpoint.url)
        self._add_to_graph(endpoint)
        # Score only this endpoint rather than recomputing every endpoint's
        # priority (see _score_priority's docstring) — each endpoint's score
        # depends only on its own fields, not on other endpoints, so a full
        # recompute here was always redundant work.
        endpoint.priority = self._score_priority(endpoint)
