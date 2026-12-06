"""
Chain Builder - Multi-step attack chain builder

Builds multi-step attack chains algorithmically.
Zero hardcoded sequences - all from YAML/discovery.
"""

from typing import Optional, Dict, Any, List
from dataclasses import dataclass, field

from siorf.utils.logger import Logger
from siorf.core.models import Request, Response


@dataclass
class ChainStep:
    """Represents a chain step"""
    step_id: str
    request: Request
    dependencies: List[str] = field(default_factory=list)  # Step IDs this depends on
    extract_state: bool = True  # Extract state from response
    validate_response: bool = True  # Validate response


@dataclass
class AttackChain:
    """Represents an attack chain"""
    chain_id: str
    steps: List[ChainStep]
    session_id: Optional[str] = None


class ChainBuilder:
    """
    Request chain builder for SIORF.
    
    Builds multi-step attack chains algorithmically.
    Zero hardcoded sequences.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize chain builder.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
    
    def build_chain(
        self,
        attack_plan: Dict[str, Any],
        session: Any
    ) -> AttackChain:
        """
        Build request chain from attack plan.
        
        Args:
            attack_plan: Attack plan (from execution planner)
            session: Session object
            
        Returns:
            AttackChain instance
        """
        chain_id = attack_plan.get("chain_id", "default")
        steps = []
        
        # Extract steps from plan
        plan_steps = attack_plan.get("steps", [])
        
        for i, step_config in enumerate(plan_steps):
            # Build request from step config
            request = self._build_request(step_config, session)
            
            # Extract dependencies
            dependencies = step_config.get("dependencies", [])
            
            # Create chain step
            chain_step = ChainStep(
                step_id=f"step_{i}",
                request=request,
                dependencies=dependencies,
                extract_state=step_config.get("extract_state", True),
                validate_response=step_config.get("validate_response", True)
            )
            steps.append(chain_step)
        
        return AttackChain(
            chain_id=chain_id,
            steps=steps,
            session_id=getattr(session, 'session_id', None)
        )
    
    def _build_request(
        self,
        step_config: Dict[str, Any],
        session: Any
    ) -> Request:
        """
        Build request from step configuration.
        
        Args:
            step_config: Step configuration
            session: Session object
            
        Returns:
            Request instance
        """
        from siorf.core.models import Request
        
        method = step_config.get("method", "GET")
        url = step_config.get("url", "")
        headers = step_config.get("headers", {})
        data = step_config.get("data", {})
        params = step_config.get("params", {})
        
        # Add session cookies if available
        if hasattr(session, 'cookies'):
            cookie_header = "; ".join([f"{k}={v}" for k, v in session.cookies.items()])
            if cookie_header:
                headers["Cookie"] = cookie_header
        
        return Request(
            method=method,
            url=url,
            headers=headers,
            data=data,
            params=params
        )
    
    async def execute_chain(
        self,
        chain: AttackChain,
        session: Any,
        http_client: Any
    ) -> List[Response]:
        """
        Execute attack chain.
        
        Args:
            chain: Attack chain
            session: Session object
            http_client: HTTP client instance
            
        Returns:
            List of responses
        """
        responses = []
        state = {}  # Maintain state across steps
        
        # Sort steps by dependencies (topological sort)
        sorted_steps = self._sort_by_dependencies(chain.steps)
        
        for step in sorted_steps:
            try:
                # Wait for dependencies
                for dep_id in step.dependencies:
                    # Find dependency response
                    dep_step = next((s for s in chain.steps if s.step_id == dep_id), None)
                    if dep_step and dep_step.step_id in state:
                        # Use state from dependency
                        dep_state = state[dep_step.step_id]
                        # Merge into current request
                        step.request = self._merge_state(step.request, dep_state)
                
                # Execute request
                if step.request.method.upper() == "GET":
                    response = await http_client.get(
                        step.request.url,
                        headers=step.request.headers,
                        params=step.request.params,
                        session_id=chain.session_id
                    )
                else:
                    response = await http_client.post(
                        step.request.url,
                        data=step.request.data,
                        headers=step.request.headers,
                        session_id=chain.session_id
                    )
                
                responses.append(response)
                
                # Extract state if needed
                if step.extract_state:
                    extracted_state = self._extract_state_from_response(response)
                    state[step.step_id] = extracted_state
                
                # Validate response if needed
                if step.validate_response:
                    is_valid = self._validate_response(response, step)
                    if not is_valid:
                        self.logger.warning(f"Step {step.step_id} validation failed")
            
            except Exception as e:
                self.logger.error(f"Chain step {step.step_id} failed: {e}")
                continue
        
        return responses
    
    def _sort_by_dependencies(self, steps: List[ChainStep]) -> List[ChainStep]:
        """
        Sort steps by dependencies (topological sort).
        
        Args:
            steps: List of chain steps
            
        Returns:
            Sorted steps
        """
        # Simple topological sort
        sorted_steps = []
        remaining = list(steps)
        processed_ids = set()
        
        while remaining:
            # Find steps with no unprocessed dependencies
            ready = [
                s for s in remaining
                if all(dep_id in processed_ids for dep_id in s.dependencies)
            ]
            
            if not ready:
                # Circular dependency or missing dependency
                # Add remaining steps anyway
                sorted_steps.extend(remaining)
                break
            
            # Add ready steps
            for step in ready:
                sorted_steps.append(step)
                processed_ids.add(step.step_id)
                remaining.remove(step)
        
        return sorted_steps
    
    def _extract_state_from_response(self, response: Response) -> Dict[str, Any]:
        """
        Extract state from response.
        
        Args:
            response: HTTP response
            
        Returns:
            State dictionary
        """
        state = {}
        
        # Extract cookies
        if hasattr(response, 'cookies'):
            state["cookies"] = dict(response.cookies)
        
        # Extract headers
        if hasattr(response, 'headers'):
            state["headers"] = dict(response.headers)
        
        # Extract tokens (CSRF, etc.)
        if hasattr(response, 'text'):
            text = response.text()
            # Extract CSRF tokens (algorithmic)
            import re
            csrf_match = re.search(r'name=["\']csrf[_-]?token["\']\s+value=["\']([^"\']+)["\']', text, re.IGNORECASE)
            if csrf_match:
                state["csrf_token"] = csrf_match.group(1)
        
        return state
    
    def _merge_state(self, request: Request, state: Dict[str, Any]) -> Request:
        """
        Merge state into request.
        
        Args:
            request: Request instance
            state: State dictionary
            
        Returns:
            Updated request
        """
        # Merge cookies
        if "cookies" in state:
            cookie_header = "; ".join([f"{k}={v}" for k, v in state["cookies"].items()])
            if cookie_header:
                request.headers["Cookie"] = cookie_header
        
        # Merge CSRF token
        if "csrf_token" in state:
            # Add to headers or data
            if request.data:
                request.data["csrf_token"] = state["csrf_token"]
            else:
                request.headers["X-CSRF-Token"] = state["csrf_token"]
        
        return request
    
    def _validate_response(self, response: Response, step: ChainStep) -> bool:
        """
        Validate response.
        
        Args:
            response: HTTP response
            step: Chain step
            
        Returns:
            True if valid
        """
        # Basic validation: status code
        if hasattr(response, 'status_code'):
            if response.status_code >= 400:
                return False
        
        # Additional validation can be added here
        return True
    
    def extract_dependencies(self, requests: List[Request]) -> Dict[str, List[str]]:
        """
        Extract dependencies between requests.
        
        Args:
            requests: List of requests
            
        Returns:
            Dictionary of request_id -> dependencies
        """
        dependencies = {}
        
        # Analyze requests for dependencies (algorithmic)
        # For example, if request B uses a token from request A's response
        for i, req in enumerate(requests):
            req_id = f"req_{i}"
            deps = []
            
            # Check if this request depends on previous requests
            # (e.g., uses session cookie, CSRF token, etc.)
            if i > 0:
                # Assume dependency on previous request if using same domain
                prev_req = requests[i-1]
                if self._same_domain(req.url, prev_req.url):
                    deps.append(f"req_{i-1}")
            
            dependencies[req_id] = deps
        
        return dependencies
    
    def _same_domain(self, url1: str, url2: str) -> bool:
        """Check if two URLs are on the same domain."""
        from urllib.parse import urlparse
        parsed1 = urlparse(url1)
        parsed2 = urlparse(url2)
        return parsed1.netloc == parsed2.netloc

