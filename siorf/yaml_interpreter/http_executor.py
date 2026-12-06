"""
HTTP Executor - YAML http block executor

Executes YAML http: blocks with variable resolution, multi-step sequences,
and conditional execution. Zero hardcoded request building.
"""

import asyncio
from typing import Optional, Dict, Any, List
from urllib.parse import urlparse, urljoin

from siorf.utils.logger import Logger
from siorf.utils.http_client import HTTPClient, HTTPResponse
from .variable_resolver import VariableResolver
from .param_selector import ParamSelector, Parameter


class HTTPExecutor:
    """
    HTTP executor for SIORF YAML tests.
    
    Executes http: blocks with full variable resolution.
    Zero hardcoded request building - all from YAML.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize HTTP executor.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        self.http_client = HTTPClient(config=self.config.get("http", {}))
        self.variable_resolver = VariableResolver(config=config)
        self.param_selector = ParamSelector(config=config)
        # Optional callable(method, url) that raises to block a request. When
        # set, redirects are not followed so they cannot leave the allowed hosts.
        self.request_guard = None

    
    async def execute_http_block(
        self,
        http_config: Dict[str, Any],
        context: Optional[Dict[str, Any]] = None
    ) -> HTTPResponse:
        """
        Execute single HTTP block with automatic payload injection.
        
        Args:
            http_config: HTTP block configuration from YAML
            context: Context with variables (may contain payload and parameters)
            
        Returns:
            HTTPResponse instance
        """
        # Update context variables
        if context:
            self.variable_resolver.variables.update(context)
        
        # Check if payload injection is needed
        payload = context.get("payload") if context else None
        parameters = context.get("parameters", []) if context else []
        
        # If payload exists but parameters not discovered, discover them
        if payload and not parameters:
            endpoint = http_config.get("path", "")
            method = http_config.get("method", "GET")
            base_url = context.get("BaseURL", "") if context else ""
            
            if endpoint and base_url:
                # Build full URL for parameter discovery
                from urllib.parse import urljoin
                if not endpoint.startswith(("http://", "https://")):
                    full_url = urljoin(base_url, endpoint)
                else:
                    full_url = endpoint
                
                # Discover parameters
                try:
                    discovered_params = await self.param_selector.discover_parameters(
                        full_url,
                        method
                    )
                    # Select best parameters
                    if discovered_params:
                        selected = self.param_selector.select_parameters(
                            discovered_params,
                            count=3,  # Top 3 parameters
                            strategy="adaptive"
                        )
                        parameters = [p.name for p in selected]
                        context["parameters"] = parameters
                        self.logger.debug(f"Discovered {len(parameters)} parameters for {full_url}")
                except Exception as e:
                    self.logger.debug(f"Parameter discovery failed: {e}")
        
        # Build request from config
        request = self.build_request(http_config, self.variable_resolver.get_all_variables())
        
        # Inject payload into parameters if payload and parameters exist
        if payload and parameters:
            request = self.inject_payload_into_params(request, parameters, payload, method=request.get("method", "GET"))
        
        # Send request
        response = await self.send_request(request, context.get("session_id") if context else None)
        
        return response
    
    async def execute_sequence(
        self,
        sequence: List[Dict[str, Any]],
        context: Optional[Dict[str, Any]] = None
    ) -> List[HTTPResponse]:
        """
        Execute multi-step HTTP sequence.
        
        Args:
            sequence: List of HTTP block configurations
            context: Initial context with variables
            
        Returns:
            List of HTTPResponse instances
        """
        responses = []
        
        # Initialize context
        if context:
            self.variable_resolver.variables.update(context)
        
        # Execute each step
        for i, step_config in enumerate(sequence):
            step_num = i + 1
            
            # Check condition if present
            condition = step_config.get("condition")
            if condition:
                if not self._evaluate_condition(condition, self.variable_resolver.get_all_variables()):
                    self.logger.debug(f"Step {step_num} condition not met, skipping")
                    continue
            
            # Execute HTTP block
            try:
                response = await self.execute_http_block(
                    step_config.get("http", {}),
                    context
                )
                responses.append(response)
                
                # Store step response in variables
                self.variable_resolver.set_variable(f"step{step_num}.status", response.status_code)
                self.variable_resolver.set_variable(f"step{step_num}.body", response.body.decode('utf-8', errors='ignore'))
                
                # Extract variables from response if extractors present
                extractors = step_config.get("extractors", [])
                if extractors:
                    extracted = self.variable_resolver.extract_variables(response, extractors)
                    self.logger.debug(f"Step {step_num} extracted variables: {extracted}")
                
                # Update context for next step
                if context:
                    context.update(self.variable_resolver.get_all_variables())
            
            except Exception as e:
                self.logger.error(f"Step {step_num} failed: {e}")
                # Store error in variables
                self.variable_resolver.set_variable(f"step{step_num}.error", str(e))
                continue
        
        return responses
    
    def build_request(
        self,
        http_config: Dict[str, Any],
        variables: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        Build HTTP request from YAML config.
        
        Args:
            http_config: HTTP block configuration
            variables: Variable values
            
        Returns:
            Request dictionary
        """
        # Resolve method
        method = self.variable_resolver.resolve_variables(
            str(http_config.get("method", "GET")),
            variables
        ).upper()
        
        # Resolve path
        path = self.variable_resolver.resolve_variables(
            str(http_config.get("path", "/")),
            variables
        )
        
        # Resolve full URL
        base_url = variables.get("BaseURL", "")
        if not path.startswith(("http://", "https://")):
            if path.startswith("/"):
                url = urljoin(base_url, path)
            else:
                url = urljoin(base_url + "/", path)
        else:
            url = path
        
        # Resolve headers
        headers = {}
        http_headers = http_config.get("headers", {})
        for key, value in http_headers.items():
            resolved_key = self.variable_resolver.resolve_variables(str(key), variables)
            resolved_value = self.variable_resolver.resolve_variables(str(value), variables)
            headers[resolved_key] = resolved_value
        
        # Resolve body
        body = None
        body_config = http_config.get("body")
        if body_config:
            if isinstance(body_config, dict):
                # Resolve each body field
                body = {}
                for key, value in body_config.items():
                    resolved_key = self.variable_resolver.resolve_variables(str(key), variables)
                    resolved_value = self.variable_resolver.resolve_variables(str(value), variables)
                    body[resolved_key] = resolved_value
            elif isinstance(body_config, str):
                body = self.variable_resolver.resolve_variables(body_config, variables)
        
        # Resolve params (query parameters)
        params = {}
        params_config = http_config.get("params", {})
        for key, value in params_config.items():
            resolved_key = self.variable_resolver.resolve_variables(str(key), variables)
            resolved_value = self.variable_resolver.resolve_variables(str(value), variables)
            params[resolved_key] = resolved_value
        
        return {
            "method": method,
            "url": url,
            "headers": headers,
            "body": body,
            "params": params
        }
    
    async def send_request(
        self,
        request: Dict[str, Any],
        session_id: Optional[str] = None
    ) -> HTTPResponse:
        """
        Send HTTP request.
        
        Args:
            request: Request dictionary
            session_id: Optional session identifier
            
        Returns:
            HTTPResponse instance
        """
        method = request["method"]
        url = request["url"]
        headers = request.get("headers", {})
        body = request.get("body")
        params = request.get("params", {})
        
        # Add params to URL if GET
        if method == "GET" and params:
            from urllib.parse import urlencode
            parsed = urlparse(url)
            existing_params = {}
            if parsed.query:
                from urllib.parse import parse_qs
                existing_params = {k: v[0] if v else "" for k, v in parse_qs(parsed.query).items()}
            existing_params.update(params)
            new_query = urlencode(existing_params)
            url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{new_query}"
        
        extra: Dict[str, Any] = {}
        if self.request_guard is not None:
            if method not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
                method = "GET"
            self.request_guard(method, url)
            extra["allow_redirects"] = False

        # Send request
        if method == "GET":
            response = await self.http_client.get(
                url,
                headers=headers,
                session_id=session_id,
                **extra
            )
        elif method == "POST":
            response = await self.http_client.post(
                url,
                data=body if isinstance(body, dict) else None,
                json=body if isinstance(body, dict) and not isinstance(body, str) else None,
                headers=headers,
                session_id=session_id,
                **extra
            )
        elif method == "PUT":
            response = await self.http_client.put(
                url,
                data=body if isinstance(body, dict) else None,
                json=body if isinstance(body, dict) and not isinstance(body, str) else None,
                headers=headers,
                session_id=session_id
            )
        elif method == "PATCH":
            response = await self.http_client.patch(
                url,
                data=body if isinstance(body, dict) else None,
                json=body if isinstance(body, dict) and not isinstance(body, str) else None,
                headers=headers,
                session_id=session_id
            )
        elif method == "DELETE":
            response = await self.http_client.delete(
                url,
                data=body if isinstance(body, dict) else None,
                json=body if isinstance(body, dict) and not isinstance(body, str) else None,
                headers=headers,
                session_id=session_id
            )
        else:
            # Default to GET
            response = await self.http_client.get(url, headers=headers, session_id=session_id)
        
        return response
    
    def inject_payload_into_params(
        self,
        request: Dict[str, Any],
        parameters: List[str],
        payload: str,
        method: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Inject payload into discovered parameters in request.
        
        Args:
            request: Request dictionary
            parameters: List of parameter names to inject into
            payload: Payload to inject
            method: HTTP method (if not in request)
            
        Returns:
            Modified request dictionary with payload injected
        """
        method = method or request.get("method", "GET")
        url = request.get("url", "")
        body = request.get("body", {})
        params = request.get("params", {})
        
        # Determine injection strategy (single param vs all params)
        injection_strategy = self.config.get("param_injection", {}).get("strategy", "best")
        
        if injection_strategy == "best" and parameters:
            # Inject into best-scored parameter only
            parameters = [parameters[0]]
        elif injection_strategy == "all":
            # Inject into all parameters in this request
            parameters = list(parameters)
        
        # Inject into query parameters (GET)
        if method.upper() == "GET":
            if not params:
                params = {}
            
            for param in parameters:
                params[param] = payload
            
            request["params"] = params
        
        # Inject into body (POST/PUT/PATCH)
        elif method.upper() in ["POST", "PUT", "PATCH"]:
            if not body:
                body = {}
            
            if isinstance(body, dict):
                for param in parameters:
                    body[param] = payload
            elif isinstance(body, str):
                # String body - try to inject as JSON
                try:
                    import json
                    body_dict = json.loads(body)
                    for param in parameters:
                        body_dict[param] = payload
                    body = body_dict
                except Exception:
                    # If not JSON, append to string (fallback)
                    body = f"{body}&{parameters[0]}={payload}" if parameters else body
            
            request["body"] = body
        
        # Inject into headers (if header parameters)
        elif method.upper() == "DELETE":
            # DELETE can have body or headers
            if not body:
                body = {}
            if isinstance(body, dict):
                for param in parameters:
                    body[param] = payload
            request["body"] = body
        
        # Update payload variable for tracking
        self.variable_resolver.set_payload(payload)
        
        self.logger.debug(f"Injected payload into {len(parameters)} parameters for {method} {url}")
        
        return request
    
    def _evaluate_condition(
        self,
        condition: str,
        variables: Dict[str, Any]
    ) -> bool:
        """
        Evaluate condition expression with support for AND/OR/NOT logic.
        
        Args:
            condition: Condition string (e.g., "{{step1.status}} == 200 AND {{step2.status}} != 404")
            variables: Variable values
            
        Returns:
            True if condition is met
        """
        # Resolve variables in condition
        resolved_condition = self.variable_resolver.resolve_variables(condition, variables)
        
        # Handle nested parentheses first
        while "(" in resolved_condition:
            # Find innermost parentheses
            start = resolved_condition.rfind("(")
            end = resolved_condition.find(")", start)
            if end == -1:
                break
            
            # Evaluate inner expression
            inner = resolved_condition[start + 1:end]
            inner_result = self._evaluate_simple_condition(inner)
            
            # Replace with result
            resolved_condition = (
                resolved_condition[:start] +
                str(inner_result) +
                resolved_condition[end + 1:]
            )
        
        # Evaluate boolean logic (AND/OR/NOT)
        return self._evaluate_boolean_logic(resolved_condition)
    
    def _evaluate_boolean_logic(self, expression: str) -> bool:
        """
        Evaluate boolean logic expression (AND/OR/NOT).
        
        Args:
            expression: Boolean expression string
            
        Returns:
            Boolean result
        """
        # Normalize whitespace
        expression = " ".join(expression.split())
        
        # Handle NOT operators first
        while "NOT " in expression.upper() or "! " in expression:
            # Find NOT
            not_pos = -1
            if "NOT " in expression.upper():
                not_pos = expression.upper().find("NOT ")
            elif "! " in expression:
                not_pos = expression.find("! ")
            
            if not_pos == -1:
                break
            
            # Find the operand after NOT
            if "NOT " in expression.upper():
                not_end = not_pos + 4
            else:
                not_end = not_pos + 2
            
            # Find end of operand (next operator or end)
            operand_end = len(expression)
            for op in [" AND ", " OR ", " NOT ", " ! "]:
                pos = expression.upper().find(op, not_end)
                if pos != -1 and pos < operand_end:
                    operand_end = pos
            
            # Extract and evaluate operand
            operand = expression[not_end:operand_end].strip()
            operand_result = self._evaluate_simple_condition(operand)
            
            # Replace with negated result
            expression = (
                expression[:not_pos] +
                str(not operand_result) +
                expression[operand_end:]
            )
        
        # Evaluate AND operators (higher precedence)
        while " AND " in expression.upper():
            and_pos = expression.upper().find(" AND ")
            
            # Find left and right operands
            left_end = and_pos
            right_start = and_pos + 5
            
            # Find left operand start
            left_start = 0
            for op in [" AND ", " OR "]:
                pos = expression.upper().rfind(op, 0, and_pos)
                if pos != -1:
                    left_start = pos + len(op)
                    break
            
            # Find right operand end
            right_end = len(expression)
            for op in [" AND ", " OR "]:
                pos = expression.upper().find(op, right_start)
                if pos != -1 and pos < right_end:
                    right_end = pos
            
            # Extract operands
            left = expression[left_start:left_end].strip()
            right = expression[right_start:right_end].strip()
            
            # Evaluate
            left_result = self._evaluate_simple_condition(left)
            right_result = self._evaluate_simple_condition(right)
            result = left_result and right_result
            
            # Replace
            expression = (
                expression[:left_start] +
                str(result) +
                expression[right_end:]
            )
        
        # Evaluate OR operators
        while " OR " in expression.upper():
            or_pos = expression.upper().find(" OR ")
            
            # Find left and right operands
            left_end = or_pos
            right_start = or_pos + 4
            
            # Find left operand start
            left_start = 0
            pos = expression.upper().rfind(" OR ", 0, or_pos)
            if pos != -1:
                left_start = pos + 4
            
            # Find right operand end
            right_end = len(expression)
            pos = expression.upper().find(" OR ", right_start)
            if pos != -1:
                right_end = pos
            
            # Extract operands
            left = expression[left_start:left_end].strip()
            right = expression[right_start:right_end].strip()
            
            # Evaluate
            left_result = self._evaluate_simple_condition(left)
            right_result = self._evaluate_simple_condition(right)
            result = left_result or right_result
            
            # Replace
            expression = (
                expression[:left_start] +
                str(result) +
                expression[right_end:]
            )
        
        # Final evaluation
        return self._evaluate_simple_condition(expression)
    
    def _evaluate_simple_condition(self, condition: str) -> bool:
        """
        Evaluate simple condition (comparison operators).
        
        Args:
            condition: Simple condition string
            
        Returns:
            Boolean result
        """
        condition = condition.strip()
        
        # Handle boolean strings
        if condition.lower() == "true":
            return True
        elif condition.lower() == "false":
            return False
        
        # Support string operations
        if ".contains(" in condition:
            # String contains check: "text.contains('substring')"
            import re
            match = re.search(r"(.+)\.contains\(['\"](.+)['\"]\)", condition)
            if match:
                text = match.group(1).strip().strip('"\'')
                substring = match.group(2)
                return substring in text
        
        if ".starts_with(" in condition:
            # String starts_with check
            import re
            match = re.search(r"(.+)\.starts_with\(['\"](.+)['\"]\)", condition)
            if match:
                text = match.group(1).strip().strip('"\'')
                prefix = match.group(2)
                return text.startswith(prefix)
        
        if ".ends_with(" in condition:
            # String ends_with check
            import re
            match = re.search(r"(.+)\.ends_with\(['\"](.+)['\"]\)", condition)
            if match:
                text = match.group(1).strip().strip('"\'')
                suffix = match.group(2)
                return text.endswith(suffix)
        
        # Comparison operators
        if "==" in condition:
            left, right = condition.split("==", 1)
            left = left.strip().strip('"\'')
            right = right.strip().strip('"\'')
            return left == right
        
        elif "!=" in condition:
            left, right = condition.split("!=", 1)
            left = left.strip().strip('"\'')
            right = right.strip().strip('"\'')
            return left != right
        
        elif ">=" in condition:
            left, right = condition.split(">=", 1)
            try:
                return float(left.strip()) >= float(right.strip())
            except ValueError:
                return False
        
        elif "<=" in condition:
            left, right = condition.split("<=", 1)
            try:
                return float(left.strip()) <= float(right.strip())
            except ValueError:
                return False
        
        elif ">" in condition:
            left, right = condition.split(">", 1)
            try:
                return float(left.strip()) > float(right.strip())
            except ValueError:
                return False
        
        elif "<" in condition:
            left, right = condition.split("<", 1)
            try:
                return float(left.strip()) < float(right.strip())
            except ValueError:
                return False
        
        else:
            # Default: truthy check
            return bool(condition)
    
    async def cleanup(self) -> None:
        """
        Cleanup resources, including HTTP client session.
        
        Should be called when the executor is no longer needed.
        """
        if hasattr(self, 'http_client') and self.http_client:
            try:
                await self.http_client.close()
                self.logger.debug("HTTPClient closed in HTTPExecutor")
            except Exception as e:
                self.logger.warning(f"Error closing HTTPClient: {e}")
    
    async def close(self) -> None:
        """Alias for cleanup() for consistency."""
        await self.cleanup()

