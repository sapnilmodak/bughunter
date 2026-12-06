"""
Test Executor - YAML test execution

Executes YAML tests, binds parameters, generates payloads, collects responses,
and evaluates results. Zero hardcoded execution rules.
"""

import asyncio
from typing import Optional, Dict, Any, List
from urllib.parse import urlparse, urlencode

from siorf.utils.logger import Logger
from siorf.utils.http_client import HTTPClient
from siorf.discovery import HTMLCrawler
from siorf.attack_engine.payload_generator import PayloadGenerator
from siorf.attack_engine.mutator import Mutator
from .parser import YAMLParser


class TestExecutor:
    """
    Test executor for SIORF YAML tests.
    
    Async test execution with intelligent parameter binding.
    Zero hardcoded execution rules - all adaptive.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize test executor.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        self.parser = YAMLParser(config=config)
        self.http_client = HTTPClient(config=config.get("http", {}))
    
    async def execute(
        self,
        test: Dict[str, Any],
        target: str,
        session_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Execute YAML test.
        
        Args:
            test: Test dictionary
            target: Target URL
            session_id: Optional session identifier
            
        Returns:
            Execution result dictionary
        """
        self.logger.info(f"Executing test: {test.get('test', {}).get('id', 'unknown')}")
        
        # Extract test parameters
        params = self.parser.extract_parameters(test)
        config = self.parser.extract_config(test)
        
        # Resolve endpoint
        endpoint = self._resolve_endpoint(params["endpoint"], target)
        
        # Resolve method
        method = self._resolve_method(params["method"])
        
        # Resolve parameters
        test_params = self._resolve_parameters(params["parameters"], endpoint)
        
        # Generate payloads (will be implemented with attack engine)
        payloads = await self._generate_payloads(test, params, config)
        
        # Execute tests
        results = []
        for payload in payloads:
            try:
                result = await self._execute_payload(
                    endpoint=endpoint,
                    method=method,
                    parameters=test_params,
                    payload=payload,
                    session_id=session_id
                )
                results.append(result)
            except Exception as e:
                self.logger.warning(f"Payload execution failed: {e}")
                continue
        
        # Evaluate results
        evaluation = self._evaluate_results(results, test, params)
        
        return {
            "test_id": test.get("test", {}).get("id"),
            "endpoint": endpoint,
            "method": method,
            "payloads_tested": len(payloads),
            "results": results,
            "evaluation": evaluation,
            "success": evaluation.get("vulnerability_detected", False)
        }
    
    def _resolve_endpoint(self, endpoint_pattern: str, target: str) -> str:
        """
        Resolve endpoint pattern to actual URL.
        
        Args:
            endpoint_pattern: Endpoint pattern from test
            target: Target base URL
            
        Returns:
            Resolved endpoint URL
        """
        if endpoint_pattern == "*":
            return target
        
        # If pattern is relative, join with target
        if endpoint_pattern.startswith("/"):
            from urllib.parse import urljoin
            return urljoin(target, endpoint_pattern)
        
        # If pattern is absolute, use as-is
        if endpoint_pattern.startswith(("http://", "https://")):
            return endpoint_pattern
        
        # Default: join with target
        from urllib.parse import urljoin
        return urljoin(target, endpoint_pattern)
    
    def _resolve_method(self, method_spec: Any) -> str:
        """
        Resolve HTTP method.
        
        Args:
            method_spec: Method specification (string or list)
            
        Returns:
            HTTP method string
        """
        if method_spec == "*":
            return "GET"  # Default
        
        if isinstance(method_spec, list):
            return method_spec[0]  # Use first method
        
        return str(method_spec).upper()
    
    def _resolve_parameters(self, param_spec: List[str], endpoint: str) -> List[str]:
        """
        Resolve parameter names.
        
        Args:
            param_spec: Parameter specification
            endpoint: Endpoint URL
            
        Returns:
            List of parameter names
        """
        if not param_spec or param_spec == ["*"]:
            # Try to infer from endpoint
            parsed = urlparse(endpoint)
            params = []
            
            # Extract from query string
            if parsed.query:
                from urllib.parse import parse_qs
                query_params = parse_qs(parsed.query)
                params.extend(query_params.keys())
            
            # If still empty, use common parameter names
            if not params:
                params = ["id", "q", "search", "query", "name", "user", "email"]
            
            return params
        
        return param_spec
    
    async def _generate_payloads(
        self,
        test: Dict[str, Any],
        params: Dict[str, Any],
        config: Dict[str, Any]
    ) -> List[str]:
        """
        Generate payloads from test configuration.
        
        Args:
            test: Test dictionary
            params: Extracted parameters
            config: Test configuration
            
        Returns:
            List of payloads
        """
        generator = params["generator"]
        context = params.get("context", "auto")
        payload_config = test.get("payload", {})
        count = payload_config.get("count")

        payloads: List[str] = []
        payload_generator = PayloadGenerator(config=self.config.get("attack_engine", {}))

        if isinstance(generator, str) and generator.endswith("-auto"):
            vuln_type = generator.replace("-auto", "")
            payloads = payload_generator.generate(
                vuln_type=vuln_type,
                context=context,
                count=count,
                yaml_config=payload_config
            )
        elif generator == "custom":
            custom = payload_config.get("custom", [])
            payloads = custom if isinstance(custom, list) else [custom]
        else:
            # Fall back to generator as vuln type or generic
            fallback_type = generator if isinstance(generator, str) else "generic"
            payloads = payload_generator.generate(
                vuln_type=fallback_type,
                context=context,
                count=count,
                yaml_config=payload_config
            )

        # Apply mutations if configured and payloads are custom
        mutation_config = config.get("mutation", {})
        if mutation_config.get("enabled", False) and payloads:
            mutator = Mutator(config=mutation_config)
            strategy = mutation_config.get("strategy", "intelligent")
            mutated: List[str] = []
            for payload in payloads:
                mutated.extend(mutator.mutate(payload, strategy=strategy, context=context))
            # Keep originals + mutated, de-dupe
            payloads = list(dict.fromkeys(payloads + mutated))

        return payloads
    
    async def _execute_payload(
        self,
        endpoint: str,
        method: str,
        parameters: List[str],
        payload: str,
        session_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Execute single payload.
        
        Args:
            endpoint: Endpoint URL
            method: HTTP method
            parameters: Parameter names
            payload: Payload to inject
            session_id: Optional session identifier
            
        Returns:
            Execution result dictionary
        """
        try:
            # Build request
            if method.upper() == "GET":
                # Inject payload in query parameters
                parsed = urlparse(endpoint)
                query_params = {}
                
                if parsed.query:
                    from urllib.parse import parse_qs
                    existing = parse_qs(parsed.query)
                    query_params.update({k: v[0] if v else "" for k, v in existing.items()})
                
                # Add payload to first parameter
                if parameters:
                    query_params[parameters[0]] = payload
                
                # Build URL
                new_query = urlencode(query_params)
                url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{new_query}"
                
                response = await self.http_client.get(url, session_id=session_id)
                
            elif method.upper() == "POST":
                # Inject payload in POST data
                data = {}
                if parameters:
                    data[parameters[0]] = payload
                
                response = await self.http_client.post(
                    endpoint,
                    data=data,
                    session_id=session_id
                )
            else:
                # Default to GET
                response = await self.http_client.get(endpoint, session_id=session_id)
            
            return {
                "payload": payload,
                "status_code": response.status_code,
                "response_length": len(response.body),
                "response_time": response.elapsed_time,
                "response_body": response.body.decode('utf-8', errors='ignore')[:1000],
                "headers": dict(response.headers)
            }
            
        except Exception as e:
            self.logger.error(f"Payload execution failed: {e}")
            return {
                "payload": payload,
                "error": str(e),
                "success": False
            }
    
    def _evaluate_results(
        self,
        results: List[Dict[str, Any]],
        test: Dict[str, Any],
        params: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        Evaluate test results.
        
        Args:
            results: List of execution results
            test: Test dictionary
            params: Extracted parameters
            
        Returns:
            Evaluation dictionary
        """
        evaluation = {
            "vulnerability_detected": False,
            "confidence": 0.0,
            "metrics": {},
            "details": []
        }
        
        # Check for reflection
        for result in results:
            if "error" in result:
                continue
            
            payload = result.get("payload", "")
            response_body = result.get("response_body", "")
            
            # Check reflection
            if payload and payload in response_body:
                evaluation["metrics"]["reflection"] = 1.0
                evaluation["vulnerability_detected"] = True
                evaluation["details"].append(f"Payload reflected in response")
            
            # Check status code anomalies
            status_code = result.get("status_code", 0)
            if status_code >= 500:
                evaluation["metrics"]["error"] = 0.5
                evaluation["details"].append(f"Server error: {status_code}")
        
        # Calculate overall confidence
        if evaluation["metrics"]:
            evaluation["confidence"] = sum(evaluation["metrics"].values()) / len(evaluation["metrics"])
        
        return evaluation
