"""
App-Layer DoS Engine - Application-layer DoS testing

Tests application-layer DoS vulnerabilities including GraphQL depth attacks,
ReDoS, resource exhaustion, and slow HTTP requests.
Must NOT test network floods or connection floods (BitMEX requirement).
"""

import asyncio
import time
from typing import Optional, Dict, Any, List
from urllib.parse import urlparse

from siorf.utils.logger import Logger
from siorf.utils.http_client import HTTPClient, HTTPResponse


class AppLayerDoSEngine:
    """
    Application-layer DoS testing engine for SIORF.
    
    Tests app-layer DoS vulnerabilities (permitted by BitMEX).
    Does NOT test network floods or connection floods.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize app-layer DoS engine.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        
        self.http_client = HTTPClient(config=self.config.get("http", {}))
        
        # HackerOne compliance components
        from siorf.core.attack_engine_base import AttackEngineBase
        self.base = AttackEngineBase(config=config)
    
    async def test(
        self,
        endpoint: str,
        session_id: Optional[str] = None
    ) -> Optional[Dict[str, Any]]:
        """
        Test for application-layer DoS vulnerabilities.
        
        Args:
            endpoint: Endpoint URL
            session_id: Optional session identifier
            
        Returns:
            Finding dictionary if DoS detected, None otherwise
        """
        # HackerOne: Validate scope before testing
        is_valid, reason = await self.base.validate_scope(endpoint)
        if not is_valid:
            self.logger.warning(f"Out of scope: {reason}")
            return None
        
        self.logger.info(f"Testing app-layer DoS on {endpoint}")
        
        # Test GraphQL depth attack
        graphql_dos = await self._test_graphql_depth_attack(endpoint, session_id)
        
        # Test ReDoS (Regex DoS)
        redos = await self._test_redos(endpoint, session_id)
        
        # Test resource exhaustion
        resource_exhaustion = await self._test_resource_exhaustion(endpoint, session_id)
        
        # Test slow HTTP requests
        slow_request = await self._test_slow_request(endpoint, session_id)
        
        # Combine results
        if graphql_dos.get("vulnerable") or \
           redos.get("vulnerable") or \
           resource_exhaustion.get("vulnerable") or \
           slow_request.get("vulnerable"):
            
            return {
                "vulnerability": "app_layer_dos",
                "endpoint": endpoint,
                "graphql_dos": graphql_dos,
                "redos": redos,
                "resource_exhaustion": resource_exhaustion,
                "slow_request": slow_request,
                "confidence": max(
                    graphql_dos.get("confidence", 0.0),
                    redos.get("confidence", 0.0),
                    resource_exhaustion.get("confidence", 0.0),
                    slow_request.get("confidence", 0.0)
                )
            }
        
        return None
    
    async def _test_graphql_depth_attack(
        self,
        endpoint: str,
        session_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Test GraphQL depth attack (expensive queries).
        
        Args:
            endpoint: Endpoint URL
            session_id: Optional session identifier
            
        Returns:
            Test result dictionary
        """
        result = {
            "vulnerable": False,
            "confidence": 0.0,
            "max_depth": 0
        }
        
        # Check if endpoint is GraphQL
        if not self._is_graphql_endpoint(endpoint):
            return result
        
        # Test increasing query depth
        for depth in [10, 20, 50, 100]:
            try:
                query = self._generate_deep_query(depth)
                
                start_time = time.time()
                response = await self.http_client.post(
                    endpoint,
                    json={"query": query},
                    session_id=session_id
                )
                elapsed = time.time() - start_time
                
                # If response takes too long or times out, might be vulnerable
                if elapsed > 5.0 or (response and response.status_code == 500):
                    result["vulnerable"] = True
                    result["confidence"] = 0.8
                    result["max_depth"] = depth
                    break
                    
            except Exception:
                # Timeout or error might indicate vulnerability
                result["vulnerable"] = True
                result["confidence"] = 0.7
                result["max_depth"] = depth
                break
        
        return result
    
    def _is_graphql_endpoint(self, endpoint: str) -> bool:
        """Check if endpoint is GraphQL."""
        graphql_indicators = ["/graphql", "/api/graphql", "/graph", "/gql"]
        return any(indicator in endpoint.lower() for indicator in graphql_indicators)
    
    def _generate_deep_query(self, depth: int) -> str:
        """Generate deep GraphQL query."""
        query = "query {"
        for i in range(depth):
            query += f"level{i} {{ "
        query += "id " * depth
        query += "}" * depth
        query += "}"
        return query
    
    async def _test_redos(
        self,
        endpoint: str,
        session_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Test ReDoS (Regex Denial of Service).
        
        Args:
            endpoint: Endpoint URL
            session_id: Optional session identifier
            
        Returns:
            Test result dictionary
        """
        result = {
            "vulnerable": False,
            "confidence": 0.0,
            "payload": None
        }
        
        # Generate ReDoS payloads (evil regex patterns)
        redos_payloads = [
            "a" * 1000 + "!",
            "a" * 10000 + "!",
            "a" * 100 + "b" * 100 + "c" * 100,
            "a" + "a" * 50 + "b" * 50 + "c" * 50
        ]
        
        baseline_time = None
        
        for payload in redos_payloads:
            try:
                start_time = time.time()
                response = await self.http_client.post(
                    endpoint,
                    data={"input": payload},
                    session_id=session_id
                )
                elapsed = time.time() - start_time
                
                if not baseline_time:
                    baseline_time = elapsed
                
                # If response time increases significantly, might be ReDoS
                if elapsed > baseline_time * 10 and elapsed > 2.0:
                    result["vulnerable"] = True
                    result["confidence"] = 0.75
                    result["payload"] = payload[:100] + "..."
                    break
                    
            except Exception:
                continue
        
        return result
    
    async def _test_resource_exhaustion(
        self,
        endpoint: str,
        session_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Test resource exhaustion (large payloads, nested structures).
        
        Args:
            endpoint: Endpoint URL
            session_id: Optional session identifier
            
        Returns:
            Test result dictionary
        """
        result = {
            "vulnerable": False,
            "confidence": 0.0,
            "payload_size": 0
        }
        
        # Test large JSON payloads
        large_payloads = [
            {"data": "x" * 10000},
            {"data": "x" * 100000},
            {"nested": {"level1": {"level2": {"level3": {"data": "x" * 1000}}}}},
            {"array": ["x"] * 10000}
        ]
        
        for payload in large_payloads:
            try:
                start_time = time.time()
                response = await self.http_client.post(
                    endpoint,
                    json=payload,
                    session_id=session_id
                )
                elapsed = time.time() - start_time
                
                # If response takes too long or errors, might be vulnerable
                if elapsed > 5.0 or (response and response.status_code == 500):
                    result["vulnerable"] = True
                    result["confidence"] = 0.7
                    result["payload_size"] = len(str(payload))
                    break
                    
            except Exception:
                # Timeout might indicate vulnerability
                result["vulnerable"] = True
                result["confidence"] = 0.65
                result["payload_size"] = len(str(payload))
                break
        
        return result
    
    async def _test_slow_request(
        self,
        endpoint: str,
        session_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Test slow HTTP requests (slowloris-style, but app-layer).
        
        Args:
            endpoint: Endpoint URL
            session_id: Optional session identifier
            
        Returns:
            Test result dictionary
        """
        result = {
            "vulnerable": False,
            "confidence": 0.0
        }
        
        # Test with very slow body transmission
        # Note: This is app-layer, not network-layer
        try:
            # Send request with large body that takes time to process
            large_data = "x" * 1000000  # 1MB
            
            start_time = time.time()
            response = await self.http_client.post(
                endpoint,
                data={"data": large_data},
                session_id=session_id
            )
            elapsed = time.time() - start_time
            
            # If request takes very long, might be vulnerable
            if elapsed > 10.0:
                result["vulnerable"] = True
                result["confidence"] = 0.6
                
        except Exception:
            # Timeout might indicate vulnerability
            result["vulnerable"] = True
            result["confidence"] = 0.5
        
        return result

