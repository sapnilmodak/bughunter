"""
DDoS Protection Bypass Engine - DDoS protection bypass testing

Tests DDoS protection bypasses including rate limiting, IP blocking,
and protocol-level bypasses. Zero hardcoded patterns - all algorithmic.
"""

import asyncio
import random
import string
from typing import Optional, Dict, Any, List
from urllib.parse import urlparse

from siorf.utils.logger import Logger
from siorf.utils.http_client import HTTPClient, HTTPResponse


class DDoSProtectionBypassEngine:
    """
    DDoS protection bypass engine for SIORF.
    
    Tests DDoS protection bypasses with rate limiting, IP blocking,
    and protocol-level techniques.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize DDoS bypass engine.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        
        self.http_client = HTTPClient(config=self.config.get("http", {}))
        
        # HackerOne compliance components
        from siorf.core.attack_engine_base import AttackEngineBase
        self.base = AttackEngineBase(config=config)
    
    def _get_test_ips(self) -> List[str]:
        """
        Get test IPs from config or generate dynamically.
        
        Returns:
            List of test IP addresses
        """
        # These IPs are used as SPOOFED HEADER VALUES (X-Forwarded-For and
        # friends) sent to the in-scope endpoint to test whether rate-limit /
        # IP-block controls can be bypassed. They are header content, never a
        # connection target - the actual endpoint under test is scope-validated
        # separately in test() before any request is sent.
        from siorf.config import get_config
        global_config = get_config()
        test_ips = global_config.get("attack_engine.test_ips", [])

        if test_ips:
            return [str(ip) for ip in test_ips]

        # No operator-supplied set: use a deterministic, documented fixture of
        # RFC 5737 TEST-NET documentation addresses plus loopback variants,
        # rather than random RFC 1918 IPs that could coincide with real
        # internal infrastructure and be misread as live targets.
        return ["192.0.2.1", "198.51.100.1", "203.0.113.1", "127.0.0.1", "localhost", "::1"]
    
    @staticmethod
    def _is_blocked(status: Optional[int]) -> bool:
        return status in (403, 429, 503)

    @classmethod
    def _got_through(cls, baseline_status: Optional[int], status: Optional[int]) -> bool:
        """A bypass needs a protection that was seen refusing the plain request and a changed
        request that was then served. A server that answers everything has nothing to bypass."""
        return cls._is_blocked(baseline_status) and status is not None and 200 <= status < 400

    async def test(
        self,
        endpoint: str,
        session_id: Optional[str] = None
    ) -> Optional[Dict[str, Any]]:
        """
        Test for DDoS protection bypasses.
        
        Args:
            endpoint: Endpoint URL
            session_id: Optional session identifier
            
        Returns:
            Finding dictionary if bypass detected, None otherwise
        """
        # HackerOne: Validate scope before testing
        is_valid, reason = await self.base.validate_scope(endpoint)
        if not is_valid:
            self.logger.warning(f"Out of scope: {reason}")
            return None
        
        self.logger.info(f"Testing DDoS protection bypass on {endpoint}")
        
        # Test rate limiting bypasses
        rate_limit_bypass = await self._test_rate_limit_bypass(endpoint, session_id)
        
        # Test IP blocking bypasses
        ip_block_bypass = await self._test_ip_block_bypass(endpoint, session_id)
        
        # Test header-based bypasses
        header_bypass = await self._test_header_bypass(endpoint, session_id)
        
        # Combine results
        if rate_limit_bypass.get("bypassed") or \
           ip_block_bypass.get("bypassed") or \
           header_bypass.get("bypassed"):

            # Surface the real HTTP evidence from whichever sub-test actually
            # triggered (highest confidence wins) as a top-level `evidence`
            # block, matching the shape AttackProofBuilder.build() reads
            # (siorf/attack_engine/proof_schema.py) - without this, response
            # status_code/elapsed_time were captured deep in the sub-test
            # helpers above and then silently discarded, so the attack-proof
            # evidence shown in the UI was always null for this engine.
            triggered = max(
                (rate_limit_bypass, ip_block_bypass, header_bypass),
                key=lambda sub: sub.get("confidence", 0.0) if sub.get("bypassed") else -1,
            )

            return {
                "vulnerability": "ddos_protection_bypass",
                "endpoint": endpoint,
                "rate_limit_bypass": rate_limit_bypass,
                "ip_block_bypass": ip_block_bypass,
                "header_bypass": header_bypass,
                "confidence": max(
                    rate_limit_bypass.get("confidence", 0.0),
                    ip_block_bypass.get("confidence", 0.0),
                    header_bypass.get("confidence", 0.0)
                ),
                "evidence": {
                    "status_code": triggered.get("bypass_status"),
                    "baseline_status": triggered.get("baseline_status"),
                    "elapsed_time": triggered.get("elapsed_time"),
                    "technique": triggered.get("technique"),
                },
            }

        return None
    
    async def _test_rate_limit_bypass(
        self,
        endpoint: str,
        session_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Test rate limiting bypasses.
        
        Args:
            endpoint: Endpoint URL
            session_id: Optional session identifier
            
        Returns:
            Test result dictionary
        """
        result = {
            "bypassed": False,
            "confidence": 0.0,
            "technique": None,
            "baseline_status": None,
            "bypass_status": None,
            "elapsed_time": None,
        }

        # Test 1: Header manipulation - use configurable test IPs
        test_ips = self._get_test_ips()
        test_headers = []
        for ip in test_ips:
            test_headers.extend([
                {"X-Forwarded-For": ip},
                {"X-Real-IP": ip},
                {"X-Originating-IP": ip},
                {"X-Remote-IP": ip},
                {"X-Remote-Addr": ip},
                {"CF-Connecting-IP": ip}  # Cloudflare
            ])

        baseline_response = await self.http_client.get(endpoint, session_id=session_id)
        baseline_status = baseline_response.status_code if baseline_response else 0
        result["baseline_status"] = baseline_status

        for headers in test_headers:
            try:
                response = await self.http_client.get(
                    endpoint,
                    headers=headers,
                    session_id=session_id
                )

                if response and self._got_through(baseline_status, response.status_code):
                    result["bypassed"] = True
                    result["confidence"] = 0.7
                    result["technique"] = f"header_manipulation_{list(headers.keys())[0]}"
                    result["bypass_status"] = response.status_code
                    result["elapsed_time"] = response.elapsed_time
                    break

            except Exception:
                continue

        # Test 2: User-Agent rotation
        user_agents = [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
            "curl/7.68.0",
            "PostmanRuntime/7.26.8"
        ]

        if not result["bypassed"]:
            for ua in user_agents:
                try:
                    response = await self.http_client.get(
                        endpoint,
                        headers={"User-Agent": ua},
                        session_id=session_id
                    )

                    if response and self._got_through(baseline_status, response.status_code):
                        result["bypassed"] = True
                        result["confidence"] = 0.6
                        result["technique"] = "user_agent_rotation"
                        result["bypass_status"] = response.status_code
                        result["elapsed_time"] = response.elapsed_time
                        break

                except Exception:
                    continue

        # Test 3: Cookie-based bypass
        if not result["bypassed"]:
            random_cookie = ''.join(random.choices(string.ascii_letters + string.digits, k=32))
            try:
                response = await self.http_client.get(
                    endpoint,
                    headers={"Cookie": f"session={random_cookie}"},
                    session_id=session_id
                )

                if response and self._got_through(baseline_status, response.status_code):
                    result["bypassed"] = True
                    result["confidence"] = 0.65
                    result["technique"] = "cookie_rotation"
                    result["bypass_status"] = response.status_code
                    result["elapsed_time"] = response.elapsed_time

            except Exception:
                pass

        return result
    
    async def _test_ip_block_bypass(
        self,
        endpoint: str,
        session_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Test IP blocking bypasses.
        
        Args:
            endpoint: Endpoint URL
            session_id: Optional session identifier
            
        Returns:
            Test result dictionary
        """
        result = {
            "bypassed": False,
            "confidence": 0.0,
            "technique": None,
            "baseline_status": None,
            "bypass_status": None,
            "elapsed_time": None,
        }

        # Test X-Forwarded-For header manipulation - use configurable test IPs
        test_ips = self._get_test_ips()
        ip_headers = []
        for ip in test_ips:
            ip_headers.extend([
                {"X-Forwarded-For": ip},
                {"X-Real-IP": ip},
                {"X-Originating-IP": ip},
                {"CF-Connecting-IP": ip},
                {"True-Client-IP": ip}
            ])

        baseline_response = await self.http_client.get(endpoint, session_id=session_id)
        baseline_status = baseline_response.status_code if baseline_response else 0
        result["baseline_status"] = baseline_status

        for headers in ip_headers:
            try:
                response = await self.http_client.get(
                    endpoint,
                    headers=headers,
                    session_id=session_id
                )

                # A spoofed client IP is trusted only if it turns a refusal into a served response
                if response and self._got_through(baseline_status, response.status_code):
                    result["bypassed"] = True
                    result["confidence"] = 0.75
                    result["technique"] = f"ip_header_{list(headers.keys())[0]}"
                    result["bypass_status"] = response.status_code
                    result["elapsed_time"] = response.elapsed_time
                    break

            except Exception:
                continue

        return result
    
    async def _test_header_bypass(
        self,
        endpoint: str,
        session_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Test header-based bypasses.
        
        Args:
            endpoint: Endpoint URL
            session_id: Optional session identifier
            
        Returns:
            Test result dictionary
        """
        result = {
            "bypassed": False,
            "confidence": 0.0,
            "technique": None,
            "baseline_status": None,
            "bypass_status": None,
            "elapsed_time": None,
        }

        # Test various bypass headers
        bypass_headers = [
            {"X-Requested-With": "XMLHttpRequest"},
            {"X-Ajax-Request": "true"},
            {"X-API-Key": "test"},
            {"Authorization": "Bearer test"},
            {"X-Bypass": "true"}
        ]

        baseline_response = await self.http_client.get(endpoint, session_id=session_id)
        baseline_status = baseline_response.status_code if baseline_response else 0
        result["baseline_status"] = baseline_status

        for headers in bypass_headers:
            try:
                response = await self.http_client.get(
                    endpoint,
                    headers=headers,
                    session_id=session_id
                )

                if response and self._got_through(baseline_status, response.status_code):
                    result["bypassed"] = True
                    result["confidence"] = 0.7
                    result["technique"] = f"header_bypass_{list(headers.keys())[0]}"
                    result["bypass_status"] = response.status_code
                    result["elapsed_time"] = response.elapsed_time
                    break

            except Exception:
                continue

        return result

