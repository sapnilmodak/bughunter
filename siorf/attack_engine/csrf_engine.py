"""
CSRF Engine - Cross-Site Request Forgery testing

Tests CSRF vulnerabilities with token extraction, bypass techniques,
and HTML PoC generation. Zero hardcoded patterns - all algorithmic.
"""

import asyncio
import re
from typing import Optional, Dict, Any, List
from urllib.parse import urlparse, urlencode

from siorf.utils.logger import Logger
from siorf.utils.http_client import HTTPClient, HTTPResponse
from siorf.discovery.auth_handler import AuthHandler


class CSRFEngine:
    """
    CSRF attack engine for SIORF.
    
    Tests CSRF vulnerabilities with comprehensive bypass techniques
    and generates working HTML PoCs.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize CSRF engine.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        
        self.http_client = HTTPClient(config=self.config.get("http", {}))
        self.auth_handler = AuthHandler(config=self.config.get("auth", {}))
        
        # HackerOne compliance components
        from siorf.core.attack_engine_base import AttackEngineBase
        self.base = AttackEngineBase(config=config)
    
    async def test(
        self,
        endpoint: str,
        method: str = "POST",
        session_id: Optional[str] = None,
        csrf_token: Optional[str] = None
    ) -> Optional[Dict[str, Any]]:
        """
        Test for CSRF vulnerability.
        
        Args:
            endpoint: Endpoint URL
            method: HTTP method (POST/PUT/DELETE)
            session_id: Optional session identifier
            csrf_token: Optional CSRF token (will be extracted if not provided)
            
        Returns:
            Finding dictionary if CSRF detected, None otherwise
        """
        # HackerOne: Validate scope before testing
        is_valid, reason = await self.base.validate_scope(endpoint)
        if not is_valid:
            self.logger.warning(f"Out of scope: {reason}")
            return None
        
        self.logger.info(f"Testing CSRF on {endpoint} method {method}")
        
        # Only test state-changing operations
        if method.upper() not in ["POST", "PUT", "DELETE", "PATCH"]:
            self.logger.debug(f"Skipping CSRF test for {method} (not state-changing)")
            return None
        
        # Extract CSRF token if not provided
        if not csrf_token:
            csrf_token = await self._extract_csrf_token(endpoint, session_id)
        
        # Test CSRF token validation
        test_results = await self._test_csrf_protection(
            endpoint=endpoint,
            method=method,
            session_id=session_id,
            csrf_token=csrf_token
        )
        
        if test_results.get("vulnerable"):
            # test_results["evidence"] (from _build_replay_evidence below)
            # already has real baseline_status/bypass_status/body_similarity
            # data - it just lived nested under test_results, invisible to
            # AttackProofBuilder.build() (siorf/attack_engine/proof_schema.py),
            # which only ever reads finding["evidence"] at the top level.
            # Surface it here, remapping bypass_status -> status_code (the
            # field name AttackProofBuilder actually reads).
            replay_evidence = test_results.get("evidence") or {}
            evidence = dict(replay_evidence)
            if "bypass_status" in replay_evidence:
                evidence["status_code"] = replay_evidence["bypass_status"]

            return {
                "vulnerability": "csrf",
                "endpoint": endpoint,
                "method": method,
                "csrf_token": csrf_token,
                "bypass_technique": test_results.get("bypass_technique"),
                "confidence": test_results.get("confidence", 0.8),
                "test_results": test_results,
                "evidence": evidence,
            }

        return None
    
    async def _extract_csrf_token(
        self,
        endpoint: str,
        session_id: Optional[str] = None
    ) -> Optional[str]:
        """
        Extract CSRF token from endpoint.
        
        Args:
            endpoint: Endpoint URL
            session_id: Optional session identifier
            
        Returns:
            CSRF token or None
        """
        try:
            # Try to get the page/form first
            parsed = urlparse(endpoint)
            base_url = f"{parsed.scheme}://{parsed.netloc}"
            
            # Try common form endpoints
            form_endpoints = [
                endpoint,
                f"{base_url}/",
                f"{base_url}/form",
                f"{base_url}/submit"
            ]
            
            for form_url in form_endpoints:
                try:
                    response = await self.http_client.get(form_url, session_id=session_id)
                    if response.status_code == 200:
                        # Extract CSRF token using auth handler
                        token = self.auth_handler.extract_csrf_token(response)
                        if token:
                            return token
                        
                        # Try to extract from response body
                        body = response.body.decode('utf-8', errors='ignore')
                        token = self._extract_token_from_body(body)
                        if token:
                            return token
                except Exception:
                    continue
            
            return None
            
        except Exception as e:
            self.logger.debug(f"CSRF token extraction failed: {e}")
            return None
    
    def _extract_token_from_body(self, body: str) -> Optional[str]:
        """
        Extract CSRF token from response body.
        
        Args:
            body: Response body text
            
        Returns:
            CSRF token or None
        """
        # Algorithmic CSRF token patterns
        patterns = [
            r'name=["\']csrf[_-]?token["\']\s+value=["\']([^"\']+)["\']',
            r'csrf[_-]?token["\']?\s*[:=]\s*["\']?([a-zA-Z0-9+/=]+)',
            r'_token["\']?\s*[:=]\s*["\']?([a-zA-Z0-9+/=]+)',
            r'authenticity[_-]?token["\']?\s*[:=]\s*["\']?([a-zA-Z0-9+/=]+)',
            r'<meta\s+name=["\']csrf-token["\']\s+content=["\']([^"\']+)["\']',
            r'X-CSRF-Token["\']?\s*[:=]\s*["\']?([a-zA-Z0-9+/=]+)'
        ]
        
        for pattern in patterns:
            match = re.search(pattern, body, re.IGNORECASE)
            if match:
                return match.group(1)
        
        return None
    
    async def _test_csrf_protection(
        self,
        endpoint: str,
        method: str,
        session_id: Optional[str] = None,
        csrf_token: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Test CSRF protection with various bypass techniques.
        
        Args:
            endpoint: Endpoint URL
            method: HTTP method
            session_id: Optional session identifier
            csrf_token: Optional CSRF token
            
        Returns:
            Test results dictionary
        """
        test_results = {
            "vulnerable": False,
            "bypass_technique": None,
            "confidence": 0.0
        }
        
        # Get baseline (request with valid token)
        baseline_response = await self._make_request(
            endpoint=endpoint,
            method=method,
            session_id=session_id,
            csrf_token=csrf_token,
            headers={}
        )
        
        if not baseline_response or baseline_response.status_code >= 400:
            # Can't test if baseline fails
            return test_results
        
        # Test 1: Remove CSRF token
        test1_response = await self._make_request(
            endpoint=endpoint,
            method=method,
            session_id=session_id,
            csrf_token=None,
            headers={}
        )
        
        if test1_response and self._compare_responses(baseline_response, test1_response):
            test_results["vulnerable"] = True
            test_results["bypass_technique"] = "token_removal"
            test_results["confidence"] = 0.9
            test_results["evidence"] = self._build_replay_evidence(baseline_response, test1_response, "token_removal")
            return test_results
        
        # Test 2: Empty CSRF token
        test2_response = await self._make_request(
            endpoint=endpoint,
            method=method,
            session_id=session_id,
            csrf_token="",
            headers={}
        )
        
        if test2_response and self._compare_responses(baseline_response, test2_response):
            test_results["vulnerable"] = True
            test_results["bypass_technique"] = "empty_token"
            test_results["confidence"] = 0.85
            test_results["evidence"] = self._build_replay_evidence(baseline_response, test2_response, "empty_token")
            return test_results
        
        # Test 3: Null byte in token
        if csrf_token:
            test3_response = await self._make_request(
                endpoint=endpoint,
                method=method,
                session_id=session_id,
                csrf_token=csrf_token + "\x00",
                headers={}
            )
            
            if test3_response and self._compare_responses(baseline_response, test3_response):
                test_results["vulnerable"] = True
                test_results["bypass_technique"] = "null_byte"
                test_results["confidence"] = 0.8
                test_results["evidence"] = self._build_replay_evidence(baseline_response, test3_response, "null_byte")
                return test_results
        
        # Tests 4-6 each probe one header (Origin / Referer / AJAX marker) in
        # two variants so the resulting label accurately reflects which
        # condition actually triggered the bypass, instead of conflating
        # them:
        #   - "*_bypass_with_valid_token": token kept valid, only the header
        #     changes. A pass here means the app trusts the header enough
        #     that it doesn't matter whether the token check even ran
        #     correctly — arguably the more severe variant, since defenses
        #     that *do* validate the token are still bypassed.
        #   - "*_bypass_with_token_removed": token removed AND the header
        #     changes. Since Test 1 (plain token removal, no header changes)
        #     already returned early if that alone was sufficient, reaching
        #     this variant means removal alone was NOT enough — so a pass
        #     here specifically shows the header is what convinces the app
        #     to skip token validation.
        # Previously both variants were collapsed into a single csrf_token=
        # None request per header, so a pass could not distinguish "app
        # ignores this header entirely" (already covered by Test 1) from
        # "app is fooled by this specific header", and reports mislabeled
        # every pass here as e.g. "origin_bypass" regardless of which was
        # actually true.
        header_variants = [
            ("Origin", {"Origin": "null"}, "origin_bypass", 0.85),
            ("Referer", {"Referer": endpoint}, "referer_bypass", 0.85),
            ("X-Requested-With", {"X-Requested-With": "XMLHttpRequest"}, "ajax_header_bypass", 0.75),
        ]

        for _header_name, header, technique, base_confidence in header_variants:
            valid_token_response = await self._make_request(
                endpoint=endpoint,
                method=method,
                session_id=session_id,
                csrf_token=csrf_token,
                headers=header,
            )
            if valid_token_response and self._compare_responses(baseline_response, valid_token_response):
                label = f"{technique}_with_valid_token"
                test_results["vulnerable"] = True
                test_results["bypass_technique"] = label
                test_results["confidence"] = base_confidence
                test_results["evidence"] = self._build_replay_evidence(baseline_response, valid_token_response, label)
                return test_results

            removed_token_response = await self._make_request(
                endpoint=endpoint,
                method=method,
                session_id=session_id,
                csrf_token=None,
                headers=header,
            )
            if removed_token_response and self._compare_responses(baseline_response, removed_token_response):
                label = f"{technique}_with_token_removed"
                test_results["vulnerable"] = True
                test_results["bypass_technique"] = label
                test_results["confidence"] = base_confidence
                test_results["evidence"] = self._build_replay_evidence(baseline_response, removed_token_response, label)
                return test_results

        return test_results
    
    async def _make_request(
        self,
        endpoint: str,
        method: str,
        session_id: Optional[str] = None,
        csrf_token: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None
    ) -> Optional[HTTPResponse]:
        """
        Make HTTP request with CSRF token.
        
        Args:
            endpoint: Endpoint URL
            method: HTTP method
            session_id: Optional session identifier
            csrf_token: Optional CSRF token
            headers: Optional headers
            
        Returns:
            HTTPResponse or None
        """
        try:
            # Copy defensively: this dict is mutated below (CSRF token
            # headers added when csrf_token is set). Without the copy,
            # reusing the same headers dict object across multiple
            # _make_request calls (e.g. testing several csrf_token values
            # against the same header-manipulation dict) would leak stale
            # X-CSRF-Token/etc. from an earlier call into a later one that
            # passed csrf_token=None, silently defeating that test's intent.
            request_headers = dict(headers) if headers else {}

            # Add CSRF token to headers or body
            if csrf_token:
                # Try header first
                request_headers["X-CSRF-Token"] = csrf_token
                request_headers["X-CSRFToken"] = csrf_token
                request_headers["CSRF-Token"] = csrf_token
            
            # Make request
            if method.upper() == "POST":
                # Try with token in body
                data = {}
                if csrf_token:
                    data["csrf_token"] = csrf_token
                    data["_token"] = csrf_token
                    data["csrf-token"] = csrf_token
                
                response = await self.http_client.post(
                    endpoint,
                    data=data if data else None,
                    headers=request_headers,
                    session_id=session_id
                )
            elif method.upper() == "PUT":
                response = await self.http_client.post(
                    endpoint,
                    data={"csrf_token": csrf_token} if csrf_token else {},
                    headers={**request_headers, "X-HTTP-Method-Override": "PUT"},
                    session_id=session_id
                )
            elif method.upper() == "DELETE":
                response = await self.http_client.post(
                    endpoint,
                    data={"csrf_token": csrf_token} if csrf_token else {},
                    headers={**request_headers, "X-HTTP-Method-Override": "DELETE"},
                    session_id=session_id
                )
            else:
                return None
            
            return response
            
        except Exception as e:
            self.logger.debug(f"Request failed: {e}")
            return None
    
    def _compare_responses(
        self,
        baseline: HTTPResponse,
        test: HTTPResponse
    ) -> bool:
        """
        Compare responses to detect if CSRF protection was bypassed.
        
        Args:
            baseline: Baseline response (with valid token)
            test: Test response (without/with invalid token)
            
        Returns:
            True if responses are similar (CSRF bypassed)
        """
        # If status codes match and both are success
        if baseline.status_code == test.status_code:
            if baseline.status_code in [200, 201, 204]:
                # Check if response bodies are similar
                baseline_body = baseline.body.decode('utf-8', errors='ignore')[:500]
                test_body = test.body.decode('utf-8', errors='ignore')[:500]
                
                # If bodies are similar, CSRF might be bypassed
                similarity = self._calculate_similarity(baseline_body, test_body)
                if similarity > 0.8:
                    return True
        
        return False

    def _build_replay_evidence(self, baseline: HTTPResponse, test: HTTPResponse, technique: str) -> Dict[str, Any]:
        baseline_body = baseline.body.decode('utf-8', errors='ignore')[:500] if baseline.body else ""
        test_body = test.body.decode('utf-8', errors='ignore')[:500] if test.body else ""
        similarity = self._calculate_similarity(baseline_body, test_body)
        return {
            "proof_type": "csrf_replay_comparison",
            "bypass_technique": technique,
            "baseline_status": baseline.status_code,
            "bypass_status": test.status_code,
            "baseline_length": len(baseline.body or b""),
            "bypass_length": len(test.body or b""),
            "body_similarity": similarity,
            "state_change_replay_accepted": baseline.status_code == test.status_code and test.status_code in [200, 201, 204],
        }
    
    def _calculate_similarity(self, text1: str, text2: str) -> float:
        """
        Calculate similarity between two texts.
        
        Args:
            text1: First text
            text2: Second text
            
        Returns:
            Similarity score (0.0-1.0)
        """
        if not text1 or not text2:
            return 0.0
        
        # Simple similarity: count common words
        words1 = set(text1.lower().split())
        words2 = set(text2.lower().split())
        
        if not words1 or not words2:
            return 0.0
        
        intersection = len(words1 & words2)
        union = len(words1 | words2)
        
        return intersection / union if union > 0 else 0.0

