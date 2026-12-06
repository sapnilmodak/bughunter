"""
Test Runner - Complete YAML test execution

Executes YAML tests with intelligent parameter selection, target mapping,
and execution planning. Zero hardcoded values - all adaptive.
"""

import asyncio
from pathlib import Path
from typing import Optional, Dict, Any, List
from urllib.parse import urlparse

from siorf.utils.logger import Logger
from siorf.utils.http_client import HTTPClient, HTTPResponse
from siorf.detection.signature_matcher import SignatureMatcher
from siorf.core.models import Finding, Endpoint
from siorf.discovery.auth_handler import AuthRole
from . import safe_execution
from .parser import YAMLParser
from .target_mapper import MappedTarget, TargetMapper
from .variable_resolver import VariableResolver
from .http_executor import HTTPExecutor
from .matchers_engine import MatchersEngine
from .sequence_executor import SequenceExecutor


class TestRunner:
    """
    Complete test runner for YAML tests.
    
    Intelligent parameter selection, target mapping, and execution planning.
    Zero hardcoded values - all adaptive.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize test runner.
        
        Args:
            config: Configuration dictionary
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        self.http_client = HTTPClient(config=self.config.get("http", {}))
        self.signature_matcher = SignatureMatcher(config=self.config.get("detection", {}))
        self.parser = YAMLParser(config=config)
        
        # New components
        self.target_mapper = TargetMapper(config=config)
        
        # YAML Engine components
        self.variable_resolver = VariableResolver(config=config)
        self.http_executor = HTTPExecutor(config=config)
        self.matchers_engine = MatchersEngine(config=config)
        self.sequence_executor = SequenceExecutor(config=config)
        
        # Scope validator (if provided)
        from siorf.utils.scope_validator import ScopeValidator
        scope_config = self.config.get("scope", {})
        self.scope_validator = ScopeValidator(config={"scope": scope_config}) if scope_config else None
        
        # HackerOne integration
        self.hackerone_integration = None
        hackerone_config = self.config.get("hackerone", {})
        if hackerone_config.get("enabled", False):
            from siorf.integrations.hackerone import HackerOneIntegration
            username = hackerone_config.get("username", "")
            if username:
                self.hackerone_integration = HackerOneIntegration(username, hackerone_config)
                # Update HTTP client with HackerOne headers
                self.http_client.config["hackerone_enabled"] = True
                self.http_client.config["hackerone_username"] = username
                self.http_client.config["hackerone_config"] = hackerone_config
        
        # Sensitive data detector
        from siorf.core.sensitive_data_detector import SensitiveDataDetector
        self.sensitive_data_detector = SensitiveDataDetector(
            config=hackerone_config.get("sensitive_data", {})
        )
        
        # Out-of-scope detector
        from siorf.core.out_of_scope_detector import OutOfScopeDetector
        self.out_of_scope_detector = OutOfScopeDetector(
            config=hackerone_config.get("out_of_scope", {})
        )
        
        # IP tracker
        from siorf.core.ip_tracker import IPTracker
        self.ip_tracker = IPTracker(
            config=hackerone_config.get("restrictions", {})
        )
        
        # Rate limiter (update for HackerOne)
        from siorf.controller.rate_limiter import RateLimiter
        rate_limit_config = self.config.get("rate_limiting", {})
        if self.hackerone_integration:
            rate_limit_config["hackerone_mode"] = True
            rate_limit_config["hackerone_max_rps"] = hackerone_config.get("rate_limiting", {}).get("max_requests_per_second", 3.0)
        self.rate_limiter = RateLimiter(config=rate_limit_config)
    
    async def run_test(
        self,
        yaml_file: str,
        target_endpoint: Optional[str] = None,
        target_param: Optional[str] = None,
        discovered_endpoints: Optional[List[Endpoint]] = None,
        role_sessions: Optional[Dict[str, Dict[str, Any]]] = None,
        stats: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Run a YAML test with intelligent parameter selection and target mapping.
        
        Args:
            yaml_file: Path to YAML test file
            target_endpoint: Optional target endpoint (if None, will discover)
            target_param: Optional parameter name (if None, will discover)
            discovered_endpoints: Optional discovered endpoints (if None, will discover)
            
        Returns:
            Test execution result. requests_sent is 0 when nothing was executed;
            "skipped" then says why. Pass a dict as stats to keep partial counts
            and findings if the call is cancelled by a timeout.

        Raises:
            Exception: when the YAML file cannot be loaded.
        """
        self.logger.debug(f"Running test: {yaml_file}")
        stats = stats if stats is not None else {}
        stats.update({"requests_sent": 0, "findings": [], "blocked": [], "errors": []})

        # Load YAML (the parser repairs the shipped corpus' indentation defects)
        test_config = self.parser.parse(Path(yaml_file))

        test_id = test_config.get("test", {}).get("id", "unknown")
        test_type = test_config.get("test", {}).get("type", "http")
        yaml_target = test_config.get("target", {})
        auth_config = test_config.get("auth", {})
        
        kind, skip_reason = safe_execution.classify(test_config)
        if kind is None:
            return {
                "test_id": test_id,
                "payloads_tested": 0,
                "requests_sent": 0,
                "findings": [],
                "vulnerabilities_found": 0,
                "skipped": skip_reason,
            }

        # Handle binary_analysis test type
        if test_type == "binary_analysis":
            return await self._run_binary_analysis_test(test_config, yaml_target)

        allowed_hosts = safe_execution.normalize_hosts(
            self.config.get("allowed_hosts") or [target_endpoint or ""]
        )

        # Build role sessions (YAML auth flows)
        if auth_config and not role_sessions:
            role_sessions = {}
            from siorf.discovery.auth_handler import AuthHandler
            auth_handler = AuthHandler(config=auth_config)
            roles = auth_config.get("roles", [])
            if roles:
                for role in roles:
                    role_ctx = await auth_handler.run_login_flow(role)
                    if role_ctx:
                        role_sessions[role_ctx.name] = {
                            "headers": role_ctx.headers,
                            "cookies": role_ctx.cookies,
                            "session_id": None
                        }
                refresh_cfg = auth_config.get("refresh")
                if refresh_cfg:
                    for name, ctx in role_sessions.items():
                        refreshed = await auth_handler.run_refresh_flow(refresh_cfg, AuthRole(name=name, headers=ctx["headers"], cookies=ctx["cookies"], metadata={}), self.scope_validator)
                        if refreshed:
                            role_sessions[name]["headers"] = refreshed.headers
                            role_sessions[name]["cookies"] = refreshed.cookies
        
        # Map targets (discover if needed)
        if discovered_endpoints is None:
            # Discover endpoints if not provided
            discovered_endpoints = await self._discover_endpoints(target_endpoint or "")
        
        # Convert to Endpoint objects if needed
        endpoint_objects = []
        for ep in discovered_endpoints:
            if isinstance(ep, Endpoint):
                endpoint_objects.append(ep)
            else:
                endpoint_objects.append(Endpoint(
                    url=ep.get("url", ""),
                    method=ep.get("method", "GET"),
                    parameters=ep.get("parameters", [])
                ))
        
        # Map YAML targets to discovered endpoints. Parameters are handled per
        # kind: an endpoint without parameters can still run an http: block.
        endpoint_pattern = yaml_target.get("endpoint", "*") or "*"
        method_patterns = yaml_target.get("method", "*") or "*"
        if isinstance(method_patterns, str):
            method_patterns = [method_patterns]
        mapped_targets = [
            ep for ep in endpoint_objects
            if self.target_mapper.match_endpoint(endpoint_pattern, ep.url)
            and any(self.target_mapper.match_method(str(m), ep.method) for m in method_patterns)
        ]

        if not mapped_targets:
            self.logger.debug(f"No targets mapped for test {test_id}")
            return {
                "test_id": test_id,
                "payloads_tested": 0,
                "requests_sent": 0,
                "findings": [],
                "vulnerabilities_found": 0,
                "skipped": "No targets mapped"
            }

        tested_targets = []
        for mapped_target in mapped_targets:
            url = mapped_target.url
            # Strict scope enforcement
            if self.config.get("scope_enforcement", {}).get("strict_scope", False):
                from siorf.core.scope_enforcement_engine import ScopeEnforcementEngine
                scope_engine = ScopeEnforcementEngine(config=self.config.get("scope_enforcement", {}))
                allowed, reason = scope_engine.validate_and_block(url)
                if not allowed:
                    self.logger.warning(f"Scope blocked: {reason}")
                    stats["blocked"].append(f"{url}: {reason}")
                    continue
            # HackerOne: Validate scope before testing
            if self.scope_validator:
                allowed, reason = self.scope_validator.validate_url(url)
                if not allowed:
                    self.logger.warning(f"Out-of-scope endpoint: {reason}")
                    stats["blocked"].append(f"{url}: {reason}")
                    # HackerOne: Contact support for out-of-scope
                    if self.hackerone_integration and self.hackerone_integration.should_contact_support(reason):
                        self.logger.critical(f"HackerOne: Contact {self.hackerone_integration.get_support_email()} for out-of-scope finding")
                    continue

            # HackerOne: Check out-of-scope patterns
            if self.out_of_scope_detector:
                is_out_of_scope, oos_reason = self.out_of_scope_detector.check_out_of_scope(url)
                if is_out_of_scope:
                    self.logger.warning(f"Out-of-scope pattern detected: {oos_reason}")
                    stats["blocked"].append(f"{url}: {oos_reason}")
                    if self.hackerone_integration:
                        self.logger.critical(f"HackerOne: Contact {self.hackerone_integration.get_support_email()} before submitting")
                    continue

            # HackerOne: Validate IP (single IP only). This calls public IP
            # services, so only when the HackerOne integration is enabled.
            if self.hackerone_integration and self.ip_tracker:
                ip_valid, ip_msg = await self.ip_tracker.validate_single_ip()
                if not ip_valid:
                    self.logger.error(f"HackerOne IP violation: {ip_msg}")
                    # Continue but log warning

            tested_targets.append(mapped_target)
            if kind == "matchers":
                await self._run_matcher_test(test_config, mapped_target, allowed_hosts, stats)
            else:
                await safe_execution.run_oracle_probes(
                    self, test_config, kind, url, mapped_target.method,
                    [p for p in (mapped_target.parameters or []) if isinstance(p, str)],
                    allowed_hosts, stats,
                )

        all_findings = stats["findings"]

        # Optional access control checks (multi-role)
        access_control_cfg = test_config.get("access_control", {})
        if access_control_cfg.get("enabled") and role_sessions:
            ac_findings = await self._run_access_control_checks(
                [
                    MappedTarget(t.url, t.method, [], 0.0, t.url) for t in tested_targets
                    if not safe_execution.block_reason(t.method, t.url, allowed_hosts)
                ],
                role_sessions,
            )
            all_findings.extend(ac_findings)

        result = {
            "test_id": test_id,
            "targets_tested": len(tested_targets),
            "payloads_tested": stats["requests_sent"],
            "requests_sent": stats["requests_sent"],
            "findings": all_findings,
            "vulnerabilities_found": len(all_findings),
            "blocked": stats["blocked"],
            "errors": stats["errors"],
        }
        if not stats["requests_sent"]:
            result["skipped"] = (stats["blocked"] or ["no injectable parameters on the endpoint"])[0]
        return result

    async def _discover_endpoints(self, start_url: str) -> List[Endpoint]:
        """
        Discover endpoints from start URL.
        
        Args:
            start_url: Starting URL
            
        Returns:
            List of discovered endpoints
        """
        endpoints = []
        
        if not start_url:
            return endpoints
        
        try:
            # Use HTML crawler to discover
            from siorf.discovery.html_crawler import HTMLCrawler
            crawler = HTMLCrawler(config=self.config.get("discovery", {}))
            
            crawled_pages = await crawler.crawl(start_url, max_depth=2)
            
            for page in crawled_pages:
                # Add page as endpoint
                endpoints.append(Endpoint(
                    url=page.url,
                    method="GET",
                    parameters=[]  # Will be discovered later
                ))
                
                # Add form endpoints
                for form in page.forms:
                    endpoints.append(Endpoint(
                        url=form.get("action", page.url),
                        method=form.get("method", "POST"),
                        parameters=[field.get("name") for field in form.get("fields", [])]
                    ))
        
        except Exception as e:
            self.logger.warning(f"Endpoint discovery failed: {e}")
        
        return endpoints

    async def _run_access_control_checks(
        self,
        mapped_targets: List[Any],
        role_sessions: Dict[str, Dict[str, Any]]
    ) -> List[Finding]:
        """
        Run basic access control checks by comparing role responses.
        """
        findings: List[Finding] = []
        if not role_sessions or len(role_sessions) < 2:
            return findings

        from siorf.detection.access_control_detector import AccessControlDetector
        detector = AccessControlDetector(config=self.config.get("detection", {}))

        roles = list(role_sessions.keys())
        low_role, high_role = roles[0], roles[1]
        low_ctx = role_sessions[low_role]
        high_ctx = role_sessions[high_role]

        for mapped_target in mapped_targets[:3]:
            endpoint = mapped_target.endpoint
            method = mapped_target.method.upper()
            low_resp = await self._send_role_request(endpoint, method, low_ctx)
            high_resp = await self._send_role_request(endpoint, method, high_ctx)
            if not low_resp or not high_resp:
                continue

            result = detector.compare(low_resp, high_resp)
            if result.is_issue:
                findings.append(Finding(
                    vulnerability="idor",
                    endpoint=endpoint,
                    parameter="role",
                    payload=f"{low_role}->{high_role}",
                    confidence=result.confidence,
                    evidence={
                        "access_control": {
                            "reason": result.reason,
                            "diff_score": result.diff_score,
                            "status_pair": result.status_pair
                        }
                    },
                    method=method,
                    severity="high"
                ))

        return findings

    async def _send_role_request(self, endpoint: str, method: str, ctx: Dict[str, Any]) -> Optional[HTTPResponse]:
        headers = ctx.get("headers") if ctx else None
        session_id = ctx.get("session_id") if ctx else None
        if method not in ("GET", "HEAD"):
            return None  # Role comparison never replays state-changing requests
        try:
            return await self.http_client.get(
                endpoint, headers=headers, session_id=session_id, allow_redirects=False
            )
        except Exception as e:
            self.logger.debug(f"Role request failed for {endpoint}: {e}")
            return None
    
    async def _execute_yaml_http_blocks(
        self,
        test_config: Dict[str, Any],
        target: Any,
        context: Dict[str, Any]
    ) -> List[HTTPResponse]:
        """
        Execute YAML http: blocks using HTTPExecutor.
        
        Args:
            test_config: Test configuration from YAML
            target: Target endpoint
            context: Context with variables
            
        Returns:
            List of HTTPResponse instances
        """
        # Set base variables
        from urllib.parse import urlparse
        parsed = urlparse(target.url)
        base_url = f"{parsed.scheme}://{parsed.netloc}"
        
        self.variable_resolver.set_base_url(base_url)
        self.variable_resolver.set_path(parsed.path)
        
        # Update context
        context.update(self.variable_resolver.get_all_variables())
        
        # Check for http: blocks in test config
        http_blocks = test_config.get("http", [])
        if not http_blocks:
            return []
        
        # Execute http blocks
        if isinstance(http_blocks, list):
            # Multi-step sequence
            responses = await self.http_executor.execute_sequence(http_blocks, context)
        else:
            # Single block
            response = await self.http_executor.execute_http_block(http_blocks, context)
            responses = [response]
        
        return responses
    
    async def _evaluate_yaml_matchers(
        self,
        response: HTTPResponse,
        test_config: Dict[str, Any]
    ) -> bool:
        """
        Evaluate YAML matchers using MatchersEngine.
        
        Args:
            response: HTTP response
            test_config: Test configuration from YAML
            
        Returns:
            True if matchers match
        """
        matchers_config = test_config.get("matchers", [])
        if not matchers_config:
            return False  # Nothing to prove a hit with
        
        # Evaluate matchers
        match_results = self.matchers_engine.evaluate_matchers(response, matchers_config)
        
        if len(match_results) != len(matchers_config):
            return False  # An unknown or broken matcher must not be ignored

        # Check boolean logic
        logic = str(test_config.get("matcher_logic", "AND")).strip()
        if logic.upper() == "OR":
            return any(r.matched for r in match_results)
        if logic.upper() != "AND":
            from siorf.detection.matcher_evaluator import MatcherEvaluator
            return MatcherEvaluator().evaluate(match_results, logic).matched
        return all(r.matched for r in match_results)

    async def _run_matcher_test(
        self,
        test_config: Dict[str, Any],
        target: Any,
        allowed_hosts: List[str],
        stats: Dict[str, Any],
    ) -> None:
        """Run a template's http:/sequence: blocks and report matcher hits."""
        parsed = urlparse(target.url)
        base_url = f"{parsed.scheme}://{parsed.netloc}"
        context = {
            "BaseURL": base_url,
            "path": parsed.path,
            "endpoint": target.url,
            "method": target.method,
        }

        def guard(method: str, url: str) -> None:
            reason = safe_execution.block_reason(method, url, allowed_hosts)
            if reason:
                stats["blocked"].append(f"{method} {url}: {reason}")
                raise PermissionError(reason)
            stats["requests_sent"] += 1

        self.http_executor.request_guard = guard
        self.sequence_executor.http_executor.request_guard = guard
        self.variable_resolver.set_base_url(base_url)
        self.variable_resolver.set_path(parsed.path)

        generator = str((test_config.get("payload") or {}).get("generator") or "")
        oracle = safe_execution.GENERATOR_ORACLES.get(generator)
        payloads = [p for p, _ in safe_execution.probes(oracle)] if oracle else [""]
        parameters = [p for p in (target.parameters or []) if isinstance(p, str)]
        test = test_config.get("test", {})
        # Banner/product signatures only suggest a CVE; they do not prove it.
        signature_only = test.get("family") == "cve-verification"
        severity = str(test_config.get("reporting", {}).get("severity") or "medium").lower()
        if signature_only:
            severity = "info"
        elif severity not in ("critical", "high", "medium", "low", "info"):
            severity = "medium"

        for payload in payloads:
            context["payload"] = payload
            context["parameters"] = parameters
            self.variable_resolver.set_payload(payload)
            try:
                if test_config.get("sequence"):
                    sequence = await self.sequence_executor.execute_sequence(test_config["sequence"], context)
                    responses = sequence.responses
                else:
                    responses = await self._execute_yaml_http_blocks(test_config, target, context)
            except Exception as exc:  # noqa: BLE001
                stats["errors"].append(f"{target.url}: {type(exc).__name__}: {exc}")
                continue

            for response in responses:
                if await self._evaluate_yaml_matchers(response, test_config):
                    stats["findings"].append(Finding(
                        vulnerability=test.get("family", "unknown"),
                        endpoint=response.url or target.url,
                        parameter=parameters[0] if parameters else None,
                        payload=payload,
                        confidence=0.4 if signature_only else 0.8,
                        evidence={
                            "response_status": response.status_code,
                            "response_size": len(response.body),
                            "yaml_test": test.get("id", "unknown"),
                            "verification": (
                                "signature match only, unconfirmed" if signature_only else "template matchers"
                            ),
                        },
                        method=target.method,
                        severity=severity,
                    ))
                    return

    async def cleanup(self) -> None:
        """
        Cleanup resources, including HTTP client and HTTP executor sessions.
        
        Should be called when the test runner is no longer needed.
        """
        # Close HTTPExecutor
        if hasattr(self, 'http_executor') and self.http_executor:
            try:
                await self.http_executor.cleanup()
                self.logger.debug("HTTPExecutor closed in TestRunner")
            except Exception as e:
                self.logger.warning(f"Error closing HTTPExecutor: {e}")
        
        # Close HTTPClient
        if hasattr(self, 'http_client') and self.http_client:
            try:
                await self.http_client.close()
                self.logger.debug("HTTPClient closed in TestRunner")
            except Exception as e:
                self.logger.warning(f"Error closing HTTPClient: {e}")
    
    async def _run_binary_analysis_test(
        self,
        test_config: Dict[str, Any],
        yaml_target: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        Run binary analysis test.
        
        Args:
            test_config: Test configuration from YAML
            yaml_target: Target configuration from YAML
            
        Returns:
            Test execution result
        """
        from pathlib import Path
        from siorf.binary_analysis import BinaryAnalysisEngine
        
        test_id = test_config.get("test", {}).get("id", "unknown")
        binary_path = yaml_target.get("binary")
        
        if not binary_path:
            return {
                "test_id": test_id,
                "payloads_tested": 0,
                "findings": [],
                "vulnerabilities_found": 0,
                "error": "No binary path specified"
            }
        
        # Resolve binary path
        binary_file = Path(binary_path)
        if not binary_file.exists():
            return {
                "test_id": test_id,
                "payloads_tested": 0,
                "findings": [],
                "vulnerabilities_found": 0,
                "error": f"Binary file not found: {binary_path}"
            }
        
        # Get analysis configuration
        analysis_config = test_config.get("analysis", {})
        analysis_type = "comprehensive"
        if not analysis_config.get("static", {}).get("enabled", True) and not analysis_config.get("dynamic", {}).get("enabled", True):
            analysis_type = "static" if analysis_config.get("static", {}).get("enabled", True) else "dynamic"
        elif not analysis_config.get("static", {}).get("enabled", True):
            analysis_type = "dynamic"
        elif not analysis_config.get("dynamic", {}).get("enabled", True):
            analysis_type = "static"
        
        # Initialize binary analysis engine
        binary_config = self.config.get("binary_analysis", {})
        engine = BinaryAnalysisEngine(config={
            "binary_analysis": {**binary_config, **analysis_config},
            **self.config
        })
        
        findings = []
        
        try:
            # Run analysis
            results = await engine.analyze_binary(
                str(binary_file),
                analysis_type=analysis_type,
                original_filename=Path(binary_file).name,
            )
            
            # Extract findings
            if results.get("result"):
                result = results["result"]
                for vuln in result.vulnerabilities:
                    findings.append({
                        "vulnerability": vuln.type,
                        "endpoint": f"binary:{binary_file}",
                        "parameter": None,
                        "payload": None,
                        "confidence": 0.9,
                        "evidence": {
                            "address": hex(vuln.address),
                            "description": vuln.description,
                            "severity": vuln.severity,
                            **vuln.evidence
                        },
                        "method": "BINARY_ANALYSIS",
                        "severity": vuln.severity
                    })
            
            # Generate exploit if requested
            if analysis_config.get("exploit_development", {}).get("enabled", False) and findings:
                for finding in findings:
                    if finding.get("severity") in ["high", "critical"]:
                        exploit_results = await engine.develop_exploit({
                            "type": finding.get("vulnerability"),
                            "address": int(finding.get("evidence", {}).get("address", "0"), 16),
                            "severity": finding.get("severity"),
                            "description": finding.get("evidence", {}).get("description", ""),
                            "evidence": finding.get("evidence", {})
                        })
                        
                        if exploit_results.get("exploit"):
                            finding["exploit"] = exploit_results["exploit"]
                        if exploit_results.get("poc"):
                            finding["poc"] = exploit_results["poc"]
        
        except Exception as e:
            self.logger.error(f"Binary analysis failed: {e}")
            return {
                "test_id": test_id,
                "payloads_tested": 0,
                "findings": [],
                "vulnerabilities_found": 0,
                "error": str(e)
            }
        
        finally:
            await engine.cleanup()
        
        return {
            "test_id": test_id,
            "payloads_tested": 1,
            "findings": findings,
            "vulnerabilities_found": len(findings)
        }
    
    async def close(self) -> None:
        """Alias for cleanup() for consistency."""
        await self.cleanup()

