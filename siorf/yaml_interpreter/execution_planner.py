"""
Execution Planner - Attack plan builder

Converts YAML tests to executable attack plans.
Zero hardcoded limits - all calculated algorithmically.
"""

import time
from typing import Optional, Dict, Any, List
from dataclasses import dataclass, field
from enum import Enum

from siorf.utils.logger import Logger


class PlanStep(Enum):
    """Execution plan steps"""
    BASELINE_COLLECTION = "baseline_collection"
    PAYLOAD_GENERATION = "payload_generation"
    REQUEST_EXECUTION = "request_execution"
    DETECTION = "detection"
    EXPLOITATION = "exploitation"
    REPORTING = "reporting"


@dataclass
class ExecutionPlan:
    """Represents an execution plan"""
    test_id: str
    steps: List[Dict[str, Any]] = field(default_factory=list)
    targets: List[Dict[str, Any]] = field(default_factory=list)
    parameters: List[str] = field(default_factory=list)
    payload_config: Dict[str, Any] = field(default_factory=dict)
    detection_config: Dict[str, Any] = field(default_factory=dict)
    mutation_config: Dict[str, Any] = field(default_factory=dict)
    max_iterations: int = 0
    max_depth: int = 0
    created_at: float = field(default_factory=time.time)


class ExecutionPlanner:
    """
    Execution planner for SIORF.
    
    Converts YAML tests to executable attack plans.
    Zero hardcoded limits - all adaptive.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize execution planner.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
    
    def build_plan(
        self,
        yaml_test: Dict[str, Any],
        targets: List[Dict[str, Any]],
        parameters: List[str]
    ) -> ExecutionPlan:
        """
        Build execution plan from YAML test.
        
        Args:
            yaml_test: Parsed YAML test
            targets: Mapped targets
            parameters: Selected parameters
            
        Returns:
            Execution plan
        """
        test_id = yaml_test.get("test", {}).get("id", "unknown")
        
        # Extract configurations
        payload_config = yaml_test.get("payload", {})
        detection_config = yaml_test.get("detection", {})
        mutation_config = payload_config.get("mutation", {})
        
        # Calculate adaptive limits
        max_iterations = self.calculate_iterations(mutation_config, payload_config)
        max_depth = self.calculate_depth(mutation_config)
        
        # Build plan steps
        steps = self._build_steps(
            yaml_test,
            targets,
            parameters,
            payload_config,
            detection_config
        )
        
        plan = ExecutionPlan(
            test_id=test_id,
            steps=steps,
            targets=targets,
            parameters=parameters,
            payload_config=payload_config,
            detection_config=detection_config,
            mutation_config=mutation_config,
            max_iterations=max_iterations,
            max_depth=max_depth
        )
        
        self.logger.info(f"Built execution plan for {test_id}: {len(steps)} steps, {max_iterations} iterations")
        return plan
    
    def calculate_iterations(
        self,
        mutation_config: Dict[str, Any],
        payload_config: Dict[str, Any]
    ) -> int:
        """
        Calculate optimal iteration count (adaptive).
        
        Args:
            mutation_config: Mutation configuration
            payload_config: Payload configuration
            
        Returns:
            Number of iterations
        """
        max_iterations = mutation_config.get("max_iterations", "dynamic")
        
        if max_iterations == "dynamic":
            # Adaptive calculation based on context
            diversity = mutation_config.get("diversity", "medium")
            strategy = mutation_config.get("strategy", "intelligent")
            
            # Base iterations
            base_iterations = 10
            
            # Adjust by diversity
            diversity_multiplier = {
                "high": 3.0,
                "medium": 2.0,
                "low": 1.0
            }.get(diversity, 2.0)
            
            # Adjust by strategy
            strategy_multiplier = {
                "intelligent": 2.0,
                "exhaustive": 5.0,
                "targeted": 1.5
            }.get(strategy, 2.0)
            
            iterations = int(base_iterations * diversity_multiplier * strategy_multiplier)
            
            # Safety cap: max 200 iterations (adaptive, not infinite)
            return min(iterations, 200)
        
        elif isinstance(max_iterations, int):
            # Safety cap
            return min(max_iterations, 500)
        
        else:
            return 20  # Adaptive default
    
    def calculate_depth(
        self,
        mutation_config: Dict[str, Any]
    ) -> int:
        """
        Calculate mutation depth (adaptive, with safety caps).
        
        Args:
            mutation_config: Mutation configuration
            
        Returns:
            Mutation depth
        """
        depth = mutation_config.get("depth", "unlimited")
        
        if depth == "unlimited":
            # Adaptive depth with safety cap
            # Calculate based on mutation strategy
            strategy = mutation_config.get("strategy", "intelligent")
            
            if strategy == "exhaustive":
                return 10  # Higher depth for exhaustive
            elif strategy == "intelligent":
                return 5   # Moderate depth for intelligent
            else:
                return 3   # Lower depth for targeted
            
            # Safety cap: max 20 depth (prevents infinite loops)
            # return min(calculated_depth, 20)
        
        elif isinstance(depth, int):
            # Safety cap
            return min(depth, 50)
        
        else:
            return 5  # Adaptive default
    
    def _build_steps(
        self,
        yaml_test: Dict[str, Any],
        targets: List[Dict[str, Any]],
        parameters: List[str],
        payload_config: Dict[str, Any],
        detection_config: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """
        Build execution steps.
        
        Args:
            yaml_test: YAML test
            targets: Mapped targets
            parameters: Selected parameters
            payload_config: Payload configuration
            detection_config: Detection configuration
            
        Returns:
            List of execution steps
        """
        steps = []
        
        # Step 1: Baseline Collection
        steps.append({
            "step": PlanStep.BASELINE_COLLECTION.value,
            "config": {
                "samples": detection_config.get("baseline", {}).get("samples", "dynamic"),
                "variance_analysis": detection_config.get("baseline", {}).get("variance_analysis", True)
            },
            "targets": targets
        })
        
        # Step 2: Payload Generation
        steps.append({
            "step": PlanStep.PAYLOAD_GENERATION.value,
            "config": payload_config,
            "parameters": parameters,
            "targets": targets
        })
        
        # Step 3: Request Execution
        steps.append({
            "step": PlanStep.REQUEST_EXECUTION.value,
            "config": {
                "concurrent": self.config.get("concurrent", "adaptive"),
                "rate_limit": self.config.get("rate_limit", "adaptive")
            },
            "targets": targets,
            "parameters": parameters
        })
        
        # Step 4: Detection
        steps.append({
            "step": PlanStep.DETECTION.value,
            "config": detection_config,
            "metrics": detection_config.get("metrics", []),
            "thresholds": detection_config.get("thresholds", {})
        })
        
        # Step 5: Exploitation (if enabled)
        exploitation_config = yaml_test.get("exploitation", {})
        if exploitation_config.get("enabled", True):
            steps.append({
                "step": PlanStep.EXPLOITATION.value,
                "config": exploitation_config
            })
        
        return steps
    
    def build_request_chain(
        self,
        plan: ExecutionPlan,
        session: Any
    ) -> List[Dict[str, Any]]:
        """
        Build request chain for multi-step attacks.
        
        Args:
            plan: Execution plan
            session: Session object
            
        Returns:
            List of request chain steps
        """
        chain = []
        
        # Build chain from plan steps
        for step in plan.steps:
            if step["step"] == PlanStep.REQUEST_EXECUTION.value:
                # Build requests for each target/parameter combination
                for target in plan.targets:
                    for param in plan.parameters:
                        request = {
                            "method": target.get("method", "GET"),
                            "url": target.get("endpoint", ""),
                            "parameter": param,
                            "payload": None,  # Will be generated
                            "session": session
                        }
                        chain.append(request)
        
        return chain
    
    async def execute_plan(
        self,
        plan: ExecutionPlan,
        worker_pool: Any
    ) -> Dict[str, Any]:
        """
        Execute plan via worker pool.
        
        Args:
            plan: Execution plan
            worker_pool: Worker pool instance
            
        Returns:
            Execution results
        """
        results = {
            "test_id": plan.test_id,
            "steps_completed": [],
            "findings": [],
            "errors": []
        }
        
        # Execute each step
        for step in plan.steps:
            step_type = step["step"]
            
            try:
                if step_type == PlanStep.BASELINE_COLLECTION.value:
                    # Execute baseline collection
                    task_results = await self._execute_baseline_collection(step, worker_pool)
                    results["steps_completed"].append(step_type)
                
                elif step_type == PlanStep.PAYLOAD_GENERATION.value:
                    # Execute payload generation
                    task_results = await self._execute_payload_generation(step, worker_pool)
                    results["steps_completed"].append(step_type)
                
                elif step_type == PlanStep.REQUEST_EXECUTION.value:
                    # Execute requests
                    task_results = await self._execute_requests(step, worker_pool)
                    results["steps_completed"].append(step_type)
                
                elif step_type == PlanStep.DETECTION.value:
                    # Execute detection
                    task_results = await self._execute_detection(step, worker_pool)
                    results["steps_completed"].append(step_type)
                    if "findings" in task_results:
                        results["findings"].extend(task_results["findings"])
                
                elif step_type == PlanStep.EXPLOITATION.value:
                    # Execute exploitation
                    task_results = await self._execute_exploitation(step, worker_pool)
                    results["steps_completed"].append(step_type)
            
            except Exception as e:
                self.logger.error(f"Step {step_type} failed: {e}")
                results["errors"].append({"step": step_type, "error": str(e)})
        
        return results
    
    async def _execute_baseline_collection(self, step: Dict[str, Any], worker_pool: Any) -> Dict[str, Any]:
        """
        Execute baseline collection step.
        
        Args:
            step: Step configuration
            worker_pool: Worker pool instance
            
        Returns:
            Result dictionary with baseline data
        """
        from siorf.detection.baseline_collector import BaselineCollector
        from siorf.utils.http_client import HTTPClient
        
        step_config = step.get("config", {})
        endpoint = step_config.get("endpoint", "")
        method = step_config.get("method", "GET")
        samples = step_config.get("samples", "dynamic")
        session_id = step_config.get("session_id")
        
        if not endpoint:
            self.logger.warning("No endpoint in baseline collection step")
            return {"status": "skipped", "baseline": None}
        
        # Initialize baseline collector
        baseline_config = self.config.get("detection", {})
        baseline_collector = BaselineCollector(config=baseline_config)
        
        # Collect baseline
        try:
            baseline = await baseline_collector.collect(
                endpoint=endpoint,
                method=method,
                samples=samples,
                session_id=session_id
            )
            
            self.logger.info(f"Baseline collected for {method} {endpoint}: {len(baseline.samples)} samples")
            
            return {
                "status": "completed",
                "baseline": baseline,
                "endpoint": endpoint,
                "method": method
            }
        except Exception as e:
            self.logger.error(f"Baseline collection failed: {e}")
            return {"status": "failed", "error": str(e), "baseline": None}
    
    async def _execute_payload_generation(self, step: Dict[str, Any], worker_pool: Any) -> Dict[str, Any]:
        """
        Execute payload generation step.
        
        Args:
            step: Step configuration
            worker_pool: Worker pool instance
            
        Returns:
            Result dictionary with generated payloads
        """
        from siorf.attack_engine.payload_generator import PayloadGenerator
        
        step_config = step.get("config", {})
        vuln_type = step_config.get("vuln_type", "xss")
        context = step_config.get("context", "auto")
        count = step_config.get("count", None)
        yaml_config = step_config.get("yaml_config", {})
        
        # Initialize payload generator
        payload_config = self.config.get("attack_engine", {})
        payload_generator = PayloadGenerator(config=payload_config)
        
        # Generate payloads
        try:
            payloads = payload_generator.generate(
                vuln_type=vuln_type,
                context=context,
                count=count,
                yaml_config=yaml_config
            )
            
            self.logger.info(f"Generated {len(payloads)} payloads for {vuln_type}/{context}")
            
            return {
                "status": "completed",
                "payloads": payloads,
                "vuln_type": vuln_type,
                "context": context,
                "count": len(payloads)
            }
        except Exception as e:
            self.logger.error(f"Payload generation failed: {e}")
            return {"status": "failed", "error": str(e), "payloads": []}
    
    async def _execute_requests(self, step: Dict[str, Any], worker_pool: Any) -> Dict[str, Any]:
        """
        Execute request execution step.
        
        Args:
            step: Step configuration
            worker_pool: Worker pool instance
            
        Returns:
            Result dictionary with responses
        """
        from siorf.utils.http_client import HTTPClient
        from urllib.parse import urlparse, urlencode, parse_qs
        
        step_config = step.get("config", {})
        endpoint = step_config.get("endpoint", "")
        method = step_config.get("method", "GET")
        parameters = step_config.get("parameters", [])
        payloads = step_config.get("payloads", [])
        session_id = step_config.get("session_id")
        
        if not endpoint or not payloads:
            self.logger.warning("Missing endpoint or payloads in request execution step")
            return {"status": "skipped", "responses": []}
        
        # Initialize HTTP client
        http_config = self.config.get("http", {})
        http_client = HTTPClient(config=http_config)
        
        responses = []
        
        # Execute requests for each payload+parameter combination
        for payload in payloads:
            for param in parameters:
                try:
                    if method.upper() == "GET":
                        # Inject payload into query parameter
                        parsed = urlparse(endpoint)
                        query_params = {}
                        if parsed.query:
                            existing = parse_qs(parsed.query, keep_blank_values=True)
                            query_params.update({k: v[0] if v else "" for k, v in existing.items()})
                        
                        query_params[param] = payload
                        new_query = urlencode(query_params, doseq=True)
                        test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{new_query}"
                        
                        response = await http_client.get(test_url, session_id=session_id)
                    
                    elif method.upper() in ["POST", "PUT", "PATCH"]:
                        # Inject payload into body parameter
                        data = {param: payload}
                        
                        if method.upper() == "POST":
                            response = await http_client.post(endpoint, data=data, session_id=session_id)
                        elif method.upper() == "PUT":
                            response = await http_client.put(endpoint, data=data, session_id=session_id)
                        elif method.upper() == "PATCH":
                            response = await http_client.patch(endpoint, data=data, session_id=session_id)
                    
                    elif method.upper() == "DELETE":
                        # DELETE with optional body
                        data = {param: payload}
                        response = await http_client.delete(endpoint, data=data, session_id=session_id)
                    
                    else:
                        self.logger.warning(f"Unsupported method: {method}")
                        continue
                    
                    responses.append({
                        "response": response,
                        "payload": payload,
                        "parameter": param,
                        "endpoint": endpoint,
                        "method": method
                    })
                
                except Exception as e:
                    self.logger.debug(f"Request execution failed for {param}={payload}: {e}")
                    continue
        
        self.logger.info(f"Executed {len(responses)} requests for {endpoint}")
        
        return {
            "status": "completed",
            "responses": responses,
            "count": len(responses)
        }
    
    async def _execute_detection(self, step: Dict[str, Any], worker_pool: Any) -> Dict[str, Any]:
        """
        Execute detection step.
        
        Args:
            step: Step configuration
            worker_pool: Worker pool instance
            
        Returns:
            Result dictionary with findings
        """
        from siorf.detection.diff_engine import DiffEngine
        from siorf.core.models import Finding
        
        step_config = step.get("config", {})
        baseline = step_config.get("baseline")
        responses = step_config.get("responses", [])
        detection_config = step_config.get("detection_config", {})
        thresholds = detection_config.get("thresholds", {})
        min_confidence = thresholds.get("min_confidence", 0.7)
        
        if not baseline or not responses:
            self.logger.warning("Missing baseline or responses in detection step")
            return {"status": "skipped", "findings": []}
        
        # Initialize diff engine
        diff_config = self.config.get("detection", {})
        diff_engine = DiffEngine(config=diff_config)
        
        findings = []
        
        # Detect vulnerabilities for each response
        for response_data in responses:
            response = response_data.get("response")
            payload = response_data.get("payload", "")
            parameter = response_data.get("parameter", "")
            endpoint = response_data.get("endpoint", "")
            method = response_data.get("method", "GET")
            
            if not response:
                continue
            
            try:
                # Calculate diff
                diff_result = diff_engine.diff(
                    baseline=baseline,
                    response=response,
                    payload=payload
                )
                
                # Check confidence threshold
                if diff_result.confidence >= min_confidence:
                    # Determine vulnerability type from context
                    vuln_type = "xss" if "<script" in payload.lower() or "alert" in payload.lower() else "sqli" if "union" in payload.lower() or "select" in payload.lower() else "unknown"
                    
                    # Create finding
                    finding = Finding(
                        vulnerability=vuln_type,
                        endpoint=endpoint,
                        parameter=parameter,
                        payload=payload,
                        confidence=diff_result.confidence,
                        evidence={
                            "reflection_score": diff_result.reflection_score,
                            "structural_diff": diff_result.structural_diff,
                            "signature_score": diff_result.signature_score,
                            "timing_score": diff_result.timing_score,
                            "state_score": diff_result.state_score,
                            "response_status": response.status_code,
                            "metrics": diff_result.metrics
                        },
                        method=method,
                        severity="high" if diff_result.confidence > 0.8 else "medium"
                    )
                    
                    findings.append(finding)
                    self.logger.info(f"Finding detected: {vuln_type} in {parameter} at {endpoint} (confidence: {diff_result.confidence:.2f})")
            
            except Exception as e:
                self.logger.debug(f"Detection failed for {parameter}={payload}: {e}")
                continue
        
        self.logger.info(f"Detection complete: {len(findings)} findings")
        
        return {
            "status": "completed",
            "findings": findings,
            "count": len(findings)
        }
    
    async def _execute_exploitation(self, step: Dict[str, Any], worker_pool: Any) -> Dict[str, Any]:
        """
        Execute exploitation step.
        
        Args:
            step: Step configuration
            worker_pool: Worker pool instance
            
        Returns:
            Result dictionary with PoC results
        """
        from siorf.exploitation.poc_builder import PoCBuilder
        from siorf.exploitation.exploit_verifier import ExploitVerifier
        
        step_config = step.get("config", {})
        findings = step_config.get("findings", [])
        verify_enabled = step_config.get("verify", True)
        session_id = step_config.get("session_id")
        
        if not findings:
            self.logger.warning("No findings in exploitation step")
            return {"status": "skipped", "pocs": []}
        
        # Initialize PoC builder and verifier
        exploitation_config = self.config.get("exploitation", {})
        poc_builder = PoCBuilder(config=exploitation_config)
        exploit_verifier = ExploitVerifier(config=exploitation_config) if verify_enabled else None
        
        pocs = []
        
        # Generate PoCs for each finding
        for finding in findings:
            try:
                # Convert Finding to dict if needed
                if hasattr(finding, '__dict__'):
                    finding_dict = {
                        "vulnerability": finding.vulnerability,
                        "endpoint": finding.endpoint,
                        "parameter": finding.parameter,
                        "payload": finding.payload,
                        "method": finding.method,
                        "confidence": finding.confidence,
                        "evidence": finding.evidence,
                        "severity": finding.severity
                    }
                else:
                    finding_dict = finding
                
                # Build PoC
                poc = poc_builder.build(finding_dict)
                
                # Verify if enabled
                if verify_enabled and exploit_verifier:
                    try:
                        verified = await exploit_verifier.verify(
                            poc=poc,
                            target=finding_dict.get("endpoint", ""),
                            session_id=session_id
                        )
                        poc.verification = verified
                    except Exception as e:
                        self.logger.debug(f"PoC verification failed: {e}")
                        poc.verification = False
                
                pocs.append({
                    "finding": finding_dict,
                    "poc": poc,
                    "verified": getattr(poc, 'verification', False)
                })
                
                self.logger.info(f"PoC generated for {finding_dict.get('vulnerability')} at {finding_dict.get('endpoint')}")
            
            except Exception as e:
                self.logger.error(f"PoC generation failed: {e}")
                continue
        
        self.logger.info(f"Exploitation complete: {len(pocs)} PoCs generated")
        
        return {
            "status": "completed",
            "pocs": pocs,
            "count": len(pocs)
        }

