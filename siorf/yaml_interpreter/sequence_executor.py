"""
Sequence Executor - Multi-step sequence execution

Executes multi-step attack sequences with dependencies, conditions, loops,
and parallel execution. Zero hardcoded sequences.
"""

import asyncio
from typing import Optional, Dict, Any, List
from dataclasses import dataclass

from siorf.utils.logger import Logger
from siorf.utils.http_client import HTTPResponse
from .http_executor import HTTPExecutor
from .matchers_engine import MatchersEngine
from .variable_resolver import VariableResolver


@dataclass
class SequenceResult:
    """Represents a sequence execution result"""
    sequence_id: str
    steps_executed: int
    steps_succeeded: int
    steps_failed: int
    responses: List[HTTPResponse]
    variables: Dict[str, Any]
    success: bool


class SequenceExecutor:
    """
    Sequence executor for SIORF YAML tests.
    
    Executes multi-step sequences with full dependency handling.
    Zero hardcoded sequences - all from YAML.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize sequence executor.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        self.http_executor = HTTPExecutor(config=config)
        self.matchers_engine = MatchersEngine(config=config)
        self.variable_resolver = VariableResolver(config=config)
    
    async def execute_sequence(
        self,
        sequence_config: List[Dict[str, Any]],
        context: Optional[Dict[str, Any]] = None
    ) -> SequenceResult:
        """
        Execute full sequence.
        
        Args:
            sequence_config: Sequence configuration from YAML
            context: Initial context with variables
            
        Returns:
            SequenceResult instance
        """
        sequence_id = context.get("sequence_id", "default") if context else "default"
        
        # Initialize variables
        if context:
            self.variable_resolver.variables.update(context)
        
        responses = []
        steps_executed = 0
        steps_succeeded = 0
        steps_failed = 0
        
        # Execute each step
        for i, step_config in enumerate(sequence_config):
            step_num = i + 1
            
            # Check if step should be executed
            if not self._should_execute_step(step_config, self.variable_resolver.get_all_variables()):
                self.logger.debug(f"Step {step_num} skipped")
                continue
            
            # Execute step
            try:
                step_result = await self.execute_step(step_config, {
                    **self.variable_resolver.get_all_variables(),
                    "step_num": step_num
                })
                
                if step_result:
                    responses.extend(step_result)
                    steps_succeeded += 1
                else:
                    steps_failed += 1
                
                steps_executed += 1
            
            except Exception as e:
                self.logger.error(f"Step {step_num} failed: {e}")
                steps_failed += 1
                steps_executed += 1
                continue
        
        # Determine overall success
        success = steps_succeeded > 0 and steps_failed == 0
        
        return SequenceResult(
            sequence_id=sequence_id,
            steps_executed=steps_executed,
            steps_succeeded=steps_succeeded,
            steps_failed=steps_failed,
            responses=responses,
            variables=self.variable_resolver.get_all_variables(),
            success=success
        )
    
    async def execute_step(
        self,
        step_config: Dict[str, Any],
        context: Dict[str, Any]
    ) -> Optional[List[HTTPResponse]]:
        """
        Execute single step.
        
        Args:
            step_config: Step configuration
            context: Context with variables
            
        Returns:
            List of HTTPResponse instances or None
        """
        step_num = context.get("step_num", 1)
        
        # Check for loops
        loop_count = step_config.get("loop", 1)
        if isinstance(loop_count, str):
            # Resolve variable
            loop_count = int(self.variable_resolver.resolve_variables(loop_count, context) or 1)
        
        responses = []
        
        # Execute loop
        for iteration in range(loop_count):
            # Update iteration variable
            self.variable_resolver.set_variable("iteration", iteration)
            context["iteration"] = iteration
            
            # Execute HTTP block if present
            http_config = step_config.get("http")
            if http_config:
                try:
                    response = await self.http_executor.execute_http_block(http_config, context)
                    responses.append(response)
                    
                    # Store step response
                    self.variable_resolver.set_variable(f"step{step_num}.status", response.status_code)
                    self.variable_resolver.set_variable(f"step{step_num}.body", response.body.decode('utf-8', errors='ignore')[:1000])
                    
                    # Evaluate matchers if present
                    matchers_config = step_config.get("matchers", [])
                    if matchers_config:
                        match_results = self.matchers_engine.evaluate_matchers(response, matchers_config)
                        
                        # Store match results
                        all_matched = all(r.matched for r in match_results)
                        self.variable_resolver.set_variable(f"step{step_num}.matched", all_matched)
                        
                        # If matchers failed and step requires success, stop
                        if step_config.get("require_match", False) and not all_matched:
                            self.logger.debug(f"Step {step_num} matchers failed, stopping")
                            break
                    
                    # Extract variables if extractors present
                    extractors = step_config.get("extractors", [])
                    if extractors:
                        extracted = self.variable_resolver.extract_variables(response, extractors)
                        self.logger.debug(f"Step {step_num} extracted: {extracted}")
                        context.update(extracted)
                
                except Exception as e:
                    self.logger.error(f"Step {step_num} HTTP execution failed: {e}")
                    self.variable_resolver.set_variable(f"step{step_num}.error", str(e))
                    if step_config.get("stop_on_error", True):
                        break
            
            # Check for parallel steps
            parallel_steps = step_config.get("parallel", [])
            if parallel_steps:
                parallel_responses = await self._execute_parallel(parallel_steps, context)
                responses.extend(parallel_responses)
        
        return responses if responses else None
    
    async def _execute_parallel(
        self,
        parallel_steps: List[Dict[str, Any]],
        context: Dict[str, Any]
    ) -> List[HTTPResponse]:
        """
        Execute steps in parallel.
        
        Args:
            parallel_steps: List of step configurations
            context: Context with variables
            
        Returns:
            List of HTTPResponse instances
        """
        tasks = []
        for step in parallel_steps:
            task = self.execute_step(step, context)
            tasks.append(task)
        
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        responses = []
        for result in results:
            if isinstance(result, list):
                responses.extend(result)
            elif isinstance(result, Exception):
                self.logger.debug(f"Parallel step failed: {result}")
        
        return responses
    
    def resolve_dependencies(
        self,
        step: Dict[str, Any],
        context: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        Resolve step dependencies.
        
        Args:
            step: Step configuration
            context: Current context
            
        Returns:
            Updated context with dependencies resolved
        """
        dependencies = step.get("depends_on", [])
        
        resolved_context = context.copy()
        
        for dep in dependencies:
            if isinstance(dep, str):
                # Simple dependency: use variable from previous step
                dep_value = self.variable_resolver.get_variable(dep)
                if dep_value:
                    resolved_context[dep] = dep_value
            elif isinstance(dep, dict):
                # Complex dependency: extract from previous step response
                step_ref = dep.get("step")
                field = dep.get("field", "body")
                
                if step_ref:
                    step_var = self.variable_resolver.get_variable(f"step{step_ref}.{field}")
                    if step_var:
                        var_name = dep.get("as", f"step{step_ref}_{field}")
                        resolved_context[var_name] = step_var
        
        return resolved_context
    
    def evaluate_condition(
        self,
        condition: str,
        context: Dict[str, Any]
    ) -> bool:
        """
        Evaluate condition expression.
        
        Args:
            condition: Condition string
            context: Context with variables
            
        Returns:
            True if condition is met
        """
        return self.http_executor._evaluate_condition(condition, context)
    
    def _should_execute_step(
        self,
        step_config: Dict[str, Any],
        variables: Dict[str, Any]
    ) -> bool:
        """
        Check if step should be executed.
        
        Args:
            step_config: Step configuration
            variables: Current variables
            
        Returns:
            True if should execute
        """
        # Check condition
        condition = step_config.get("condition")
        if condition:
            if not self.evaluate_condition(condition, variables):
                return False
        
        # Check if step is disabled
        if step_config.get("enabled", True) is False:
            return False
        
        return True

