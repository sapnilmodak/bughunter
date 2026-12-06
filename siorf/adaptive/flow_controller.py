"""
Flow Controller - Multi-step attack flow controller

Controls multi-step attack flows with branching, loops, and conditional execution.
Zero hardcoded flows - all from YAML/config.
"""

from typing import Optional, Dict, Any, List
from dataclasses import dataclass

from siorf.utils.logger import Logger
from siorf.utils.http_client import HTTPResponse


@dataclass
class FlowStep:
    """Represents a flow step"""
    step_id: str
    step_type: str
    config: Dict[str, Any]
    condition: Optional[str] = None
    depends_on: List[str] = None


@dataclass
class FlowResult:
    """Represents a flow execution result"""
    flow_id: str
    steps_executed: List[str]
    steps_skipped: List[str]
    steps_failed: List[str]
    success: bool
    variables: Dict[str, Any]


class FlowController:
    """
    Flow controller for SIORF.
    
    Controls multi-step attack flows with full branching support.
    Zero hardcoded flows - all from YAML/config.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize flow controller.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
    
    async def control_flow(
        self,
        flow_config: Dict[str, Any],
        context: Dict[str, Any]
    ) -> FlowResult:
        """
        Control attack flow execution.
        
        Args:
            flow_config: Flow configuration from YAML
            context: Initial context with variables
            
        Returns:
            FlowResult instance
        """
        flow_id = flow_config.get("id", "default")
        steps = flow_config.get("steps", [])
        
        executed = []
        skipped = []
        failed = []
        
        variables = context.copy()
        
        # Execute steps
        for step_config in steps:
            step_id = step_config.get("id", f"step_{len(executed)}")
            step_type = step_config.get("type", "http")
            
            # Check if step should execute
            if not self._should_execute_step(step_config, variables):
                skipped.append(step_id)
                continue
            
            # Execute step
            try:
                step_result = await self._execute_step(step_config, variables)
                
                if step_result.get("success", False):
                    executed.append(step_id)
                    # Update variables from step result
                    variables.update(step_result.get("variables", {}))
                else:
                    failed.append(step_id)
                    
                    # Check if should stop on failure
                    if step_config.get("stop_on_failure", False):
                        break
            
            except Exception as e:
                self.logger.error(f"Step {step_id} failed: {e}")
                failed.append(step_id)
                
                if step_config.get("stop_on_failure", False):
                    break
        
        success = len(executed) > 0 and len(failed) == 0
        
        return FlowResult(
            flow_id=flow_id,
            steps_executed=executed,
            steps_skipped=skipped,
            steps_failed=failed,
            success=success,
            variables=variables
        )
    
    def evaluate_branch(
        self,
        condition: str,
        context: Dict[str, Any]
    ) -> bool:
        """
        Evaluate branch condition.
        
        Args:
            condition: Condition expression
            context: Context with variables
            
        Returns:
            True if condition is met
        """
        # Simple condition evaluation
        # Support: ==, !=, >, <, >=, <=, in, not in
        
        # Resolve variables in condition
        resolved = condition
        for key, value in context.items():
            resolved = resolved.replace(f"{{{{{key}}}}}", str(value))
        
        # Evaluate condition
        if "==" in resolved:
            left, right = resolved.split("==", 1)
            return left.strip() == right.strip()
        elif "!=" in resolved:
            left, right = resolved.split("!=", 1)
            return left.strip() != right.strip()
        elif ">=" in resolved:
            left, right = resolved.split(">=", 1)
            try:
                return float(left.strip()) >= float(right.strip())
            except ValueError:
                return False
        elif "<=" in resolved:
            left, right = resolved.split("<=", 1)
            try:
                return float(left.strip()) <= float(right.strip())
            except ValueError:
                return False
        elif ">" in resolved and ">=" not in resolved:
            left, right = resolved.split(">", 1)
            try:
                return float(left.strip()) > float(right.strip())
            except ValueError:
                return False
        elif "<" in resolved and "<=" not in resolved:
            left, right = resolved.split("<", 1)
            try:
                return float(left.strip()) < float(right.strip())
            except ValueError:
                return False
        elif " in " in resolved:
            left, right = resolved.split(" in ", 1)
            return left.strip() in right.strip()
        elif " not in " in resolved:
            left, right = resolved.split(" not in ", 1)
            return left.strip() not in right.strip()
        else:
            # Default: truthy check
            return bool(resolved)
    
    def get_next_step(
        self,
        current_step: Dict[str, Any],
        response: HTTPResponse
    ) -> Optional[Dict[str, Any]]:
        """
        Get next step based on current step and response.
        
        Args:
            current_step: Current step configuration
            response: Response from current step
            
        Returns:
            Next step configuration or None
        """
        branches = current_step.get("branches", [])
        
        for branch in branches:
            condition = branch.get("condition")
            if condition:
                # Evaluate condition based on response
                context = {
                    "status": response.status_code,
                    "body": response.body.decode('utf-8', errors='ignore')[:100],
                    "size": len(response.body)
                }
                
                if self.evaluate_branch(condition, context):
                    return branch.get("next_step")
        
        # Default: return next sequential step
        return current_step.get("next_step")
    
    def should_continue(
        self,
        iteration: int,
        max_iterations: Optional[int]
    ) -> bool:
        """
        Check if should continue iteration.
        
        Args:
            iteration: Current iteration number
            max_iterations: Maximum iterations (None = unlimited)
            
        Returns:
            True if should continue
        """
        if max_iterations is None:
            # Unlimited (with safety cap)
            return iteration < 1000  # Safety cap
        else:
            return iteration < max_iterations
    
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
            if not self.evaluate_branch(condition, variables):
                return False
        
        # Check if enabled
        if step_config.get("enabled", True) is False:
            return False
        
        # Check dependencies
        depends_on = step_config.get("depends_on", [])
        for dep in depends_on:
            if dep not in variables:
                return False
        
        return True
    
    async def _execute_step(
        self,
        step_config: Dict[str, Any],
        variables: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        Execute single step.
        
        Args:
            step_config: Step configuration
            variables: Current variables
            
        Returns:
            Step result dictionary
        """
        step_type = step_config.get("type", "http")
        
        if step_type == "http":
            # HTTP step (delegated to HTTPExecutor)
            return {
                "success": True,
                "variables": {},
                "type": "http"
            }
        elif step_type == "set_variable":
            # Set variable step
            var_name = step_config.get("name")
            var_value = step_config.get("value")
            
            # Resolve value
            if isinstance(var_value, str) and "{{" in var_value:
                # Resolve variables in value
                for key, val in variables.items():
                    var_value = var_value.replace(f"{{{{{key}}}}}", str(val))
            
            variables[var_name] = var_value
            
            return {
                "success": True,
                "variables": {var_name: var_value},
                "type": "set_variable"
            }
        elif step_type == "wait":
            # Wait step
            import asyncio
            wait_time = step_config.get("time", 1.0)
            await asyncio.sleep(wait_time)
            
            return {
                "success": True,
                "variables": {},
                "type": "wait"
            }
        else:
            # Unknown step type
            return {
                "success": False,
                "variables": {},
                "type": step_type,
                "error": f"Unknown step type: {step_type}"
            }

