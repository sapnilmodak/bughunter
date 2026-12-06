"""
Circuit breaker for autonomous agents.

Prevents cascading failures by disabling agents after repeated failures.
"""

from typing import Dict, Optional
from siorf.utils.circuit_breaker import CircuitBreaker, CircuitBreakerConfig, CircuitOpenError
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)


class AgentCircuitBreaker:
    """
    Circuit breaker for autonomous agents.
    
    Tracks agent failures and automatically disables agents
    after repeated failures to prevent cascading issues.
    """
    
    def __init__(self):
        """Initialize agent circuit breaker."""
        self.logger = Logger.get_logger(__name__)
        self.breakers: Dict[str, CircuitBreaker] = {}
        self.agent_failures: Dict[str, int] = {}
        self.max_failures = 3  # Disable after 3 consecutive failures
    
    def get_breaker(self, agent_name: str) -> CircuitBreaker:
        """
        Get or create circuit breaker for agent.
        
        Args:
            agent_name: Name of the agent
            
        Returns:
            CircuitBreaker instance
        """
        if agent_name not in self.breakers:
            config = CircuitBreakerConfig(
                failure_threshold=5,
                success_threshold=1,
                timeout=60.0,  # 60 seconds before retry
                expected_exception=Exception
            )
            self.breakers[agent_name] = CircuitBreaker(
                name=f"agent_{agent_name}",
                config=config
            )
            self.agent_failures[agent_name] = 0
        
        return self.breakers[agent_name]
    
    def record_success(self, agent_name: str) -> None:
        """
        Record successful agent operation.
        
        Args:
            agent_name: Name of the agent
        """
        breaker = self.get_breaker(agent_name)
        breaker._on_success()
        self.agent_failures[agent_name] = 0
        self.logger.info(f"Agent {agent_name} operation succeeded")
    
    def record_failure(self, agent_name: str, error: Exception) -> None:
        """
        Record failed agent operation.
        
        Args:
            agent_name: Name of the agent
            error: Exception that occurred
        """
        breaker = self.get_breaker(agent_name)
        breaker._on_failure()
        self.agent_failures[agent_name] = self.agent_failures.get(agent_name, 0) + 1
        
        self.logger.warning(
            f"Agent {agent_name} operation failed (failure count: {self.agent_failures[agent_name]}): {error}"
        )
        
        # Disable agent after max failures
        if self.agent_failures[agent_name] >= self.max_failures:
            self.logger.error(
                f"Agent {agent_name} disabled after {self.max_failures} consecutive failures"
            )
    
    def is_agent_enabled(self, agent_name: str) -> bool:
        """
        Check if agent is enabled (not disabled due to failures).
        
        Args:
            agent_name: Name of the agent
            
        Returns:
            True if agent is enabled
        """
        if agent_name not in self.agent_failures:
            return True
        
        failures = self.agent_failures.get(agent_name, 0)
        return failures < self.max_failures
    
    def reset_agent(self, agent_name: str) -> None:
        """
        Reset agent failure count (manually re-enable).
        
        Args:
            agent_name: Name of the agent
        """
        if agent_name in self.breakers:
            self.breakers[agent_name].reset()
        self.agent_failures[agent_name] = 0
        self.logger.info(f"Agent {agent_name} reset and re-enabled")
    
    def get_agent_status(self, agent_name: str) -> Dict:
        """
        Get agent status information.
        
        Args:
            agent_name: Name of the agent
            
        Returns:
            Status dictionary
        """
        breaker = self.get_breaker(agent_name)
        failures = self.agent_failures.get(agent_name, 0)
        
        return {
            "name": agent_name,
            "enabled": self.is_agent_enabled(agent_name),
            "failure_count": failures,
            "circuit_state": breaker.state.value,
            "max_failures": self.max_failures
        }


# Global agent circuit breaker instance
_agent_circuit_breaker: Optional[AgentCircuitBreaker] = None


def get_agent_circuit_breaker() -> AgentCircuitBreaker:
    """
    Get global agent circuit breaker instance.
    
    Returns:
        AgentCircuitBreaker instance
    """
    global _agent_circuit_breaker
    if _agent_circuit_breaker is None:
        _agent_circuit_breaker = AgentCircuitBreaker()
    return _agent_circuit_breaker

