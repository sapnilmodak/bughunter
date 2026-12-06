"""
Circuit breaker pattern implementation.

Prevents cascading failures by opening circuit after repeated failures.
"""

import time
from enum import Enum
from typing import Callable, Any, Optional
from dataclasses import dataclass, field

from .logger import Logger

logger = Logger.get_logger(__name__)


class CircuitState(Enum):
    """Circuit breaker states."""
    CLOSED = "closed"  # Normal operation
    OPEN = "open"  # Circuit open, failing fast
    HALF_OPEN = "half_open"  # Testing if service recovered


@dataclass
class CircuitBreakerConfig:
    """Circuit breaker configuration."""
    failure_threshold: int = 5  # Open circuit after N failures
    success_threshold: int = 1  # Close circuit after N successes
    timeout: float = None  # Time before attempting half-open (seconds) - loaded from config
    expected_exception: type = Exception  # Exception type to catch
    
    def __post_init__(self):
        """Load timeout from config if not provided."""
        if self.timeout is None:
            from siorf.config import get_config
            config = get_config()
            self.timeout = config.get("timeouts.circuit_breaker", 60.0)


@dataclass
class CircuitBreaker:
    """
    Circuit breaker implementation.
    
    Prevents calling a failing service repeatedly by opening the circuit
    after a threshold of failures.
    """
    
    name: str
    config: CircuitBreakerConfig = field(default_factory=CircuitBreakerConfig)
    state: CircuitState = CircuitState.CLOSED
    failure_count: int = 0
    success_count: int = 0
    last_failure_time: Optional[float] = None
    last_success_time: Optional[float] = None
    
    def __post_init__(self):
        """Initialize logger."""
        self.logger = Logger.get_logger(f"{__name__}.{self.name}")
    
    def call(self, func: Callable, *args, **kwargs) -> Any:
        """
        Call function through circuit breaker.
        
        Args:
            func: Function to call
            *args: Function arguments
            **kwargs: Function keyword arguments
            
        Returns:
            Function result
            
        Raises:
            CircuitOpenError: If circuit is open
            Exception: Original exception from function
        """
        # Check circuit state
        if self.state == CircuitState.OPEN:
            # Check if timeout has passed
            if self.last_failure_time and \
               time.time() - self.last_failure_time >= self.config.timeout:
                # Transition to half-open
                self.state = CircuitState.HALF_OPEN
                self.success_count = 0
                self.logger.info(f"Circuit {self.name} transitioning to HALF_OPEN")
            else:
                # Circuit still open
                raise CircuitOpenError(
                    f"Circuit {self.name} is OPEN. "
                    f"Last failure: {self.last_failure_time}"
                )
        
        # Try to call function
        try:
            result = func(*args, **kwargs)
            self._on_success()
            return result
        except self.config.expected_exception as e:
            self._on_failure()
            raise
    
    async def call_async(self, func: Callable, *args, **kwargs) -> Any:
        """
        Call async function through circuit breaker.
        
        Args:
            func: Async function to call
            *args: Function arguments
            **kwargs: Function keyword arguments
            
        Returns:
            Function result
            
        Raises:
            CircuitOpenError: If circuit is open
            Exception: Original exception from function
        """
        # Check circuit state
        if self.state == CircuitState.OPEN:
            # Check if timeout has passed
            if self.last_failure_time and \
               time.time() - self.last_failure_time >= self.config.timeout:
                # Transition to half-open
                self.state = CircuitState.HALF_OPEN
                self.success_count = 0
                self.logger.info(f"Circuit {self.name} transitioning to HALF_OPEN")
            else:
                # Circuit still open
                raise CircuitOpenError(
                    f"Circuit {self.name} is OPEN. "
                    f"Last failure: {self.last_failure_time}"
                )
        
        # Try to call function
        try:
            result = await func(*args, **kwargs)
            self._on_success()
            return result
        except self.config.expected_exception as e:
            self._on_failure()
            raise
    
    def _on_success(self):
        """Handle successful call."""
        self.last_success_time = time.time()
        
        if self.state == CircuitState.HALF_OPEN:
            self.success_count += 1
            if self.success_count >= self.config.success_threshold:
                # Close circuit
                self.state = CircuitState.CLOSED
                self.failure_count = 0
                self.success_count = 0
                self.logger.info(f"Circuit {self.name} CLOSED after recovery")
        elif self.state == CircuitState.CLOSED:
            # Reset failure count on success
            self.failure_count = 0
    
    def _on_failure(self):
        """Handle failed call."""
        self.last_failure_time = time.time()
        self.failure_count += 1
        
        if self.state == CircuitState.HALF_OPEN:
            # Failed during half-open, open circuit again
            self.state = CircuitState.OPEN
            self.failure_count = 0
            self.success_count = 0
            self.logger.warning(f"Circuit {self.name} OPENED again after half-open failure")
        elif self.state == CircuitState.CLOSED:
            # Check if threshold reached
            if self.failure_count >= self.config.failure_threshold:
                self.state = CircuitState.OPEN
                self.logger.error(
                    f"Circuit {self.name} OPENED after {self.failure_count} failures"
                )
    
    def reset(self):
        """Manually reset circuit breaker."""
        self.state = CircuitState.CLOSED
        self.failure_count = 0
        self.success_count = 0
        self.last_failure_time = None
        self.last_success_time = None
        self.logger.info(f"Circuit {self.name} manually reset")


class CircuitOpenError(Exception):
    """Exception raised when circuit is open."""
    pass

