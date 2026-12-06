"""
Resource Manager - Intelligent resource management for limitless execution

Provides memory-aware execution, time-based limits, intelligent queue management,
priority-based execution, and graceful degradation.
"""

import psutil
import time
from typing import Optional, Dict, Any, List
from enum import Enum

from siorf.utils.logger import Logger


class ResourceState(Enum):
    """Resource state enumeration"""
    HEALTHY = "healthy"
    WARNING = "warning"
    CRITICAL = "critical"
    EXHAUSTED = "exhausted"


class ResourceManager:
    """
    Intelligent resource manager for SIORF.
    
    Manages memory, CPU, time, and queue resources to enable limitless execution
    while preventing system exhaustion.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize resource manager.
        
        Args:
            config: Configuration dictionary
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        
        # Resource thresholds
        self.memory_warning_threshold = self.config.get("memory_warning_threshold", 0.75)  # 75%
        self.memory_critical_threshold = self.config.get("memory_critical_threshold", 0.90)  # 90%
        self.cpu_warning_threshold = self.config.get("cpu_warning_threshold", 0.80)  # 80%
        self.cpu_critical_threshold = self.config.get("cpu_critical_threshold", 0.95)  # 95%
        
        # Time limits
        self.max_scan_duration = self.config.get("max_scan_duration", None)  # None = unlimited
        self.max_task_duration = self.config.get("max_task_duration", 300)  # 5 minutes default
        
        # Queue management
        self.max_queue_size = self.config.get("max_queue_size", None)  # None = unlimited
        self.priority_threshold = self.config.get("priority_threshold", 0.5)
        
        # State tracking
        self.scan_start_times: Dict[str, float] = {}
        self.task_start_times: Dict[str, float] = {}
    
    def check_resources(self) -> tuple[ResourceState, Dict[str, Any]]:
        """
        Check current resource state.
        
        Returns:
            Tuple of (state, metrics dictionary)
        """
        metrics = self._collect_metrics()
        state = self._determine_state(metrics)
        
        return state, metrics
    
    def _collect_metrics(self) -> Dict[str, Any]:
        """Collect current resource metrics."""
        process = psutil.Process()
        
        # Memory metrics
        memory_info = process.memory_info()
        system_memory = psutil.virtual_memory()
        
        # CPU metrics
        cpu_percent = process.cpu_percent(interval=0.1)
        system_cpu = psutil.cpu_percent(interval=0.1)
        
        return {
            "process_memory_mb": memory_info.rss / 1024 / 1024,
            "process_memory_percent": process.memory_percent(),
            "system_memory_percent": system_memory.percent,
            "system_memory_available_mb": system_memory.available / 1024 / 1024,
            "process_cpu_percent": cpu_percent,
            "system_cpu_percent": system_cpu,
            "active_scans": len(self.scan_start_times),
            "active_tasks": len(self.task_start_times)
        }
    
    def _determine_state(self, metrics: Dict[str, Any]) -> ResourceState:
        """Determine resource state from metrics."""
        memory_percent = metrics["system_memory_percent"] / 100.0
        cpu_percent = metrics["system_cpu_percent"] / 100.0
        
        # Most severe first: the exhausted range lies inside the critical one.
        if memory_percent >= 0.99 or cpu_percent >= 0.99:
            return ResourceState.EXHAUSTED
        elif memory_percent >= self.memory_critical_threshold or cpu_percent >= self.cpu_critical_threshold:
            return ResourceState.CRITICAL
        elif memory_percent >= self.memory_warning_threshold or cpu_percent >= self.cpu_warning_threshold:
            return ResourceState.WARNING
        else:
            return ResourceState.HEALTHY
    
    def can_execute(self, priority: float = 0.5) -> tuple[bool, str]:
        """
        Check if execution can proceed.
        
        Args:
            priority: Task priority (0.0-1.0, higher = more important)
            
        Returns:
            Tuple of (can_execute, reason)
        """
        state, metrics = self.check_resources()
        
        if state == ResourceState.EXHAUSTED:
            return False, "System resources exhausted"
        
        if state == ResourceState.CRITICAL:
            # Only allow high priority tasks
            if priority < self.priority_threshold:
                return False, "Critical resource state - only high priority tasks allowed"
            return True, "Critical state - high priority task allowed"
        
        if state == ResourceState.WARNING:
            # Allow but log warning
            self.logger.warning(f"Resource warning: {metrics}")
            return True, "Warning state - execution allowed"
        
        return True, "Healthy state"
    
    def should_pause(self) -> bool:
        """
        Check if execution should pause due to resource constraints.
        
        Returns:
            True if should pause
        """
        state, _ = self.check_resources()
        return state in [ResourceState.CRITICAL, ResourceState.EXHAUSTED]
    
    def register_scan(self, scan_id: str) -> None:
        """Register a scan start time."""
        self.scan_start_times[scan_id] = time.time()
    
    def unregister_scan(self, scan_id: str) -> None:
        """Unregister a scan."""
        self.scan_start_times.pop(scan_id, None)
    
    def check_scan_timeout(self, scan_id: str) -> tuple[bool, Optional[float]]:
        """
        Check if scan has exceeded time limit.
        
        Args:
            scan_id: Scan identifier
            
        Returns:
            Tuple of (has_timeout, elapsed_seconds)
        """
        if self.max_scan_duration is None:
            return False, None
        
        if scan_id not in self.scan_start_times:
            return False, None
        
        elapsed = time.time() - self.scan_start_times[scan_id]
        
        if elapsed > self.max_scan_duration:
            return True, elapsed
        
        return False, elapsed
    
    def register_task(self, task_id: str) -> None:
        """Register a task start time."""
        self.task_start_times[task_id] = time.time()
    
    def unregister_task(self, task_id: str) -> None:
        """Unregister a task."""
        self.task_start_times.pop(task_id, None)
    
    def check_task_timeout(self, task_id: str) -> tuple[bool, Optional[float]]:
        """
        Check if task has exceeded time limit.
        
        Args:
            task_id: Task identifier
            
        Returns:
            Tuple of (has_timeout, elapsed_seconds)
        """
        if task_id not in self.task_start_times:
            return False, None
        
        elapsed = time.time() - self.task_start_times[task_id]
        
        if elapsed > self.max_task_duration:
            return True, elapsed
        
        return False, elapsed
    
    def prioritize_items(
        self,
        items: List[Any],
        max_items: Optional[int] = None,
        priority_fn: Optional[callable] = None
    ) -> List[Any]:
        """
        Prioritize items intelligently.
        
        Args:
            items: List of items to prioritize
            max_items: Maximum items to return (None = unlimited)
            priority_fn: Optional function to calculate priority for each item
            
        Returns:
            Prioritized list of items
        """
        if max_items is None:
            # No limit, return all
            return items
        
        if len(items) <= max_items:
            # Already within limit
            return items
        
        # If priority function provided, use it
        if priority_fn:
            scored_items = [(priority_fn(item), item) for item in items]
            scored_items.sort(reverse=True, key=lambda x: x[0])
            return [item for _, item in scored_items[:max_items]]
        
        # Default: return first max_items (FIFO)
        return items[:max_items]
    
    def get_recommended_delay(self) -> float:
        """
        Get recommended delay based on resource state.
        
        Returns:
            Delay in seconds
        """
        state, metrics = self.check_resources()
        
        if state == ResourceState.EXHAUSTED:
            return 5.0  # 5 second delay
        elif state == ResourceState.CRITICAL:
            return 2.0  # 2 second delay
        elif state == ResourceState.WARNING:
            return 0.5  # 0.5 second delay
        else:
            return 0.0  # No delay

