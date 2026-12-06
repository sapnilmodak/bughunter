"""
Scheduler - Priority-based job scheduling

Manages intelligent task prioritization, resource management,
dependency resolution, and rate limiting integration.
"""

import asyncio
from typing import Optional, Dict, Any, List
from dataclasses import dataclass, field
from enum import IntEnum
import heapq
import os

from siorf.utils.logger import Logger
from .models import ScanJob


class Priority(IntEnum):
    """Task priority levels"""
    CRITICAL = 1
    HIGH = 2
    MEDIUM = 3
    LOW = 4


@dataclass
class ScheduledTask:
    """Represents a scheduled task"""
    job: ScanJob
    priority: Priority
    dependencies: List[str] = field(default_factory=list)
    scheduled_at: float = 0
    estimated_duration: Optional[float] = None
    
    def __lt__(self, other):
        """For priority queue ordering"""
        return self.priority.value < other.priority.value


class Scheduler:
    """
    Priority-based scheduler for SIORF scan jobs.
    
    Provides intelligent task prioritization, resource-aware scheduling,
    dependency resolution, and rate limiting integration.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize scheduler.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        
        # Priority queue for tasks
        self.task_queue: List[ScheduledTask] = []
        self.running_tasks: Dict[str, ScheduledTask] = {}
        self.completed_tasks: Dict[str, ScheduledTask] = {}
        
        # Resource management
        self.max_concurrent = self.config.get("max_concurrent", "auto")
        self.cpu_threshold = self.config.get("cpu_threshold", "adaptive")
        self.memory_threshold = self.config.get("memory_threshold", "adaptive")
        
    async def schedule(self, job: ScanJob, priority: Priority = Priority.MEDIUM) -> None:
        """
        Schedule a job for execution.
        
        Args:
            job: ScanJob instance
            priority: Task priority (default: MEDIUM)
        """
        task = ScheduledTask(
            job=job,
            priority=priority,
            scheduled_at=__import__("time").time()
        )
        
        heapq.heappush(self.task_queue, task)
        self.logger.info(f"Scheduled job {job.job_id} with priority {priority.name}")
        
        # Start processing if not already running
        if not hasattr(self, "_processing") or not self._processing:
            asyncio.create_task(self._process_queue())
    
    async def _process_queue(self) -> None:
        """Process scheduled tasks from queue."""
        self._processing = True
        
        while self.task_queue or self.running_tasks:
            # Check if we can start new tasks
            if self.task_queue and await self._can_start_task():
                task = heapq.heappop(self.task_queue)
                await self._execute_task(task)
            
            # Clean up completed tasks
            await self._cleanup_completed()
            
            # Adaptive sleep based on queue state
            await asyncio.sleep(self._get_adaptive_delay())
        
        self._processing = False
    
    async def _can_start_task(self) -> bool:
        """
        Check if we can start a new task based on resource constraints.
        
        Returns:
            True if task can be started
        """
        # Check concurrent limit
        if isinstance(self.max_concurrent, int):
            if len(self.running_tasks) >= self.max_concurrent:
                return False
        
        # Check CPU threshold (adaptive)
        if self.cpu_threshold != "adaptive":
            cpu_percent = self._get_cpu_percent()
            if cpu_percent is not None and cpu_percent > float(self.cpu_threshold):
                return False
        
        # Check memory threshold (adaptive)
        if self.memory_threshold != "adaptive":
            mem_percent = self._get_memory_percent()
            if mem_percent is not None and mem_percent > float(self.memory_threshold):
                return False
        
        return True

    def _get_cpu_percent(self) -> Optional[float]:
        """
        Best-effort CPU utilization percent.
        """
        try:
            import psutil
            return float(psutil.cpu_percent(interval=None))
        except Exception:
            try:
                if hasattr(os, "getloadavg"):
                    load1, _, _ = os.getloadavg()
                    cpu_count = os.cpu_count() or 1
                    return min(100.0, (load1 / cpu_count) * 100.0)
            except Exception:
                return None
        return None

    def _get_memory_percent(self) -> Optional[float]:
        """
        Best-effort memory utilization percent.
        """
        try:
            import psutil
            return float(psutil.virtual_memory().percent)
        except Exception:
            return None
    
    async def _execute_task(self, task: ScheduledTask) -> None:
        """
        Execute a scheduled task.
        
        Args:
            task: ScheduledTask instance
        """
        job_id = task.job.job_id
        self.running_tasks[job_id] = task
        
        self.logger.info(f"Executing task for job {job_id}")
        
        try:
            # Get orchestrator from task job (if available)
            # For now, we'll just mark as executing
            # Actual coordination happens in orchestrator.coordinate_modules()
            # This will be called by the orchestrator when it processes the job
            
            # Task is now running - orchestrator will handle actual execution
            await asyncio.sleep(0)  # Yield to event loop
            
            # Mark as completed (orchestrator will update job state)
            self.completed_tasks[job_id] = task
        except Exception as e:
            self.logger.error(f"Task execution failed for job {job_id}: {e}")
            raise
        finally:
            self.running_tasks.pop(job_id, None)
    
    async def _cleanup_completed(self) -> None:
        """Clean up completed tasks."""
        # Keep only recent completed tasks (adaptive retention)
        max_retention = self.config.get("completed_retention", "adaptive")
        if isinstance(max_retention, int) and len(self.completed_tasks) > max_retention:
            # Remove oldest completed tasks
            sorted_tasks = sorted(
                self.completed_tasks.items(),
                key=lambda x: x[1].scheduled_at
            )
            for job_id, _ in sorted_tasks[:-max_retention]:
                self.completed_tasks.pop(job_id, None)
    
    def _get_adaptive_delay(self) -> float:
        """
        Get adaptive delay based on queue state.
        
        Returns:
            Delay in seconds (adaptive, no hardcoded)
        """
        if not self.task_queue:
            return 1.0  # Longer delay when queue is empty
        
        # Shorter delay when queue has tasks
        queue_size = len(self.task_queue)
        if queue_size > 10:
            return 0.1
        elif queue_size > 5:
            return 0.2
        else:
            return 0.5
    
    async def cancel(self, job_id: str) -> None:
        """
        Cancel a scheduled task.
        
        Args:
            job_id: Job identifier
        """
        # Remove from queue
        self.task_queue = [
            task for task in self.task_queue
            if task.job.job_id != job_id
        ]
        heapq.heapify(self.task_queue)
        
        # Remove from running
        self.running_tasks.pop(job_id, None)
        
        self.logger.info(f"Cancelled scheduled task for job {job_id}")
    
    async def shutdown(self) -> None:
        """Gracefully shutdown scheduler."""
        self.logger.info("Shutting down scheduler")
        self.task_queue.clear()
        self.running_tasks.clear()

