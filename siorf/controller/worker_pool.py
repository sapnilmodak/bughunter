"""
Worker Pool - Async task scheduling and execution

Provides async worker pool for concurrent task execution with priority support,
semaphore-based concurrency control, and graceful shutdown. Zero hardcoded limits.
"""

import asyncio
import itertools
import time
from typing import Optional, Dict, Any, List, Callable, Awaitable, Tuple
from dataclasses import dataclass, field
from enum import Enum
from collections import deque
import os

from siorf.utils.logger import Logger


class TaskState(Enum):
    """Task execution states"""
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


@dataclass
class Task:
    """Represents a task in the worker pool"""
    id: str
    func: Callable[..., Awaitable[Any]]
    args: Tuple = field(default_factory=tuple)
    kwargs: Dict[str, Any] = field(default_factory=dict)
    priority: int = 0  # Higher = more priority
    timeout: Optional[float] = None
    state: TaskState = TaskState.PENDING
    result: Any = None
    error: Optional[Exception] = None
    retry_count: int = 0
    max_retries: int = 0
    created_at: float = field(default_factory=time.time)
    started_at: Optional[float] = None
    completed_at: Optional[float] = None


class WorkerPool:
    """
    Async worker pool for SIORF.
    
    Provides concurrent task execution with priority support,
    semaphore-based concurrency control, and adaptive limits.
    Zero hardcoded values - all adaptive.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize worker pool.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        
        # Pool configuration (adaptive)
        self.max_workers = self._get_max_workers()
        self.max_concurrent = self._get_max_concurrent()
        self.default_timeout = self._get_default_timeout()
        self.default_retries = self._get_default_retries()
        
        # Concurrency control
        self.semaphore = asyncio.Semaphore(self.max_concurrent)
        
        # Task queue (priority queue)
        self.task_queue: deque = deque()
        self.active_tasks: Dict[str, Task] = {}
        self.completed_tasks: Dict[str, Task] = {}
        # Insertion-ordered task IDs, used to evict the oldest completed
        # tasks once completed_tasks exceeds max_completed_retention.
        # Without this, completed_tasks (which stores full Task objects,
        # including args/kwargs/result) grew without bound for the lifetime
        # of the process — a slow memory leak on any long-running instance
        # that submits many tasks (discovery crawling, attack phases, etc.
        # all go through WorkerPool.submit/execute/map).
        self._completed_order: deque = deque()
        self.max_completed_retention = self._get_max_completed_retention()

        # Statistics
        self.stats = {
            "total_submitted": 0,
            "total_completed": 0,
            "total_failed": 0,
            "total_cancelled": 0,
            "active_count": 0
        }

        # Worker lifecycle
        self._running = False
        self._shutdown_event = asyncio.Event()
        self._workers: List[asyncio.Task] = []

        # Monotonic counter for task IDs. time.time() has limited
        # resolution on some platforms/loads — submitting several tasks
        # within the same tick produced identical "task_<timestamp>" ids,
        # so later tasks silently overwrote earlier ones in active_tasks/
        # completed_tasks (wrong get_result() answers, and del
        # self.active_tasks[task.id] removing a different in-flight task's
        # entry). The counter guarantees uniqueness regardless of clock
        # resolution.
        self._task_id_counter = itertools.count()

    def _get_max_completed_retention(self) -> int:
        """How many completed tasks to keep for get_result() lookups.

        Defaults to a concrete number (not "adaptive"/unbounded) so the pool
        is bounded out of the box; callers needing a result must call
        get_result() before this many further tasks complete.
        """
        raw = self.config.get("max_completed_retention", 1000)
        try:
            value = int(raw)
        except (TypeError, ValueError):
            return 1000
        return max(1, value)

    def _get_max_workers(self) -> int:
        """Get max workers (adaptive with hard limit)."""
        max_workers = self.config.get("max_workers", "auto")
        
        # Get hard limit from environment (default: 50)
        hard_limit = int(os.getenv("WORKER_POOL_MAX_WORKERS", "50"))
        
        if max_workers == "auto":
            # Adaptive: CPU count * 2, but capped at hard limit
            cpu_count = os.cpu_count() or 4
            calculated = cpu_count * 2
            return min(calculated, hard_limit)
        elif isinstance(max_workers, int):
            # Apply hard limit
            return max(1, min(max_workers, hard_limit))
        else:
            return min(8, hard_limit)  # Fallback with hard limit
    
    def _get_max_concurrent(self) -> int:
        """Get max concurrent tasks (adaptive)."""
        max_concurrent = self.config.get("max_concurrent", "auto")
        
        if max_concurrent == "auto":
            # Adaptive: same as max_workers
            return self._get_max_workers()
        elif isinstance(max_concurrent, int):
            return max(1, min(max_concurrent, 1000))  # Safety cap
        else:
            return 8  # Fallback
    
    def _get_default_timeout(self) -> Optional[float]:
        """Get default task timeout (adaptive)."""
        timeout = self.config.get("default_timeout", "adaptive")
        
        if timeout == "adaptive":
            # Adaptive: 300s default, unlimited with safety break
            return 300.0
        elif timeout == "unlimited":
            return None  # No timeout
        elif isinstance(timeout, (int, float)):
            return float(timeout)
        else:
            return 300.0

    def _get_default_retries(self) -> int:
        retries = self.config.get("retries", "adaptive")
        if retries == "adaptive":
            return 2
        if isinstance(retries, int):
            return max(0, min(retries, 5))
        return 0
    
    async def start(self) -> None:
        """Start worker pool."""
        if self._running:
            return
        
        self._running = True
        self._shutdown_event.clear()
        
        # Start worker tasks
        for i in range(self.max_workers):
            # Create isolated worker task with error handling
            worker = asyncio.create_task(
                self._worker_with_isolation(f"worker-{i}")
            )
            self._workers.append(worker)
        
        self.logger.info(f"Worker pool started with {self.max_workers} workers (max concurrent: {self.max_concurrent})")
    
    async def shutdown(self, wait: bool = True) -> None:
        """
        Shutdown worker pool gracefully.
        
        Args:
            wait: Wait for active tasks to complete
        """
        if not self._running:
            return
        
        self.logger.info("Shutting down worker pool...")
        self._running = False
        self._shutdown_event.set()
        
        # Cancel all pending tasks
        for task in list(self.task_queue):
            task.state = TaskState.CANCELLED
            self.stats["total_cancelled"] += 1
        
        self.task_queue.clear()
        
        # Wait for workers to finish
        if self._workers:
            if wait:
                # Wait for active tasks (with timeout)
                from siorf.config import get_config
                config = get_config()
                worker_timeout = config.get("timeouts.worker", 300.0)
                await asyncio.wait_for(
                    asyncio.gather(*self._workers, return_exceptions=True),
                    timeout=min(worker_timeout, 30.0)  # Cap at 30s for shutdown
                )
            else:
                # Cancel workers immediately
                for worker in self._workers:
                    worker.cancel()
        
        self._workers.clear()
        self.logger.info("Worker pool shut down")
    
    async def submit(
        self,
        func: Callable[..., Awaitable[Any]],
        *args,
        priority: int = 0,
        timeout: Optional[float] = None,
        max_retries: Optional[int] = None,
        **kwargs
    ) -> str:
        """
        Submit task to worker pool.
        
        Args:
            func: Async function to execute
            *args: Function arguments
            priority: Task priority (higher = more priority)
            timeout: Task timeout (None = use default)
            **kwargs: Function keyword arguments
            
        Returns:
            Task ID
        """
        task_id = f"task_{int(time.time() * 1000000)}_{next(self._task_id_counter)}"
        
        task = Task(
            id=task_id,
            func=func,
            args=args,
            kwargs=kwargs,
            priority=priority,
            timeout=timeout or self.default_timeout,
            max_retries=self.default_retries if max_retries is None else max_retries
        )
        
        # Insert task in priority queue (higher priority first)
        inserted = False
        for i, existing_task in enumerate(self.task_queue):
            if existing_task.priority < priority:
                self.task_queue.insert(i, task)
                inserted = True
                break
        
        if not inserted:
            self.task_queue.append(task)
        
        self.stats["total_submitted"] += 1
        
        # Start pool if not running
        if not self._running:
            await self.start()
        
        self.logger.debug(f"Task {task_id} submitted (priority: {priority})")
        return task_id
    
    async def execute(
        self,
        func: Callable[..., Awaitable[Any]],
        *args,
        timeout: Optional[float] = None,
        **kwargs
    ) -> Any:
        """
        Execute single task and wait for result.
        
        Args:
            func: Async function to execute
            *args: Function arguments
            timeout: Task timeout
            **kwargs: Function keyword arguments
            
        Returns:
            Task result
        """
        task_id = await self.submit(func, *args, priority=100, timeout=timeout, **kwargs)
        return await self.get_result(task_id)
    
    async def map(
        self,
        func: Callable[..., Awaitable[Any]],
        tasks: List[Tuple],
        max_concurrent: Optional[int] = None
    ) -> List[Any]:
        """
        Execute multiple tasks concurrently.
        
        Args:
            func: Async function to execute
            tasks: List of (args, kwargs) tuples
            max_concurrent: Max concurrent executions (None = use pool default)
            
        Returns:
            List of results
        """
        if max_concurrent is None:
            max_concurrent = self.max_concurrent
        
        # Submit all tasks
        task_ids = []
        for task_args in tasks:
            if isinstance(task_args, tuple):
                args, kwargs = task_args if len(task_args) == 2 and isinstance(task_args[1], dict) else (task_args, {})
            else:
                args, kwargs = (task_args,), {}
            
            task_id = await self.submit(func, *args, **kwargs)
            task_ids.append(task_id)
        
        # Wait for all tasks
        results = []
        for task_id in task_ids:
            try:
                result = await self.get_result(task_id)
                results.append(result)
            except Exception as e:
                self.logger.error(f"Task {task_id} failed: {e}")
                results.append(None)
        
        return results
    
    async def get_result(self, task_id: str, timeout: Optional[float] = None) -> Any:
        """
        Get task result (wait if not completed).
        
        Args:
            task_id: Task ID
            timeout: Wait timeout (None = wait indefinitely)
            
        Returns:
            Task result
        """
        # Check if already completed
        if task_id in self.completed_tasks:
            task = self.completed_tasks[task_id]
            if task.error:
                raise task.error
            return task.result
        
        # Wait for task to complete
        start_time = time.time()
        while True:
            if task_id in self.completed_tasks:
                task = self.completed_tasks[task_id]
                if task.error:
                    raise task.error
                return task.result
            
            if timeout and (time.time() - start_time) > timeout:
                raise asyncio.TimeoutError(f"Task {task_id} timeout")
            
            await asyncio.sleep(0.1)
    
    async def _worker_with_isolation(self, worker_id: str) -> None:
        """
        Worker with isolation and error handling.
        
        Prevents worker crashes from affecting the main application.
        
        Args:
            worker_id: Worker identifier
        """
        try:
            await self._worker(worker_id)
        except Exception as e:
            # Log error but don't crash the application
            self.logger.error(
                f"Worker {worker_id} crashed: {e}",
                exc_info=True
            )
            # Worker will be restarted by pool management
    
    async def _worker_safe(self, worker_id: str) -> None:
        """
        Safe wrapper for worker with isolation and error handling.
        
        Alias for _worker_with_isolation for backward compatibility.
        
        Args:
            worker_id: Worker identifier
        """
        await self._worker_with_isolation(worker_id)
    
    async def _worker(self, worker_id: str) -> None:
        """
        Worker coroutine that processes tasks.
        
        Args:
            worker_id: Worker identifier
        """
        self.logger.debug(f"Worker {worker_id} started")
        
        while self._running or self.task_queue or self.active_tasks:
            try:
                # Get task from queue
                if not self.task_queue:
                    await asyncio.sleep(0.1)
                    continue
                
                task = self.task_queue.popleft()
                
                # Acquire semaphore
                async with self.semaphore:
                    await self._execute_task(task)
                
            except asyncio.CancelledError:
                break
            except Exception as e:
                self.logger.error(f"Worker {worker_id} error: {e}")
                await asyncio.sleep(0.1)
        
        self.logger.debug(f"Worker {worker_id} stopped")
    
    async def _execute_task(self, task: Task) -> None:
        """
        Execute a single task.
        
        Args:
            task: Task instance
        """
        task.state = TaskState.RUNNING
        task.started_at = time.time()
        self.active_tasks[task.id] = task
        self.stats["active_count"] = len(self.active_tasks)
        
        try:
            # Execute task with timeout
            if task.timeout:
                result = await asyncio.wait_for(
                    task.func(*task.args, **task.kwargs),
                    timeout=task.timeout
                )
            else:
                result = await task.func(*task.args, **task.kwargs)
            
            task.result = result
            task.state = TaskState.COMPLETED
            self.stats["total_completed"] += 1
            
        except asyncio.TimeoutError:
            task.error = asyncio.TimeoutError(f"Task {task.id} timed out after {task.timeout}s")
            task.state = TaskState.FAILED
            self.stats["total_failed"] += 1
            self.logger.warning(f"Task {task.id} timed out")
            
        except Exception as e:
            task.error = e
            task.state = TaskState.FAILED
            self.stats["total_failed"] += 1
            self.logger.error(f"Task {task.id} failed: {e}")
        
        finally:
            task.completed_at = time.time()
            # Retry handling
            if task.state == TaskState.FAILED and task.retry_count < task.max_retries:
                task.retry_count += 1
                task.state = TaskState.PENDING
                backoff = min(2 ** task.retry_count, 10)
                self.logger.warning(f"Retrying task {task.id} (attempt {task.retry_count}) after {backoff}s")
                await asyncio.sleep(backoff)
                self.task_queue.append(task)
            else:
                self.completed_tasks[task.id] = task
                self._completed_order.append(task.id)
                self._evict_old_completed_tasks()
            del self.active_tasks[task.id]
            self.stats["active_count"] = len(self.active_tasks)

    def _evict_old_completed_tasks(self) -> None:
        """Bound completed_tasks to max_completed_retention entries,
        evicting the oldest first (by completion order)."""
        while len(self.completed_tasks) > self.max_completed_retention:
            oldest_id = self._completed_order.popleft()
            # The same task.id could theoretically appear twice in
            # _completed_order if a retried task's id were reused, but Task
            # ids are unique per submission, so this pop is safe as a plain
            # discard — popping a ordering entry for a task already removed
            # (e.g. duplicate id edge case) is a no-op via dict.pop's default.
            self.completed_tasks.pop(oldest_id, None)
    
    def get_stats(self) -> Dict[str, Any]:
        """
        Get worker pool statistics.
        
        Returns:
            Statistics dictionary
        """
        return {
            **self.stats,
            "queue_size": len(self.task_queue),
            "active_tasks": len(self.active_tasks),
            "max_workers": self.max_workers,
            "max_concurrent": self.max_concurrent,
            "running": self._running
        }
    
    def cancel_task(self, task_id: str) -> bool:
        """
        Cancel a task.
        
        Args:
            task_id: Task ID
            
        Returns:
            True if cancelled, False if not found
        """
        # Check queue
        for task in self.task_queue:
            if task.id == task_id:
                self.task_queue.remove(task)
                task.state = TaskState.CANCELLED
                self.stats["total_cancelled"] += 1
                return True
        
        # Check active tasks (can't cancel running tasks)
        if task_id in self.active_tasks:
            self.logger.warning(f"Cannot cancel running task {task_id}")
            return False
        
        return False

