"""
Job Queue - Async task queue

Manages async job queue with priority ordering, retry logic,
and job tracking.
"""

import asyncio
from typing import Optional, Dict, Any, Callable, Awaitable, Union
from dataclasses import dataclass
from enum import Enum
import time

from siorf.utils.logger import Logger
from .models import ScanJob


class JobStatus(Enum):
    """Job status in queue"""
    QUEUED = "queued"
    PROCESSING = "processing"
    COMPLETED = "completed"
    FAILED = "failed"
    RETRYING = "retrying"


@dataclass
class QueueJob:
    """Represents a job in the queue"""
    job: ScanJob
    status: JobStatus
    priority: int
    retry_count: int = 0
    max_retries: int = 3
    enqueued_at: float = 0
    started_at: Optional[float] = None
    completed_at: Optional[float] = None


class JobQueue:
    """
    Async job queue for SIORF scan jobs.
    
    Provides priority-based job ordering, automatic retry logic,
    and comprehensive job tracking.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None, storage: Optional[Any] = None):
        """
        Initialize job queue.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        self.storage = storage
        
        # Async queue
        self.queue: asyncio.Queue = asyncio.Queue()
        
        # Job tracking
        self.jobs: Dict[str, QueueJob] = {}
        self.processing_jobs: Dict[str, QueueJob] = {}
        
        # Configuration
        self.max_retries = self.config.get("max_retries", "adaptive")
        self.retry_delay = self.config.get("retry_delay", "adaptive")
        self.concurrency = self.config.get("concurrency", "auto")
        self._processor: Optional[Callable[[ScanJob], Union[Awaitable[None], None]]] = self.config.get("processor")
        
        # Worker tasks
        self.workers: list = []
        self.running = False
    
    async def enqueue(
        self,
        job: ScanJob,
        priority: int = 5
    ) -> None:
        """
        Enqueue a job.
        
        Args:
            job: ScanJob instance
            priority: Job priority (lower = higher priority)
        """
        queue_job = QueueJob(
            job=job,
            status=JobStatus.QUEUED,
            priority=priority,
            max_retries=self._get_max_retries(),
            enqueued_at=time.time()
        )
        
        self.jobs[job.job_id] = queue_job
        if not self._processor:
            # Tracking only: the orchestrator runs the scan. A worker here
            # would record "completed" for a scan that never ran.
            await self._record_event(job.job_id, "queued", f"Job queued with priority {priority}")
            return
        await self.queue.put((priority, queue_job))
        
        self.logger.info(f"Enqueued job {job.job_id} with priority {priority}")
        await self._record_event(job.job_id, "queued", f"Job queued with priority {priority}")
        
        # Start workers if not running
        if not self.running:
            await self.start_workers()
    
    async def dequeue(self) -> Optional[QueueJob]:
        """
        Dequeue a job.
        
        Returns:
            QueueJob instance or None if queue is empty
        """
        try:
            priority, queue_job = await asyncio.wait_for(
                self.queue.get(),
                timeout=1.0
            )
            return queue_job
        except asyncio.TimeoutError:
            return None
    
    async def start_workers(self) -> None:
        """Start worker tasks to process jobs."""
        if self.running:
            return
        
        self.running = True
        worker_count = self._get_worker_count()
        
        for i in range(worker_count):
            worker = asyncio.create_task(self._worker(f"worker-{i}"))
            self.workers.append(worker)
        
        self.logger.info(f"Started {worker_count} job queue workers")
    
    async def _worker(self, worker_id: str) -> None:
        """
        Worker task to process jobs.
        
        Args:
            worker_id: Worker identifier
        """
        self.logger.debug(f"Worker {worker_id} started")
        
        while self.running:
            queue_job = await self.dequeue()
            
            if not queue_job:
                continue
            
            job_id = queue_job.job.job_id
            self.processing_jobs[job_id] = queue_job
            queue_job.status = JobStatus.PROCESSING
            queue_job.started_at = time.time()
            await self._record_event(job_id, "processing", f"Job picked by {worker_id}")
            
            try:
                # Process job (actual processing happens in orchestrator)
                await self._process_job(queue_job)
                
                queue_job.status = JobStatus.COMPLETED
                queue_job.completed_at = time.time()
                self.logger.info(f"Job {job_id} completed")
                await self._record_event(job_id, "completed", "Job completed")
                
            except Exception as e:
                self.logger.error(f"Job {job_id} failed: {e}")
                
                # Retry logic
                if queue_job.retry_count < queue_job.max_retries:
                    queue_job.retry_count += 1
                    queue_job.status = JobStatus.RETRYING
                    
                    # Calculate retry delay (adaptive)
                    delay = self._get_retry_delay(queue_job.retry_count)
                    await self._record_event(job_id, "retrying", f"Retry {queue_job.retry_count} after {delay}s")
                    await asyncio.sleep(delay)
                    
                    # Re-enqueue
                    await self.enqueue(queue_job.job, queue_job.priority)
                    self.logger.info(f"Retrying job {job_id} (attempt {queue_job.retry_count})")
                else:
                    queue_job.status = JobStatus.FAILED
                    self.logger.error(f"Job {job_id} failed after {queue_job.max_retries} retries")
                    await self._record_event(job_id, "failed", f"Job failed after {queue_job.max_retries} retries")
            
            finally:
                self.processing_jobs.pop(job_id, None)
                self.queue.task_done()
    
    async def _process_job(self, queue_job: QueueJob) -> None:
        """
        Process a job.
        
        Note: Actual job processing is handled by the orchestrator.
        This method is called if a custom processor is configured.
        
        Args:
            queue_job: QueueJob instance
        """
        if not self._processor:
            # No processor configured - this is normal if jobs are processed elsewhere
            # Only log at debug level to reduce noise
            self.logger.debug("No job processor configured; job will be processed by orchestrator")
            return
        result = self._processor(queue_job.job)
        try:
            import inspect
            if inspect.isawaitable(result):
                await result
        except Exception as e:
            self.logger.error(f"Job processor failed: {e}")
            raise

    def set_processor(self, processor: Callable[[ScanJob], Union[Awaitable[None], None]]) -> None:
        """
        Set the job processor callback.
        """
        self._processor = processor
    
    def _get_max_retries(self) -> int:
        """
        Get maximum retry count (adaptive).
        
        Returns:
            Maximum retry count
        """
        if self.max_retries == "adaptive":
            return 3  # Adaptive default
        elif isinstance(self.max_retries, int):
            return self.max_retries
        else:
            return 3
    
    def _get_retry_delay(self, retry_count: int) -> float:
        """
        Get retry delay (adaptive exponential backoff).
        
        Args:
            retry_count: Current retry attempt
            
        Returns:
            Delay in seconds (adaptive)
        """
        if self.retry_delay == "adaptive":
            # Exponential backoff: 1s, 2s, 4s, ...
            return min(2 ** (retry_count - 1), 60)  # Cap at 60 seconds
        elif isinstance(self.retry_delay, (int, float)):
            return float(self.retry_delay)
        else:
            return 1.0
    
    def _get_worker_count(self) -> int:
        """
        Get worker count (adaptive).
        
        Returns:
            Number of workers
        """
        if self.concurrency == "auto":
            # Auto-detect based on CPU (simplified)
            import os
            cpu_count = os.cpu_count() or 4
            return min(cpu_count, 8)  # Cap at 8 workers
        elif isinstance(self.concurrency, int):
            return self.concurrency
        else:
            return 4  # Default
    
    def get_job_status(self, job_id: str) -> Optional[JobStatus]:
        """
        Get job status.
        
        Args:
            job_id: Job identifier
            
        Returns:
            JobStatus or None if not found
        """
        if job_id in self.jobs:
            return self.jobs[job_id].status
        return None
    
    async def shutdown(self) -> None:
        """Gracefully shutdown job queue."""
        self.logger.info("Shutting down job queue")
        self.running = False
        
        # Wait for workers to finish
        if self.workers:
            await asyncio.gather(*self.workers, return_exceptions=True)
        
        # Clear queue
        while not self.queue.empty():
            try:
                self.queue.get_nowait()
            except asyncio.QueueEmpty:
                break

    async def _record_event(self, job_id: str, level: str, message: str) -> None:
        if not self.storage:
            return
        try:
            await self.storage.add_event(job_id, level, message)
        except Exception:
            self.logger.debug(f"Failed to persist event for job {job_id}")

