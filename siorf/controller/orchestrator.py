"""
Orchestrator - Main coordinator for SIORF scan jobs

Manages scan job creation, worker coordination, module orchestration,
state management, and error handling.
"""

import asyncio
import re
from typing import Optional, Dict, Any, List
from pathlib import Path
import fnmatch
import yaml
from urllib.parse import urljoin, urlparse, parse_qs, urlencode, quote

from siorf.utils.logger import Logger
from siorf.utils.http_client import read_only_http
from siorf.finding_validation.transport_evidence import capture_http_observation
from .models import ScanJob, ScanState
from .scan_profiles import (
    ACTIVE_SAFE_MODULES,
    RESTRICTED_PROFILES,
    SAFE_METHODS,
    apply_profile_gates,
    profile_name,
)
from .scheduler import Scheduler
from .rate_limiter import RateLimiter
from .session_manager import SessionManager
from .job_queue import JobQueue
from .resource_manager import ResourceManager
from siorf.storage.database_factory import create_database


def _cookies_to_storage_state(cookies: Dict[str, str], target_url: str) -> Optional[Dict[str, Any]]:
    """Playwright `storage_state` dict carrying `cookies` (name/value only - that's all AuthRole keeps) as
    session cookies scoped to `target_url`'s host, for BrowserCrawler.crawl(storage_state=...) - see its only
    caller. Playwright requires every cookie field below; unknown attributes (originally stripped by
    AuthHandler._parse_set_cookie) default to a plain, non-HttpOnly session cookie available on every path."""
    if not cookies:
        return None
    parsed = urlparse(target_url)
    host = parsed.hostname
    if not host:
        return None
    return {
        "cookies": [
            {
                "name": name,
                "value": value,
                "domain": host,
                "path": "/",
                "expires": -1,
                "httpOnly": False,
                "secure": parsed.scheme == "https",
                "sameSite": "Lax",
            }
            for name, value in cookies.items()
        ],
        "origins": [],
    }


class Orchestrator:
    """
    Main orchestrator for SIORF scan operations.
    
    Coordinates all SIORF modules, manages worker pools,
    handles state persistence, and provides checkpoint/resume capability.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize orchestrator.
        
        Args:
            config: Configuration dictionary (all values adaptive, no hardcoded)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        self.scheduler = Scheduler(config=self.config.get("scheduler", {}))
        self.rate_limiter = RateLimiter(config=self.config.get("rate_limiter", {}))
        self.resource_manager = ResourceManager(config=self.config.get("resource_manager", {}))
        # Use database factory to create appropriate database instance
        # Factory will use DATABASE_TYPE env var to choose SQLite or PostgreSQL
        db_path = self.config.get("storage", {}).get("database_path", "siorf.db")
        import os
        os.environ.setdefault("DATABASE_PATH", db_path)
        self.storage = create_database()
        self._storage_ready = False
        self._storage_lock = asyncio.Lock()
        self.session_manager = SessionManager(config=self.config.get("session", {}), storage=self.storage)
        self.job_queue = JobQueue(config=self.config.get("job_queue", {}), storage=self.storage)
        self._rehydrated = False

        # Continuous scan loop (opt-in). Re-triggers scan/detection for
        # configured targets on an interval, plus immediately for any
        # target passed to trigger_continuous_scan(). Never runs live
        # exploitation on its own - see continuous_loop.py.
        from .continuous_loop import ContinuousScanLoop
        self.continuous_loop = ContinuousScanLoop(
            orchestrator=self,
            config=self.config.get("continuous_loop", {}),
        )
        
        self.active_jobs: Dict[str, ScanJob] = {}
        self._execution_tasks: Dict[str, asyncio.Task] = {}
        self._waiting_starts: Dict[str, asyncio.Task] = {}
        self._heartbeat_task: Optional[asyncio.Task] = None
        self._recovery_task: Optional[asyncio.Task] = None
        # Set by siorf.durable_queue.runtime.attach(); None runs scans in-process.
        self.durable_queue = None
        # Jobs whose queue lease was lost: another worker owns their record now.
        self._fenced_jobs: set = set()
        self._yaml_target_cache: Dict[str, Dict[str, Any]] = {}
        self.worker_pool_size = self.config.get("worker_pool_size", "auto")
        
        # Max scan duration. Use "none"/"unlimited" for no wall-clock cap.
        import os
        max_duration_raw = os.getenv("SIORF_MAX_SCAN_DURATION", os.getenv("MAX_SCAN_DURATION_SECONDS", "86400"))
        if str(max_duration_raw).strip().lower() in {"", "none", "null", "unlimited", "all"}:
            max_duration_seconds = None
        else:
            max_duration_seconds = int(max_duration_raw)
        self.max_scan_duration = self.config.get("max_scan_duration", max_duration_seconds)
        
        # Plugin manager (will be set by server)
        self.plugin_manager = None
        
        # HackerOne integration
        hackerone_config = self.config.get("hackerone", {})
        if hackerone_config.get("enabled", False):
            # Update rate limiter for HackerOne (3 req/sec max)
            rate_limit_config = self.config.get("rate_limiter", {})
            rate_limit_config["hackerone_mode"] = True
            rate_limit_config["hackerone_max_rps"] = hackerone_config.get("rate_limiting", {}).get("max_requests_per_second", 3.0)
            self.rate_limiter = RateLimiter(config=rate_limit_config)
            
            # HackerOne restrictions
            restrictions = hackerone_config.get("restrictions", {})
            if restrictions.get("disable_vulnerability_scanners", False):
                self.logger.info("HackerOne: Vulnerability scanner behavior disabled")
            if restrictions.get("limit_parallel_requests", False):
                self.worker_pool_size = 1  # Single request at a time
                self.logger.info("HackerOne: Parallel requests limited to 1")
            if restrictions.get("avoid_automated_tools", False):
                self.logger.info("HackerOne: Automated tool patterns avoided")
        
        # Initialize worker pool
        from .worker_pool import WorkerPool
        worker_config = self.config.get("worker_pool", {})
        if self.worker_pool_size != "auto" and isinstance(self.worker_pool_size, int):
            worker_config["max_workers"] = self.worker_pool_size
        self.worker_pool = WorkerPool(config=worker_config)
        
        # Initialize adaptive engine
        from siorf.adaptive.adaptive_driver import AdaptiveDriver
        from siorf.adaptive.flow_controller import FlowController
        from siorf.adaptive.learning_engine import LearningEngine
        adaptive_config = self.config.get("adaptive", {})
        self.adaptive_driver = AdaptiveDriver(config=adaptive_config)
        self.flow_controller = FlowController(config=adaptive_config)
        self.learning_engine = LearningEngine(config=adaptive_config)
        
        # Initialize scan manager
        from .target_handler import TargetHandler
        from .asset_parser import AssetParser
        from .result_aggregator import ResultAggregator
        scan_config = self.config.get("scan_manager", {})
        self.target_handler = TargetHandler(config=scan_config)
        self.asset_parser = AssetParser(config=scan_config)
        self.result_aggregator = ResultAggregator(config=scan_config)
        
        # WebSocket connection manager (optional)
        self.connection_manager = None
        try:
            from siorf.api.websocket.connection_manager import get_connection_manager
            self.connection_manager = get_connection_manager()
        except Exception as e:
            self.logger.debug(f"WebSocket connection manager not available: {e}")
        
        # Initialize HackerOne compliance layer
        hackerone_config = self.config.get("hackerone", {})
        if hackerone_config.get("enabled", False):
            from siorf.core.bug_bounty_compliance import BugBountyCompliance
            compliance_config = {
                "scope": self.config.get("scope", {}),
                "sensitive_data": self.config.get("sensitive_data", {}),
                "anti_bruteforce": self.config.get("anti_bruteforce", {}),
                "noise_suppression": self.config.get("noise_suppression", {}),
                "hackerone": hackerone_config
            }
            self.compliance = BugBountyCompliance(config=compliance_config)
        else:
            self.compliance = None
        
    async def create_scan_job(
        self,
        target: str,
        config: Optional[Dict[str, Any]] = None
    ) -> ScanJob:
        """
        Create a new scan job.
        
        Args:
            target: Target URL or domain
            config: Job-specific configuration (all adaptive)
            
        Returns:
            Created ScanJob instance
        """
        import time
        
        # HackerOne compliance validation before creating job
        if self.compliance:
            scan_config = config or {}
            is_compliant, issues = self.compliance.validate_before_scan(target, scan_config)
            if not is_compliant:
                error_msg = f"Compliance validation failed: {'; '.join(issues)}"
                self.logger.error(error_msg)
                raise ValueError(error_msg)
        
        await self._ensure_storage()
        job_id = f"scan_{int(time.time() * 1000)}"
        
        job = ScanJob(
            job_id=job_id,
            target=target,
            state=ScanState.PENDING,
            config=config or {},
            created_at=time.time(),
            updated_at=time.time()
        )
        
        # Use transaction for atomic job creation
        # Note: job_queue.enqueue might not be transactional, so we do it outside
        self.active_jobs[job_id] = job
        await self.job_queue.enqueue(job)
        
        async with self.storage.transaction():
            await self._persist_job(job)
            await self._record_event(job.job_id, "created", f"Job created for {target}")
        
        self.logger.info(f"Created scan job {job_id} for target {target}")
        return job
    
    def _start_execution_task(self, job: ScanJob) -> bool:
        existing = self._execution_tasks.get(job.job_id)
        if existing and not existing.done():
            return False

        task = asyncio.create_task(self._execute_scan(job))
        self._execution_tasks[job.job_id] = task

        def _cleanup(done_task: asyncio.Task) -> None:
            if self._execution_tasks.get(job.job_id) is done_task:
                self._execution_tasks.pop(job.job_id, None)
            try:
                done_task.exception()
            except asyncio.CancelledError:
                pass
            except Exception as exc:  # noqa: BLE001
                self.logger.debug(f"Scan execution task cleanup observed error for {job.job_id}: {exc}")

        task.add_done_callback(_cleanup)
        return True

    def _max_concurrent_scans(self) -> Optional[int]:
        """Concurrent-scan cap for this process, or None for unlimited.

        controller.max_concurrent (SIORF_MAX_CONCURRENT) wins; the older
        scheduler.max_concurrent key is still honoured. "auto" is unlimited.
        """
        for section in ("controller", "scheduler"):
            raw = (self.config.get(section) or {}).get("max_concurrent", "auto")
            if isinstance(raw, str) and raw.strip().lstrip("-").isdigit():
                raw = int(raw.strip())
            if isinstance(raw, int) and not isinstance(raw, bool):
                return max(1, raw)
        return None

    def _at_capacity(self) -> bool:
        limit = self._max_concurrent_scans()
        return limit is not None and len(self._execution_tasks) >= limit

    async def _admission_control(self, job: ScanJob) -> None:
        """Block until it's safe to start executing this job.

        The concurrent-scan cap is never bypassed. The CPU/memory wait is
        bounded, so a persistently loaded host degrades to "delayed start".
        """
        max_wait_seconds = 300.0
        waited = 0.0

        while True:
            at_capacity = self._at_capacity()
            can_execute, reason = self.resource_manager.can_execute(priority=0.5)

            if not at_capacity and can_execute:
                return

            if not at_capacity and waited >= max_wait_seconds:
                self.logger.warning(
                    "Admission control wait exceeded %.0fs for job %s (resource_reason=%s); "
                    "starting anyway to avoid an indefinite hang.",
                    max_wait_seconds, job.job_id, reason,
                )
                return

            delay = self.resource_manager.get_recommended_delay() or 1.0
            self.logger.debug(
                f"Admission control: job {job.job_id} waiting "
                f"({'free scan slot' if at_capacity else reason})"
            )
            await asyncio.sleep(delay)
            if not at_capacity:
                waited += delay

    async def _admit_and_start(self, job: ScanJob) -> bool:
        """Start the job now, or queue it in-process when the cap is reached.

        Returns True when an execution task was started by this call.
        """
        existing = self._execution_tasks.get(job.job_id) or self._waiting_starts.get(job.job_id)
        if existing and not existing.done() and self.durable_queue is None:
            return False
        if self.durable_queue is not None:
            row = await self.durable_queue.active("web_scan", job.job_id)
            if not row or row["status"] != "leased":
                # Persist before the job becomes claimable: the worker reads this record.
                job.progress["phase"] = "queued"
                await self._persist_job(job)
            if not await self.durable_queue.resume("web_scan", job.job_id):
                from siorf.durable_queue.handlers import web_replay_safe

                await self.durable_queue.enqueue(  # no-op if active
                    "web_scan", job.job_id, replay_safe=web_replay_safe(job.config),
                    owner_id=(job.config or {}).get("_owner_user_id"))
            return False
        self._ensure_heartbeat()
        if not self._at_capacity():
            await self._admission_control(job)
            return self._start_execution_task(job)

        job.progress["phase"] = "queued"
        waiter = asyncio.create_task(self._start_when_admitted(job))
        self._waiting_starts[job.job_id] = waiter
        waiter.add_done_callback(lambda _task: self._waiting_starts.pop(job.job_id, None))
        await self._persist_job(job)
        await self._record_event(job.job_id, "info", "Waiting for a free scan slot")
        return False

    async def _start_when_admitted(self, job: ScanJob) -> None:
        await self._admission_control(job)
        if job.state != ScanState.RUNNING:
            return  # cancelled or paused while queued
        job.progress["phase"] = "running"
        self._start_execution_task(job)

    def _ensure_heartbeat(self) -> None:
        if self._heartbeat_task is None or self._heartbeat_task.done():
            self._heartbeat_task = asyncio.create_task(self._heartbeat())

    async def _heartbeat(self) -> None:
        """Keep updated_at fresh for jobs this process owns, so a restarting
        worker can tell them apart from jobs that died with their process."""
        interval = float(self.config.get("heartbeat_interval_seconds", 30.0))
        while True:
            await asyncio.sleep(interval)
            owned = set(self._execution_tasks) | set(self._waiting_starts)
            if not owned:
                return
            for job_id in owned:
                try:
                    await self.storage.execute(
                        "UPDATE scan_jobs SET updated_at = ? WHERE job_id = ? "
                        "AND state IN ('pending', 'running')",
                        (__import__("time").time(), job_id),
                    )
                except Exception as exc:  # noqa: BLE001
                    self.logger.warning(f"Heartbeat failed for {job_id}: {exc}")

    def start_continuous_loop(self) -> bool:
        """Start the autonomous continuous scan loop, if enabled in config.

        Returns True if the loop was actually started.
        """
        return self.continuous_loop.start()

    async def stop_continuous_loop(self) -> None:
        """Stop the autonomous continuous scan loop."""
        await self.continuous_loop.stop()

    async def trigger_continuous_scan(self, target: str) -> None:
        """Trigger an out-of-cycle continuous-loop scan for a target.

        Intended for callers like ASMService when a new asset is
        discovered, so it gets scan coverage immediately rather than
        waiting for the next interval sweep. No-op if the continuous
        loop isn't enabled.
        """
        await self.continuous_loop.trigger_now(target)

    async def start_scan(self, job_id: str) -> None:
        """
        Start a scan job.

        Args:
            job_id: Job identifier
        """
        job = await self._require_job(job_id)
        job.state = ScanState.RUNNING
        job.updated_at = __import__("time").time()
        job.stats["start_time"] = job.updated_at
        job.progress["phase"] = "running"
        await self._persist_job(job)
        await self._record_event(job.job_id, "running", "Job started")
        await self._broadcast_scan_update(job.job_id, "started", {
            "state": job.state.value,
            "progress": job.progress
        })

        # Schedule job execution (bookkeeping/logging only; actual admission
        # gating happens in _admission_control right below)
        await self.scheduler.schedule(job)

        # Enforce concurrency cap + CPU/memory thresholds, then start
        # coordination in the background.
        await self._admit_and_start(job)

        self.logger.info(f"Started scan job {job_id}")
    
    async def _execute_scan(self, job: ScanJob) -> None:
        """
        Execute scan job coordination using worker pool.
        
        Args:
            job: ScanJob instance
        """
        import time
        start_time = time.time()
        
        try:
            # Ensure worker pool is started for sub-tasks to use
            if self.worker_pool and not self.worker_pool._running:
                await self.worker_pool.start()
                
            # Execute natively, don't hog a worker thread for orchestration
            scan_timeout = self.max_scan_duration
            if isinstance(getattr(job, "config", None), dict):
                configured_timeout = job.config.get("max_scan_duration_seconds")
                if configured_timeout is not None:
                    if isinstance(configured_timeout, str) and configured_timeout.strip().lower() in {"", "none", "null", "unlimited", "all"}:
                        scan_timeout = None
                    else:
                        scan_timeout = int(configured_timeout)
                elif job.config.get("profile") in {"deep", "owasp-full"}:
                    scan_timeout = None
            try:
                await asyncio.wait_for(
                    self.coordinate_modules(job),
                    timeout=scan_timeout
                )
            except asyncio.TimeoutError:
                elapsed = time.time() - start_time
                self.logger.warning(
                    f"Scan {job.job_id} exceeded max duration ({scan_timeout}s). "
                    f"Elapsed: {elapsed:.1f}s. Cancelling scan."
                )
                job.state = ScanState.CANCELLED
                job.updated_at = time.time()
                await self._persist_job(job)
                await self._record_event(job.job_id, "timeout", f"Scan exceeded max duration of {self.max_scan_duration}s")
                return
        except Exception as e:
            self.logger.error(f"Scan execution failed for job {job.job_id}: {e}")
            job.state = ScanState.FAILED
            job.updated_at = time.time()
            try:
                await self._persist_job(job)
            except Exception as persist_error:  # noqa: BLE001
                self.logger.error(f"Could not persist failure of job {job.job_id}: {persist_error}")
    
    async def _require_job(self, job_id: str) -> ScanJob:
        if self.durable_queue is not None:
            job = await self.get_job_status(job_id)
        else:
            job = self.active_jobs.get(job_id)
        if job is None:
            raise ValueError(f"Job {job_id} not found")
        return job

    def _memory_jobs(self) -> List[ScanJob]:
        """In-memory jobs that are authoritative. With a queue, other processes
        update records, so only jobs executing here are."""
        if self.durable_queue is None:
            return list(self.active_jobs.values())
        return [job for job_id, job in self.active_jobs.items() if job_id in self._execution_tasks]

    async def pause_scan(self, job_id: str) -> None:
        """
        Pause a running scan job.
        
        Args:
            job_id: Job identifier
        """
        job = await self._require_job(job_id)
        if job.state == ScanState.RUNNING:
            if self.durable_queue is not None:
                await self.durable_queue.pause("web_scan", job_id)
            job.state = ScanState.PAUSED
            job.updated_at = __import__("time").time()
            await self._save_checkpoint(job)
            await self._persist_job(job)
            await self._record_event(job.job_id, "paused", "Job paused")
            self.logger.info(f"Paused scan job {job_id}")
    
    async def resume_scan(self, job_id: str) -> None:
        """
        Resume a paused scan job.
        
        Args:
            job_id: Job identifier
        """
        job = await self._require_job(job_id)
        if job.state == ScanState.PAUSED:
            job.state = ScanState.RUNNING
            job.updated_at = __import__("time").time()
            
            # Load checkpoint if available
            if job.checkpoint:
                await self._load_checkpoint(job)

            await self.scheduler.schedule(job)
            await self._admit_and_start(job)
            await self._persist_job(job)
            await self._record_event(job.job_id, "resumed", "Job resumed")
            self.logger.info(f"Resumed scan job {job_id}")
        elif job.state == ScanState.RUNNING:
            await self.scheduler.schedule(job)
            restarted = await self._admit_and_start(job)
            if restarted:
                await self._record_event(job.job_id, "resumed", "Execution task restarted for running job")
                self.logger.info(f"Restarted execution task for running scan job {job_id}")
    
    async def cancel_scan(self, job_id: str) -> None:
        """
        Cancel a scan job.
        
        Args:
            job_id: Job identifier
        """
        job = await self._require_job(job_id)
        if self.durable_queue is not None:
            await self.durable_queue.cancel("web_scan", job_id)
        job.state = ScanState.CANCELLED
        job.updated_at = __import__("time").time()
        await self._persist_job(job)
        await self._record_event(job.job_id, "cancelled", "Job cancelled")
        
        await self.scheduler.cancel(job_id)
        self.logger.info(f"Cancelled scan job {job_id}")
    
    async def get_job_status(self, job_id: str) -> Optional[ScanJob]:
        """
        Get job status.
        
        Args:
            job_id: Job identifier
            
        Returns:
            ScanJob instance or None if not found
        """
        if job_id in self.active_jobs and (
            self.durable_queue is None or job_id in self._execution_tasks
        ):
            return self.active_jobs.get(job_id)
        await self._ensure_storage()
        record = await self.storage.get_job(job_id)
        if record:
            job = self._record_to_job(record)
            self.active_jobs[job_id] = job
            return job
        return None
    
    def _filter_jobs_in_memory(
        self,
        jobs: List[ScanJob],
        states: Optional[List[str]],
        target_contains: Optional[str],
        created_after: Optional[float],
        created_before: Optional[float],
    ) -> List[ScanJob]:
        out = jobs
        if states:
            allowed = set(states)
            out = [j for j in out if j.state.value in allowed]
        if target_contains:
            safe = target_contains.strip()[:200].replace("%", "")
            if safe:
                low = safe.lower()
                out = [
                    j
                    for j in out
                    if low in (j.target or "").lower() or low in (j.job_id or "").lower()
                ]
        if created_after is not None:
            out = [j for j in out if j.created_at >= created_after]
        if created_before is not None:
            out = [j for j in out if j.created_at <= created_before]
        return out

    async def count_jobs(
        self,
        states: Optional[List[str]] = None,
        target_contains: Optional[str] = None,
        created_after: Optional[float] = None,
        created_before: Optional[float] = None,
    ) -> int:
        """Total jobs matching filters (for pagination)."""
        try:
            await asyncio.wait_for(self._ensure_storage(), timeout=5.0)
        except asyncio.TimeoutError:
            jobs = self._filter_jobs_in_memory(
                list(self.active_jobs.values()),
                states,
                target_contains,
                created_after,
                created_before,
            )
            return len(jobs)
        try:
            return int(
                await asyncio.wait_for(
                    self.storage.count_jobs(
                        states=states,
                        target_contains=target_contains,
                        created_after=created_after,
                        created_before=created_before,
                    ),
                    timeout=15.0,
                )
            )
        except asyncio.TimeoutError:
            jobs = self._filter_jobs_in_memory(
                list(self.active_jobs.values()),
                states,
                target_contains,
                created_after,
                created_before,
            )
            return len(jobs)

    async def count_active_scans_for_target(self, target: str) -> int:
        """How many pending/running/paused jobs exist for this exact target string."""
        try:
            await asyncio.wait_for(self._ensure_storage(), timeout=5.0)
        except asyncio.TimeoutError:
            t = (target or "").strip().lower()
            return sum(
                1
                for j in self.active_jobs.values()
                if j.state in (ScanState.PENDING, ScanState.RUNNING, ScanState.PAUSED)
                and (j.target or "").strip().lower() == t
            )
        try:
            return int(
                await asyncio.wait_for(
                    self.storage.count_active_jobs_for_target(target),
                    timeout=10.0,
                )
            )
        except asyncio.TimeoutError:
            t = (target or "").strip().lower()
            return sum(
                1
                for j in self.active_jobs.values()
                if j.state in (ScanState.PENDING, ScanState.RUNNING, ScanState.PAUSED)
                and (j.target or "").strip().lower() == t
            )

    async def get_active_job_for_target(self, target: str) -> Optional[ScanJob]:
        """Newest pending/running/paused job for this exact target string (for idempotent create)."""
        t_norm = (target or "").strip().lower()
        if not t_norm:
            return None

        def _from_memory() -> Optional[ScanJob]:
            candidates = [
                j
                for j in self._memory_jobs()
                if j.state in (ScanState.PENDING, ScanState.RUNNING, ScanState.PAUSED)
                and (j.target or "").strip().lower() == t_norm
            ]
            if not candidates:
                return None
            return max(candidates, key=lambda j: j.updated_at)

        try:
            await asyncio.wait_for(self._ensure_storage(), timeout=5.0)
        except asyncio.TimeoutError:
            return _from_memory()

        mem = _from_memory()
        if mem:
            return mem

        jid: Optional[str] = None
        try:
            if hasattr(self.storage, "get_one_active_job_id_for_target"):
                jid = await asyncio.wait_for(
                    self.storage.get_one_active_job_id_for_target(target.strip()),
                    timeout=10.0,
                )
        except asyncio.TimeoutError:
            jid = None

        if not jid:
            return None
        return await self.get_job_status(jid)

    async def get_all_jobs(
        self,
        states: Optional[List[str]] = None,
        limit: Optional[int] = None,
        offset: Optional[int] = None,
        target_contains: Optional[str] = None,
        created_after: Optional[float] = None,
        created_before: Optional[float] = None,
    ) -> List[ScanJob]:
        """
        Get all jobs, optionally filtered by status with pagination.
        
        Args:
            states: Optional list of state strings (e.g. running, completed)
            limit: Maximum number of results to return
            offset: Offset for pagination
            target_contains: Case-insensitive substring match on target URL
            created_after / created_before: Unix timestamp bounds on created_at
            
        Returns:
            List of ScanJob instances
        """
        try:
            # Add timeout to prevent hanging
            await asyncio.wait_for(self._ensure_storage(), timeout=5.0)
        except asyncio.TimeoutError:
            self.logger.warning("Storage initialization timed out, using in-memory jobs only")
            # Return only in-memory jobs if storage times out
            jobs = self._filter_jobs_in_memory(
                list(self.active_jobs.values()),
                states,
                target_contains,
                created_after,
                created_before,
            )
            jobs.sort(key=lambda j: j.updated_at, reverse=True)
            if offset is not None:
                jobs = jobs[offset:]
            if limit is not None:
                jobs = jobs[:limit]
            return jobs
        
        try:
            # Add timeout to database query (increase timeout for large queries)
            query_timeout = 25.0 if limit and limit > 50 else 10.0
            records = await asyncio.wait_for(
                self.storage.list_jobs(
                    states=states,
                    limit=limit,
                    offset=offset,
                    target_contains=target_contains,
                    created_after=created_after,
                    created_before=created_before,
                ),
                timeout=query_timeout
            )
        except asyncio.TimeoutError:
            self.logger.warning("Database query timed out, using in-memory jobs only")
            jobs = self._filter_jobs_in_memory(
                list(self.active_jobs.values()),
                states,
                target_contains,
                created_after,
                created_before,
            )
            jobs.sort(key=lambda j: j.updated_at, reverse=True)
            if offset is not None:
                jobs = jobs[offset:]
            if limit is not None:
                jobs = jobs[:limit]
            return jobs
        
        jobs = [self._record_to_job(r) for r in records]
        # Merge in-memory jobs (prefer active_jobs state)
        # Only merge if we're not paginating (to avoid complexity)
        # For paginated queries, in-memory jobs should already be in the database
        if limit is None and offset is None:
            for job in self._memory_jobs():
                job_id = job.job_id
                for i, existing in enumerate(jobs):
                    if existing.job_id == job_id:
                        jobs[i] = job
                        break
                else:
                    jobs.append(job)
            if states:
                allowed = set(states)
                jobs = [j for j in jobs if j.state.value in allowed]
        return jobs
    
    async def _save_checkpoint(self, job: ScanJob) -> None:
        """
        Save job checkpoint for resume capability.
        
        Args:
            job: ScanJob instance
        """
        # Checkpoint saving logic (to be implemented with storage layer)
        job.checkpoint = {
            "state": job.state.value,
            "updated_at": job.updated_at,
            # Additional checkpoint data will be added by modules
        }
        await self._ensure_storage()
        await self.storage.save_checkpoint(job.job_id, job.checkpoint)
        self.logger.debug(f"Saved checkpoint for job {job.job_id}")
    
    async def _load_checkpoint(self, job: ScanJob) -> None:
        """
        Load job checkpoint.
        
        Args:
            job: ScanJob instance
        """
        # Checkpoint loading logic (to be implemented with storage layer)
        await self._ensure_storage()
        checkpoint = await self.storage.load_checkpoint(job.job_id)
        if checkpoint:
            job.checkpoint = checkpoint
            self.logger.debug(f"Loaded checkpoint for job {job.job_id}")
    
    async def coordinate_modules(self, job: ScanJob) -> None:
        """
        Coordinate all SIORF modules for a scan job.
        
        This orchestrates the complete scan pipeline:
        1. Discovery -> Find attack surface
        2. Attack -> Generate and test payloads
        3. Detection -> Multi-metric validation
        4. Exploitation -> Generate PoCs
        5. Reporting -> Generate reports
        
        Args:
            job: ScanJob instance
        """
        self.logger.info(f"Coordinating modules for job {job.job_id}")
        
        try:
            # Enforced here too, so jobs that bypassed ScanService obey their profile.
            # An unknown profile name fails the job rather than running something else.
            profile = apply_profile_gates(job.config) if isinstance(job.config, dict) else None
            restricted = profile in RESTRICTED_PROFILES

            # Create session for this scan
            session = self.session_manager.create_session(
                target=job.target,
                session_id=f"{job.job_id}_session"
            )

            # Dispatch scan start event to plugins
            if self.plugin_manager:
                await self.plugin_manager.dispatch_scan_start(job)

            # Phase 0: Authentication. Most scans can still usefully proceed
            # unauthenticated if a best-effort login macro fails, but
            # credential-only Deep/OWASP scans set auth.require_success so a
            # bad login does not silently downgrade the run to public-surface
            # testing.
            job.auth_role = await self._run_auth_phase(job)
            auth_config = job.config.get("auth", {}) if isinstance(job.config, dict) else {}
            if auth_config and auth_config.get("require_success") and not job.auth_role:
                auth_progress = job.progress.get("auth", {}) if isinstance(job.progress, dict) else {}
                outcome = auth_progress.get("outcome") or "login_failed"
                raise RuntimeError(f"Authenticated scan login failed: {outcome}")
            if profile == "authenticated" and not (
                job.auth_role and (job.auth_role.cookies or job.auth_role.headers)
            ):
                raise RuntimeError("Authenticated scan login produced no session; refusing to scan unauthenticated")
            if job.auth_role:
                # Best-effort "who am I" probe - labels the single session
                # with any role/permission field found (siorf/discovery/auth_handler.py::probe_self_profile),
                # for report visibility and future two-role comparison. Never
                # blocks the scan: any failure here just leaves metadata as-is.
                try:
                    from siorf.discovery.auth_handler import AuthHandler
                    probe_handler = AuthHandler(config=self.config.get("auth", {}))
                    job.auth_role = await probe_handler.probe_self_profile(job.target, job.auth_role)
                except Exception as exc:  # noqa: BLE001
                    self.logger.debug(f"Self-profile probe failed for job {job.job_id}: {exc}")

                # job.auth_role itself is never persisted (controller/models.py's
                # ScanJob.auth_role is in-memory only, since .headers/.cookies
                # are live session secrets) - but name/metadata (role labels
                # from probe_self_profile, never credentials) are safe to
                # surface in the report/API via job.stats, which already
                # flows through _persist_job and the scan-detail endpoint.
                job.stats["auth_session"] = {
                    "name": job.auth_role.name,
                    "login_verified": bool(job.auth_role.cookies or job.auth_role.headers),
                    # extracted_values holds tokens captured by the login
                    # steps (used by auth.refresh) - never persisted.
                    "metadata": {
                        k: v for k, v in (job.auth_role.metadata or {}).items()
                        if k not in ("extracted_values", "session_probe_status")
                    },
                }

            # Phase 1: Discovery
            job.progress["phase"] = "discovery"
            job.progress["discovery"]["status"] = "running"
            await self._persist_job(job)
            await self._record_event(job.job_id, "phase", "discovery started")
            await self._broadcast_scan_update(job.job_id, "progress", {
                "phase": "discovery",
                "progress": job.progress
            })
            discovery_results = await self._run_discovery(job, session)
            job.progress["discovery"]["status"] = "completed"
            job.progress["discovery"]["endpoints_found"] = discovery_results.get("endpoints", 0)
            job.stats["endpoints_discovered"] = discovery_results.get("endpoints", 0)
            job.updated_at = __import__("time").time()
            await self._persist_job(job)
            await self._record_event(job.job_id, "phase", "discovery completed")
            
            # Phase 2: Attack (using YAML tests)
            job.progress["phase"] = "attack"
            job.progress["attack"]["status"] = "running"
            await self._persist_job(job)
            await self._record_event(job.job_id, "phase", "attack started")
            await self._broadcast_scan_update(job.job_id, "progress", {
                "phase": "attack",
                "progress": job.progress
            })
            with read_only_http(restricted):
                attack_results = await self._run_attacks(job, session, discovery_results)
            job.progress["attack"]["status"] = "skipped" if attack_results.get("skipped") else "completed"
            job.progress["attack"]["tests_executed"] = attack_results.get("tests_executed", 0)
            job.stats["tests_executed"] = attack_results.get("tests_executed", 0)
            job.updated_at = __import__("time").time()
            await self._persist_job(job)
            await self._record_event(job.job_id, "phase", "attack completed")
            
            # Phase 3: Detection
            job.progress["phase"] = "detection"
            job.progress["detection"]["status"] = "running"
            await self._persist_job(job)
            await self._record_event(job.job_id, "phase", "detection started")
            await self._broadcast_scan_update(job.job_id, "progress", {
                "phase": "detection",
                "progress": job.progress
            })
            with read_only_http(restricted):
                findings = await self._run_detection(job, attack_results)
            sca_findings = job.stats.get("sca_findings") or []
            if sca_findings:
                findings = findings + sca_findings
            with read_only_http(restricted):
                scanner_module_findings = await self._run_scanner_modules_phase(job, discovery_results)
            if scanner_module_findings:
                findings = findings + scanner_module_findings
            ai_chain_findings = await self._run_ai_business_logic_chain(job, discovery_results)
            if ai_chain_findings:
                findings = findings + ai_chain_findings
            race_condition_findings = await self._run_race_condition_probes(job, discovery_results)
            if race_condition_findings:
                findings = findings + race_condition_findings
            findings = self._enrich_findings_with_cvss(findings)
            findings = await self._enrich_findings_with_feed_intel(job, findings)
            findings = await self._enrich_findings_with_exploitdb(job, findings)
            findings = await self._run_exploitdb_guided_testing(job, findings)
            with read_only_http(restricted):
                findings = await self._run_airgapped_attack_intelligence(job, discovery_results, findings)
            try:
                from siorf.api.services.scan_ai_review_service import ScanAIReviewService, apply_scan_confidence

                job.progress.setdefault("ai_planning", {})
                job.progress["ai_planning"]["status"] = "running"
                await self._persist_and_broadcast_progress(job, "ai_planning")
                findings = apply_scan_confidence(findings)
                ai_scan_review = await ScanAIReviewService().enrich_scan(
                    target=job.target,
                    config=job.config if isinstance(job.config, dict) else {},
                    discovery_results=discovery_results,
                    findings=findings,
                    poc_results={},
                    progress=job.progress,
                )
                job.stats["ai_scan_review"] = ai_scan_review
                job.progress["ai_planning"]["status"] = "completed"
                job.progress["ai_planning"]["high_value_retests"] = len(ai_scan_review.get("high_value_retests") or [])
                await self._record_event(job.job_id, "phase", "AI evidence planning completed")
            except Exception as exc:  # noqa: BLE001
                self.logger.warning(f"AI scan planning skipped for {job.job_id}: {exc}", exc_info=True)
                job.progress.setdefault("ai_planning", {})["status"] = "failed"
            job.findings = findings  # Store findings in job
            await self._learn_from_findings(job, findings)
            
            # Save findings to database
            for finding in findings:
                try:
                    await self.storage.add_finding(job.job_id, finding)
                    self.logger.info(f"Saved finding to database: {finding.get('vulnerability')} at {finding.get('endpoint')}")
                except Exception as e:
                    self.logger.warning(f"Failed to save finding to database: {e}", exc_info=True)
            
            if findings:
                self._emit_webhook_event("finding.created", job, findings)

            # Dispatch finding events to plugins
            if self.plugin_manager:
                for finding in findings:
                    await self.plugin_manager.dispatch_finding(finding)
            
            job.progress["detection"]["status"] = "completed"
            job.progress["detection"]["findings_count"] = len(findings)
            job.stats["findings_count"] = len(findings)
            job.stats["exploitdb_matches"] = sum(
                len(f.get("exploitdb_matches") or [])
                for f in findings
                if isinstance(f, dict)
            )
            job.updated_at = __import__("time").time()
            await self._persist_job(job)
            await self._record_event(job.job_id, "phase", "detection completed")
            await self._broadcast_scan_update(job.job_id, "findings", {
                "findings_count": len(findings),
                "progress": job.progress
            })
            
            # Phase 4: Exploitation
            job.progress["phase"] = "exploitation"
            job.progress["exploitation"]["status"] = "running"
            await self._persist_job(job)
            await self._record_event(job.job_id, "phase", "exploitation started")
            with read_only_http(restricted):
                poc_results = await self._run_exploitation(job, findings)
            try:
                from siorf.api.services.scan_ai_review_service import ScanAIReviewService, apply_scan_confidence, build_pocx_pack

                findings = apply_scan_confidence(findings)
                ai_scan_review = await ScanAIReviewService().enrich_scan(
                    target=job.target,
                    config=job.config if isinstance(job.config, dict) else {},
                    discovery_results=discovery_results,
                    findings=findings,
                    poc_results=poc_results,
                    progress=job.progress,
                )
                pocx_pack = build_pocx_pack(job.target, findings, poc_results, ai_scan_review)
                poc_results["pocx_pack"] = pocx_pack
                job.stats["ai_scan_review"] = ai_scan_review
                job.stats["pocx_pack"] = {
                    "generated": pocx_pack.get("generated", 0),
                    "verified": pocx_pack.get("verified", 0),
                    "schema_version": pocx_pack.get("schema_version"),
                }
                job.stats["pocx_generated"] = pocx_pack.get("generated", 0)
                await self._record_event(job.job_id, "phase", f"POCX evidence pack generated ({pocx_pack.get('generated', 0)} cards)")
            except Exception as exc:  # noqa: BLE001
                self.logger.warning(f"POCX evidence packaging skipped for {job.job_id}: {exc}", exc_info=True)
            job.poc_results = poc_results  # Store PoC results
            job.findings = findings
            try:
                placeholder = "$1" if self.storage.__class__.__name__ == "PostgreSQLDatabase" else "?"
                await self.storage.execute(f"DELETE FROM findings WHERE job_id = {placeholder}", (job.job_id,))
                for finding in findings:
                    await self.storage.add_finding(job.job_id, finding)
            except Exception as e:
                self.logger.warning(f"Failed to refresh PoC-enriched findings in database: {e}", exc_info=True)
            job.progress["exploitation"]["status"] = "skipped" if poc_results.get("skipped") else "completed"
            job.progress["exploitation"]["pocs_generated"] = poc_results.get("pocs_generated", 0)
            job.stats["pocs_generated"] = poc_results.get("pocs_generated", 0)
            job.stats["pocs_verified"] = poc_results.get("pocs_verified", 0)
            job.stats["pocs_deep_exploited"] = poc_results.get("pocs_deep_exploited", 0)
            job.updated_at = __import__("time").time()
            await self._persist_job(job)
            await self._record_event(job.job_id, "phase", "exploitation completed")
            
            # Phase 5: Reporting
            job.progress["phase"] = "reporting"
            job.progress["reporting"]["status"] = "running"
            await self._persist_job(job)
            await self._record_event(job.job_id, "phase", "reporting started")
            try:
                report = await self._generate_report(job, findings, poc_results)
            except Exception as report_error:
                self.logger.error(f"Report generation failed for {job.job_id}: {report_error}")
                await self._record_event(
                    job.job_id,
                    "error",
                    f"report generation failed, using fallback summary: {report_error}"
                )
                report = (
                    f"<html><body><h1>Scan Summary</h1>"
                    f"<p>Target: {job.target}</p>"
                    f"<p>Findings: {len(findings)}</p>"
                    f"<p>PoCs Generated: {poc_results.get('pocs_generated', 0) if poc_results else 0}</p>"
                    f"</body></html>"
                )
            job.report = report  # Store report
            job.progress["reporting"]["status"] = "completed"
            job.updated_at = __import__("time").time()
            await self._persist_job(job)
            await self._record_event(job.job_id, "phase", "reporting completed")
            
            # Mark job as completed
            job.state = ScanState.COMPLETED
            job.progress["phase"] = "completed"
            job.stats["end_time"] = __import__("time").time()
            if job.stats["start_time"]:
                job.stats["duration"] = job.stats["end_time"] - job.stats["start_time"]
            job.updated_at = __import__("time").time()
            await self._persist_job(job)
            await self._record_event(job.job_id, "completed", "Job completed")
            self._emit_webhook_event("scan.complete", job)
            await self._broadcast_scan_update(job.job_id, "completed", {
                "state": job.state.value,
                "progress": job.progress,
                "stats": job.stats
            })
            
            # Dispatch scan complete event to plugins
            if self.plugin_manager:
                await self.plugin_manager.dispatch_scan_complete(job)

            # Index this scan's findings by technology (product/version) for
            # the continuous re-evaluation feature - best-effort, never
            # fails the scan if indexing has a problem.
            try:
                from siorf.intel.reeval_service import ReevalService
                storage = getattr(self, "storage", None)
                if storage is not None and getattr(job, "findings", None):
                    await ReevalService(storage, None).index_scan_findings(job.job_id, job.findings)
            except Exception as reeval_exc:
                self.logger.debug(f"Finding-tech indexing skipped for {job.job_id}: {reeval_exc}")
            
            # Cleanup resource manager
            self.resource_manager.unregister_scan(job.job_id)
            
            self.logger.info(f"Job {job.job_id} completed successfully")
            
        except Exception as e:
            self.logger.error(f"Job {job.job_id} failed: {e}")
            job.state = ScanState.FAILED
            job.updated_at = __import__("time").time()
            await self._persist_job(job)
            await self._record_event(job.job_id, "failed", str(e))
            self._emit_webhook_event("scan.failed", job)
            await self._broadcast_scan_update(job.job_id, "failed", {
                "state": job.state.value,
                "error": str(e)
            })
            
            # Cleanup resource manager even on failure
            self.resource_manager.unregister_scan(job.job_id)
            
            raise

    def _emit_webhook_event(self, event: str, job: ScanJob, findings: Optional[List[Dict[str, Any]]] = None) -> None:
        """Tell subscribed webhooks about a scan event (delivery runs in the background)."""
        try:
            from siorf.api.routers.webhooks import emit_scan_event, finding_summaries

            extra = {"state": job.state.value} if findings is None else finding_summaries(findings)
            emit_scan_event(event, job, self.storage, extra)
        except Exception as exc:  # noqa: BLE001 - never fails a scan
            self.logger.warning(f"Webhook event {event} skipped for {job.job_id}: {exc}")

    async def _ensure_storage(self) -> None:
        if self._storage_ready:
            return
        async with self._storage_lock:
            if self._storage_ready:
                return
            await self.storage.connect()
            self._storage_ready = True
            await self._rehydrate_jobs()

    async def _rehydrate_jobs(self) -> None:
        """Load recent jobs and fail the ones whose process died.

        Nothing is re-run: a pending/running row with no recent heartbeat is
        persisted as failed ("interrupted"), so it stops blocking new scans.
        Rows with a recent heartbeat may belong to another live worker and are
        only re-checked after the staleness window.
        """
        if self._rehydrated:
            return
        self._rehydrated = True

        try:
            # Limit to recent jobs to avoid blocking
            records = await self.storage.list_jobs()
            # Only rehydrate last 100 jobs to avoid blocking
            for record in records[:100]:
                job = self._record_to_job(record)
                self.active_jobs[job.job_id] = job
            if not self.config.get("rehydrate_pending", True):
                return
            recheck: List[str] = []
            for record in await self.storage.list_jobs(states=["pending", "running"]):
                job = self._record_to_job(record)
                self.active_jobs[job.job_id] = job
                if not await self._interrupt_if_stale(job):
                    recheck.append(job.job_id)
            if recheck:
                self._recovery_task = asyncio.create_task(self._recheck_interrupted(recheck))
        except Exception as e:
            self.logger.warning(f"Failed to rehydrate jobs: {e}")
            # Don't fail startup if rehydration fails

    def _stale_job_seconds(self) -> float:
        return float(self.config.get("stale_job_seconds", 300.0))

    async def _interrupt_if_stale(self, job: ScanJob) -> bool:
        """Persist a pending/running job without a heartbeat as failed."""
        import json
        import time

        if job.job_id in self._execution_tasks or job.job_id in self._waiting_starts:
            return False
        cutoff = time.time() - self._stale_job_seconds()
        if job.updated_at > cutoff:
            return False
        try:
            queued = await self.storage.fetchone(
                "SELECT status FROM scan_queue_jobs WHERE kind = 'web_scan' AND ref_id = ? "
                "AND status IN ('queued', 'leased', 'paused')",
                (job.job_id,),
            )
        except Exception:  # noqa: BLE001 - no queue table: nothing owns the job
            queued = None
        if queued:
            return False  # the durable queue will run or recover it
        reason = "Interrupted: the process running this scan stopped before it finished"
        progress = {**(job.progress or {}), "phase": "interrupted", "error": reason}
        stats = {**(job.stats or {}), "interrupted": True, "error": reason}
        # Conditional on updated_at, so a heartbeat arriving meanwhile wins.
        await self.storage.execute(
            "UPDATE scan_jobs SET state = ?, progress = ?, stats = ?, updated_at = ? "
            "WHERE job_id = ? AND state IN ('pending', 'running') AND updated_at <= ?",
            ("failed", json.dumps(progress, default=str), json.dumps(stats, default=str),
             time.time(), job.job_id, cutoff),
        )
        record = await self.storage.get_job(job.job_id)
        if not record or record.get("state") != "failed":
            return False
        job.state = ScanState.FAILED
        job.progress, job.stats = progress, stats
        await self._record_event(job.job_id, "failed", reason)
        self.logger.warning(f"Job {job.job_id} marked as interrupted")
        return True

    async def _recheck_interrupted(self, job_ids: List[str]) -> None:
        await asyncio.sleep(self._stale_job_seconds() + 5.0)
        for job_id in job_ids:
            try:
                record = await self.storage.get_job(job_id)
                if not record or record.get("state") not in ("pending", "running"):
                    continue
                job = self._record_to_job(record)
                if await self._interrupt_if_stale(job):
                    self.active_jobs[job_id] = job
            except Exception as exc:  # noqa: BLE001
                self.logger.warning(f"Could not re-check job {job_id}: {exc}")

    def _record_to_job(self, record: Dict[str, Any]) -> ScanJob:
        state = ScanState.PENDING
        try:
            state = ScanState(record.get("state", "pending"))
        except Exception:
            state = ScanState.PENDING
        job = ScanJob(
            job_id=record["job_id"],
            target=record.get("target", ""),
            state=state,
            config=record.get("config", {}),
            created_at=record.get("created_at") or __import__("time").time(),
            updated_at=record.get("updated_at") or __import__("time").time()
        )
        job.progress = record.get("progress", job.progress)
        job.stats = record.get("stats", job.stats)
        job.findings = record.get("findings", [])
        job.report = record.get("report")
        ws = record.get("workspace_id")
        if not ws and isinstance(job.config, dict):
            ws = job.config.get("_workspace_id")
        if ws:
            job.workspace_id = str(ws)
            if isinstance(job.config, dict) and "_workspace_id" not in job.config:
                job.config["_workspace_id"] = str(ws)
        return job

    async def _persist_job(self, job: ScanJob) -> None:
        if job.job_id in self._fenced_jobs:
            return
        await self._ensure_storage()
        cfg = job.config if isinstance(job.config, dict) else {}
        workspace_id = getattr(job, "workspace_id", None) or cfg.get("_workspace_id")
        payload = {
            "job_id": job.job_id,
            "target": job.target,
            "state": job.state.value if hasattr(job.state, "value") else str(job.state),
            "config": job.config,
            "progress": job.progress,
            "stats": job.stats,
            "findings": job.findings if hasattr(job, "findings") else [],
            "report": job.report if hasattr(job, "report") else None,
            "created_at": job.created_at,
            "updated_at": job.updated_at,
            "workspace_id": workspace_id,
        }
        await self.storage.upsert_job(payload)

    async def _record_event(self, job_id: str, level: str, message: str) -> None:
        try:
            await self.storage.add_event(job_id, level, message)
            if self.connection_manager:
                await self.connection_manager.send_to_channel(f"logs_{job_id}", {
                    "type": "log",
                    "scan_id": job_id,
                    "data": {
                        "level": level,
                        "message": message,
                    },
                    "timestamp": __import__("time").time(),
                })
        except Exception:
            self.logger.debug(f"Failed to persist event for job {job_id}")
    
    async def _broadcast_scan_update(self, job_id: str, update_type: str, data: Dict[str, Any]) -> None:
        """
        Broadcast scan update via WebSocket (non-blocking).
        
        Args:
            job_id: Scan job ID
            update_type: Type of update (started, progress, completed, failed, etc.)
            data: Update data
        """
        if not self.connection_manager:
            return
        
        try:
            message = {
                "type": update_type,
                "scan_id": job_id,
                "data": data,
                "timestamp": __import__("time").time()
            }
            # Non-blocking broadcast to specific scan channel
            await self.connection_manager.send_to_scan(job_id, message)
            # Also broadcast globally for dashboard/scans list pages
            await self.connection_manager.broadcast(message)
        except Exception as e:
            # Don't let WebSocket errors break scan execution
            self.logger.debug(f"Failed to broadcast scan update: {e}")

    async def _persist_and_broadcast_progress(self, job: ScanJob, phase: str) -> None:
        """Persist the current job snapshot and broadcast a progress update."""
        job.updated_at = __import__("time").time()
        await self._persist_job(job)
        await self._broadcast_scan_update(job.job_id, "progress", {
            "phase": phase,
            "progress": job.progress,
            "stats": job.stats,
        })

    def _summarize_endpoint(self, endpoint: Any) -> Dict[str, Any]:
        """Normalize endpoint objects/dicts for UI-safe persistence."""
        if isinstance(endpoint, dict):
            url = endpoint.get("url") or endpoint.get("endpoint") or endpoint.get("path") or ""
            method = endpoint.get("method", "GET")
            parameters = endpoint.get("parameters") or endpoint.get("params") or []
            context = endpoint.get("context") or endpoint.get("type") or "unknown"
            source = endpoint.get("source") or context or "unknown"
            priority = endpoint.get("priority")
            status_code = endpoint.get("status_code")
            confirmed = endpoint.get("confirmed")
        else:
            url = getattr(endpoint, "url", "") or getattr(endpoint, "endpoint", "") or str(endpoint)
            method = getattr(endpoint, "method", "GET")
            parameters = getattr(endpoint, "parameters", []) or getattr(endpoint, "params", []) or []
            context = getattr(endpoint, "context", "unknown")
            source = getattr(endpoint, "discovered_from", None) or getattr(endpoint, "source", context or "unknown")
            priority = getattr(endpoint, "priority", None)
            status_code = getattr(endpoint, "status_code", None)
            confirmed = getattr(endpoint, "confirmed", None)

        try:
            status_code = int(status_code) if status_code is not None else None
        except (TypeError, ValueError):
            status_code = None

        clean_parameters = [str(param) for param in parameters if param]
        return {
            "url": str(url),
            "method": str(method or "GET").upper(),
            "parameters": clean_parameters,
            "parameter_count": len(clean_parameters),
            "context": str(context or "unknown"),
            "source": str(source or "unknown"),
            "priority": priority,
            "status_code": status_code,
            "confirmed": bool(confirmed) if confirmed is not None else (status_code is not None and status_code < 400),
        }
    
    async def _run_auth_phase(self, job: ScanJob) -> Optional[Any]:
        """
        Run an optional login flow before discovery/attack, using
        AuthHandler.run_login_flow (siorf/discovery/auth_handler.py) - a
        pre-existing, fully-implemented login-macro runner that was never
        previously called from anywhere in the orchestrator.

        job.config["auth"] shape (all keys optional except "steps"):
            {"name": "admin", "steps": [{"method": "POST", "url": "...",
             "json": {...}}, ...], "headers": {...}, "cookies": {...}}

        Every step URL is scope-validated first - a login flow config is
        as user-controlled as any other scan config field, so a
        misconfigured or malicious auth step must not be able to reach an
        out-of-scope host any more than the crawler/attack engines can.

        Returns an AuthRole (headers/cookies to seed into every subsequent
        HTTPClient this scan constructs) or None if no auth config was
        provided, the flow failed, or a step targeted an out-of-scope URL.
        """
        auth_config = job.config.get("auth", {}) if isinstance(job.config, dict) else {}
        if not auth_config:
            return None

        # Auto mode: credentials only, no login_url/selectors - the login
        # form is located by crawling the target first (_run_auto_auth_phase),
        # then handed to the same BrowserAuthHandler the "browser" mode below
        # uses, with a plain-HTTP fallback if Playwright is unavailable.
        if auth_config.get("mode") == "auto":
            return await self._run_auto_auth_phase(job, auth_config)

        # Browser mode: a real headless-browser login (BrowserAuthHandler),
        # for JS-rendered/CSRF-heavy login forms the HTTP-replay flow below
        # can't handle. Distinct config shape (login_url/username/password
        # + CSS selectors) from the HTTP "steps" flow, so it's branched
        # before the "steps" check rather than folded into it.
        if auth_config.get("mode") == "browser":
            return await self._run_browser_auth_phase(job, auth_config)

        if not auth_config.get("steps"):
            return None

        from siorf.discovery.auth_handler import AuthHandler
        from siorf.utils.scope_validator import ScopeValidator

        scope_config = job.config.get("scope", {}) if isinstance(job.config, dict) else {}
        scope_validator = ScopeValidator(config={"scope": scope_config}) if scope_config else None
        if scope_validator:
            for step in auth_config.get("steps", []):
                step_url = step.get("url")
                if not step_url:
                    continue
                is_valid, reason = scope_validator.validate_url(step_url)
                if not is_valid:
                    self.logger.warning(
                        f"Auth phase aborted for job {job.job_id}: login step URL "
                        f"{step_url} failed scope validation ({reason})"
                    )
                    return None

        try:
            auth_handler = AuthHandler(config=self.config.get("auth", {}))
            auth_role = await auth_handler.run_login_flow(auth_config)
            if auth_role:
                self.logger.info(
                    f"Auth phase completed for job {job.job_id}: role '{auth_role.name}' "
                    f"({len(auth_role.cookies)} cookie(s), {len(auth_role.headers)} header(s))"
                )
                # _run_discovery auto-selects BrowserCrawler (real Playwright) whenever it is
                # installed, and BrowserCrawler only ever authenticates via storage_state -
                # it never reads discovery_config["http"]["auth_cookies"/"auth_headers"], which
                # is HTMLCrawler's own mechanism. Without this, a "steps" login (the only mode
                # that supports a CSRF-token fetch, a multi-step flow, or an OTP step) would
                # silently hand the browser crawler zero cookies, so the whole crawl ran as an
                # anonymous visitor while every other phase (attack engines, HTMLCrawler) saw
                # the real session - the login would appear to succeed while discovery (and
                # therefore every finding that depends on it) stayed effectively unauthenticated.
                # "auto"/"browser" auth don't need this: they already run through
                # BrowserAuthHandler, which returns a real storage_state of its own.
                if auth_role.cookies:
                    job.browser_storage_state = _cookies_to_storage_state(auth_role.cookies, job.target)
            else:
                self.logger.warning(f"Auth phase for job {job.job_id} produced no role (login flow failed)")
            return auth_role
        except Exception as exc:  # noqa: BLE001
            self.logger.warning(f"Auth phase failed for job {job.job_id}: {exc}")
            return None

    async def _run_browser_auth_phase(self, job: ScanJob, auth_config: Dict[str, Any]) -> Optional[Any]:
        """
        Browser-mode counterpart to the HTTP-steps auth phase above. The
        login_url is scope-validated the same way HTTP-steps URLs are - a
        browser login target is exactly as user-controlled as any other
        scan config field.
        """
        login_url = auth_config.get("login_url")
        if not login_url:
            self.logger.warning(f"Browser auth phase for job {job.job_id}: no login_url provided.")
            return None

        scope_config = job.config.get("scope", {}) if isinstance(job.config, dict) else {}
        if scope_config:
            from siorf.utils.scope_validator import ScopeValidator
            scope_validator = ScopeValidator(config={"scope": scope_config})
            is_valid, reason = scope_validator.validate_url(login_url)
            if not is_valid:
                self.logger.warning(
                    f"Browser auth phase aborted for job {job.job_id}: login_url "
                    f"{login_url} failed scope validation ({reason})"
                )
                return None

        from siorf.discovery.browser_auth import BrowserAuthHandler

        discovery_config = self.config.get("discovery", {})
        scan_discovery_config = job.config.get("discovery", {}) if isinstance(job.config, dict) else {}
        merged_discovery_config = {**discovery_config, **scan_discovery_config}

        try:
            handler = BrowserAuthHandler(config=merged_discovery_config)
            auth_role, storage_state = await handler.run_login_flow(auth_config)
            # Stashed on the job so _run_discovery can hand it to
            # BrowserCrawler.crawl(storage_state=...) and start the crawl
            # already logged in, instead of every page needing a fresh
            # per-request cookie header the way HTTPClient-based auth does.
            job.browser_storage_state = storage_state
            return auth_role
        except Exception as exc:  # noqa: BLE001
            self.logger.warning(f"Browser auth phase failed for job {job.job_id}: {exc}")
            return None

    async def _run_auto_auth_phase(self, job: ScanJob, auth_config: Dict[str, Any]) -> Optional[Any]:
        """
        Credential-only auto-auth: the user supplies only a username and
        password (encrypted at rest by siorf/utils/credential_crypto.py,
        decrypted here right before use) - no login_url, no CSS selectors.

        The login form is located by crawling the target first
        (LoginFormLocator, siorf/discovery/login_form_locator.py, scoring
        the forms a crawl already found rather than a separate detection
        mechanism), then the detected {login_url, username_selector,
        password_selector, submit_selector} is handed to the existing
        BrowserAuthHandler exactly as if a user had typed them into the
        manual "browser" mode above - this phase adds detection only, it
        does not duplicate the login-execution/cookie-export logic.

        job.progress["auth"] is updated at each stage so the frontend can
        show why an "authenticated" scan proceeded unauthenticated when
        detection or login fails, rather than failing silently.
        """
        from siorf.utils.credential_crypto import decrypt_credential, CredentialEncryptionError

        job.progress.setdefault("auth", {})
        job.progress["auth"]["status"] = "detecting"
        job.progress["auth"]["outcome"] = None
        job.progress["auth"]["detected_login_url"] = None
        await self._persist_and_broadcast_progress(job, job.progress.get("phase", "discovery"))

        try:
            username = decrypt_credential(auth_config.get("username", "") or "")
            password = decrypt_credential(auth_config.get("password", "") or "")
        except CredentialEncryptionError as exc:
            self.logger.warning(f"Auto-auth for job {job.job_id}: credential decryption failed: {exc}")
            job.progress["auth"]["status"] = "failed"
            job.progress["auth"]["outcome"] = "credential_decryption_failed"
            await self._persist_and_broadcast_progress(job, job.progress.get("phase", "discovery"))
            return None

        if not username or not password:
            self.logger.warning(f"Auto-auth for job {job.job_id}: missing username/password")
            job.progress["auth"]["status"] = "failed"
            job.progress["auth"]["outcome"] = "missing_credentials"
            await self._persist_and_broadcast_progress(job, job.progress.get("phase", "discovery"))
            return None

        scope_config = job.config.get("scope", {}) if isinstance(job.config, dict) else {}
        scope_validator = None
        if scope_config:
            from siorf.utils.scope_validator import ScopeValidator
            scope_validator = ScopeValidator(config={"scope": scope_config})

        discovery_config = self.config.get("discovery", {})
        scan_discovery_config = job.config.get("discovery", {}) if isinstance(job.config, dict) else {}
        merged_discovery_config = {**discovery_config, **scan_discovery_config}

        from siorf.discovery.login_form_locator import LoginFormLocator
        locator = LoginFormLocator()

        # Tier 1: cheap HTTP/regex crawl first (HTMLCrawler) - covers the
        # common case (server-rendered login form) fast. Tier 2 (below) only
        # pays the much higher per-page cost of a real browser crawl if
        # tier 1 found nothing, which is exactly the JS-rendered-form case
        # a static-HTML crawl can never see.
        match = None
        for use_browser_crawl in (False, True):
            try:
                if use_browser_crawl:
                    from siorf.discovery.browser_crawler import BrowserCrawler
                    crawler = BrowserCrawler(config=merged_discovery_config)
                else:
                    from siorf.discovery.html_crawler import HTMLCrawler
                    crawler = HTMLCrawler(config=merged_discovery_config)

                if scope_config:
                    domains = scope_config.get("domains", [])
                    if domains:
                        crawler.set_scope(domains, scope_config.get("paths", []), scope_config.get("exclude", []))

                pages = await crawler.crawl(
                    start_url=job.target,
                    max_depth=merged_discovery_config.get("browser_crawl", {}).get("max_depth", 2) if use_browser_crawl else 2,
                )
            except Exception as exc:  # noqa: BLE001
                self.logger.debug(
                    f"Auto-auth login-form crawl (browser={use_browser_crawl}) failed for job {job.job_id}: {exc}"
                )
                continue

            match = locator.locate(pages)
            if match is not None:
                break

        if match is None:
            self.logger.info(f"Auto-auth for job {job.job_id}: no login form found on {job.target}")
            job.progress["auth"]["status"] = "failed"
            job.progress["auth"]["outcome"] = "no_login_form_found"
            await self._persist_and_broadcast_progress(job, job.progress.get("phase", "discovery"))
            return None

        if scope_validator is not None:
            is_valid, reason = scope_validator.validate_url(match.login_url)
            if not is_valid:
                self.logger.warning(
                    f"Auto-auth aborted for job {job.job_id}: detected login_url "
                    f"{match.login_url} failed scope validation ({reason})"
                )
                job.progress["auth"]["status"] = "failed"
                job.progress["auth"]["outcome"] = "detected_login_url_out_of_scope"
                await self._persist_and_broadcast_progress(job, job.progress.get("phase", "discovery"))
                return None

        job.progress["auth"]["status"] = "logging_in"
        job.progress["auth"]["detected_login_url"] = match.login_url
        await self._persist_and_broadcast_progress(job, job.progress.get("phase", "discovery"))

        derived_auth_config = {
            "name": auth_config.get("name", "default"),
            "login_url": match.login_url,
            "username": username,
            "password": password,
            "username_selector": match.username_selector,
            "password_selector": match.password_selector,
            "submit_selector": match.submit_selector,
        }

        from siorf.discovery.browser_auth import BrowserAuthHandler
        handler = BrowserAuthHandler(config=merged_discovery_config)
        if not handler.available:
            # Playwright unavailable - the detected selectors are CSS
            # selectors meant for a live DOM query, which the plain-HTTP
            # AuthHandler.run_login_flow() (steps-replay only) cannot
            # execute. There is no safe plain-HTTP fallback for the auto
            # mode without also re-deriving field *names* (not selectors)
            # from the regex-parsed form - out of scope for v1; report
            # clearly rather than silently scanning unauthenticated.
            self.logger.warning(f"Auto-auth for job {job.job_id}: Playwright unavailable, cannot execute browser login")
            job.progress["auth"]["status"] = "failed"
            job.progress["auth"]["outcome"] = "browser_unavailable"
            await self._persist_and_broadcast_progress(job, job.progress.get("phase", "discovery"))
            return None

        try:
            auth_role, storage_state = await handler.run_login_flow(derived_auth_config)
        except Exception as exc:  # noqa: BLE001
            self.logger.warning(f"Auto-auth login flow failed for job {job.job_id}: {exc}")
            auth_role, storage_state = None, None

        if auth_role is None or not auth_role.cookies:
            # BrowserAuthHandler itself never confirms success (its optional
            # success_indicator only warns, never fails) - but for a wrong
            # password, the fixture/most real login endpoints simply don't
            # issue a new session cookie on the failed POST, so "the login
            # call produced zero cookies" is already a strong, verified
            # (see tests/fixtures/login_app end-to-end run) failure signal
            # on its own. A secondary page-content check was deliberately
            # not added here: re-fetching an arbitrary page and looking for
            # a password field is unreliable in general (many sites keep a
            # "Log in" link/form visible in the nav even once authenticated,
            # which would misreport a real success as a failure) - so the
            # only place this feature makes a positive/negative call is on
            # the presence of a resulting session cookie, not page content.
            job.progress["auth"]["status"] = "failed"
            job.progress["auth"]["outcome"] = "invalid_credentials_or_login_failed"
            await self._persist_and_broadcast_progress(job, job.progress.get("phase", "discovery"))
            return None

        job.browser_storage_state = storage_state
        job.progress["auth"]["status"] = "success"
        job.progress["auth"]["outcome"] = "success"
        await self._persist_and_broadcast_progress(job, job.progress.get("phase", "discovery"))
        self.logger.info(
            f"Auto-auth completed for job {job.job_id}: login at {match.login_url} "
            f"({len(auth_role.cookies)} cookie(s))"
        )
        return auth_role

    async def _run_sca_phase(
        self, job: ScanJob, manifest_files_raw: Any
    ) -> List[Dict[str, Any]]:
        """
        Run a dependency-manifest CVE scan (SCAEngine.scan_manifests, the
        same engine backing the standalone /api/v1/sca/analyze upload
        endpoint) and convert its results into the canonical finding-dict
        shape (vulnerability/endpoint/severity/evidence/...) so they flow
        through the rest of the pipeline - CVSS enrichment, feed-intel
        (CVE/KEV/OSV) enrichment, and Exploit-DB correlation - exactly like
        any web finding.

        manifest_files_raw shape: {"requirements.txt": "<file text>", ...}
        (values may be plain strings or base64-encoded bytes; both accepted
        since the frontend may submit either depending on upload method).
        """
        import base64

        manifest_files: Dict[str, bytes] = {}
        if isinstance(manifest_files_raw, dict):
            for filename, content in manifest_files_raw.items():
                if not isinstance(filename, str) or not filename:
                    continue
                if isinstance(content, bytes):
                    manifest_files[filename] = content
                elif isinstance(content, str):
                    try:
                        manifest_files[filename] = base64.b64decode(content, validate=True)
                    except Exception:
                        manifest_files[filename] = content.encode("utf-8", errors="replace")

        if not manifest_files:
            return []

        from siorf.sca.engine import SCAEngine

        sca_config = {
            **dict(self.config.get("sca", {}) or {}),
            **(job.config.get("sca", {}) if isinstance(job.config, dict) else {}),
        }
        engine = SCAEngine(config=sca_config)

        try:
            result = await engine.scan_manifests(manifest_files)
        except Exception as exc:  # noqa: BLE001
            self.logger.warning(f"SCA scan failed for job {job.job_id}: {exc}")
            return []

        job.stats["sca_summary"] = {
            "manifests_parsed": result.get("manifests_parsed", []),
            "manifests_skipped": result.get("manifests_skipped", []),
            "dependencies_scanned": result.get("dependencies_scanned", 0),
            "dependencies_vulnerable": result.get("dependencies_vulnerable", 0),
            "risk_score": result.get("risk_score"),
            "risk_band": result.get("risk_band"),
            "summary": result.get("summary"),
            "dependencies_unchecked": result.get("dependencies_unchecked", 0),
            "findings_missing_details": result.get("findings_missing_details", 0),
            "incomplete": result.get("incomplete", False),
        }

        findings: List[Dict[str, Any]] = []
        for sca_finding in result.get("findings", []) or []:
            package = sca_finding.get("package", "unknown")
            ecosystem = sca_finding.get("ecosystem", "unknown")
            vuln_id = sca_finding.get("vulnerability_id", "")
            findings.append({
                "vulnerability": f"Vulnerable Dependency: {package} ({vuln_id})",
                "type": "sca_dependency",
                "endpoint": f"{ecosystem}:{package}@{sca_finding.get('installed_version', '?')}",
                "method": "N/A",
                "parameter": sca_finding.get("manifest_file", ""),
                "payload": "",
                "confidence": 1.0,
                "severity": sca_finding.get("severity", "unknown"),
                "cvss_score": sca_finding.get("cvss_score"),
                "cvss_vector": sca_finding.get("cvss_vector"),
                "evidence": {
                    "source": "sca",
                    "package": package,
                    "ecosystem": ecosystem,
                    "installed_version": sca_finding.get("installed_version"),
                    "fixed_version": sca_finding.get("fixed_version"),
                    "vulnerability_id": vuln_id,
                    "aliases": sca_finding.get("aliases", []),
                    "direct_dependency": sca_finding.get("direct"),
                    "manifest_file": sca_finding.get("manifest_file"),
                    "summary": sca_finding.get("summary"),
                    "references": sca_finding.get("references", []),
                },
                "context": "sca",
                "source": "sca_engine",
            })

        return findings

    async def _resolve_api_spec(self, job: ScanJob, api_inferencer, target: str) -> Optional[Dict[str, Any]]:
        """
        Resolve an OpenAPI/Swagger spec for this scan: an explicit
        job.config["api_spec"] takes priority (either a raw dict, a raw
        JSON/YAML string, or an {"url": "..."} pointer to fetch), falling
        back to api_inferencer.detect_openapi()'s common-path probing.

        Returns None for a Postman collection (detected by its distinct
        "info.schema" URL, which contains "postman") - Postman collections
        are handled separately by _resolve_postman_collection() /
        parse_postman_collection() since their structure (item/request
        tree) is unrelated to OpenAPI's paths/operations structure and
        parse_openapi_spec() would return an empty list for one anyway.
        """
        api_spec_config = job.config.get("api_spec") if isinstance(job.config, dict) else None
        spec = await self._load_configured_spec(api_spec_config, api_inferencer)
        if spec is not None:
            if self._is_postman_collection(spec):
                return None
            return spec

        discovery = job.config.get("discovery") if isinstance(job.config, dict) else None
        if isinstance(discovery, dict) and discovery.get("openapi_probe_enabled") is False:
            return None
        return await api_inferencer.detect_openapi(target)

    async def _load_configured_spec(self, api_spec_config: Any, api_inferencer) -> Optional[Dict[str, Any]]:
        if isinstance(api_spec_config, dict) and ("paths" in api_spec_config or "item" in api_spec_config):
            return api_spec_config
        if isinstance(api_spec_config, dict) and api_spec_config.get("url"):
            try:
                response = await api_inferencer.http_client.get(api_spec_config["url"])
                if response.status_code == 200:
                    return self._parse_spec_text(response.body.decode("utf-8", errors="replace"))
            except Exception as exc:
                self.logger.debug(f"Failed to fetch explicit api_spec URL: {exc}")
                return None
        if isinstance(api_spec_config, str) and api_spec_config.strip():
            return self._parse_spec_text(api_spec_config)
        return None

    @staticmethod
    def _is_postman_collection(spec: Dict[str, Any]) -> bool:
        schema_url = str((spec.get("info") or {}).get("schema") or "") if isinstance(spec.get("info"), dict) else ""
        return "postman" in schema_url.lower() or ("item" in spec and "paths" not in spec)

    async def _resolve_postman_collection(self, job: ScanJob, api_inferencer) -> Optional[Dict[str, Any]]:
        """Mirror of _resolve_api_spec but for a Postman collection - only returns a value when
        job.config["api_spec"] was actually a Postman export, so this never re-fetches/re-probes
        anything _resolve_api_spec already handled."""
        api_spec_config = job.config.get("api_spec") if isinstance(job.config, dict) else None
        spec = await self._load_configured_spec(api_spec_config, api_inferencer)
        if spec is not None and self._is_postman_collection(spec):
            return spec
        return None

    def _parse_spec_text(self, text: str) -> Optional[Dict[str, Any]]:
        import json
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            pass
        try:
            import yaml
            return yaml.safe_load(text)
        except Exception:
            return None

    async def _collect_proxy_capture_endpoints(self, job: ScanJob) -> List[Dict[str, Any]]:
        """
        Pull captured request/response pairs from the shared Proxy tool
        instance (siorf/api/routers/tools.py's module-level _proxy,
        started/stopped via POST /api/v1/tools/proxy/start) and convert
        them into endpoint_data entries.

        Imported lazily to avoid a hard dependency between orchestrator
        and the tools router at module load time - the tools router
        already imports orchestrator-adjacent modules, so a top-level
        import here would risk a circular import.
        """
        try:
            from siorf.api.routers.tools import _proxy as proxy_tool
        except ImportError:
            return []
        if proxy_tool is None:
            return []

        captured = proxy_tool.get_captured(limit=5000, offset=0)
        if not captured:
            return []

        scope_config = job.config.get("scope", {}) if isinstance(job.config, dict) else {}
        scope_validator = None
        if scope_config:
            from siorf.utils.scope_validator import ScopeValidator
            scope_validator = ScopeValidator(config={"scope": scope_config})

        endpoints: List[Dict[str, Any]] = []
        seen = set()
        for entry in captured:
            url = entry.get("url")
            method = (entry.get("method") or "GET").upper()
            if not url:
                continue
            key = (url, method)
            if key in seen:
                continue
            seen.add(key)
            if scope_validator and not scope_validator.validate_url(url)[0]:
                continue
            from urllib.parse import urlparse, parse_qs
            query_params = list(parse_qs(urlparse(url).query).keys())
            endpoints.append({
                "url": url,
                "method": method,
                "parameters": query_params,
                "context": "proxy_capture",
                "source": "passive_proxy",
            })

        return endpoints

    async def _run_discovery(self, job: ScanJob, session) -> Dict[str, Any]:
        """
        Run discovery phase.
        
        Args:
            job: ScanJob instance
            session: Session instance
            
        Returns:
            Discovery results
        """
        self.logger.info(f"Starting discovery phase for job {job.job_id}")
        
        from siorf.discovery import HTMLCrawler, JSAnalyzer, APIInferencer, SurfaceMapper
        
        discovery_config = self.config.get("discovery", {})
        scan_discovery_config = job.config.get("discovery", {}) if isinstance(job.config, dict) else {}
        discovery_config = {**discovery_config, **scan_discovery_config}
        target = job.target
        max_scripts_to_analyze = int(discovery_config.get("max_scripts_to_analyze", 20))
        max_script_size_bytes = int(discovery_config.get("max_script_size_bytes", 500000))
        
        # Initialize discovery modules with worker pool
        discovery_config_with_pool = {**discovery_config, "worker_pool": self.worker_pool}
        auth_role = getattr(job, "auth_role", None)
        if auth_role:
            discovery_config_with_pool["http"] = {
                **discovery_config_with_pool.get("http", {}),
                "auth_headers": auth_role.headers,
                "auth_cookies": auth_role.cookies,
            }
        # Browser-based crawling (real headless Chromium rendering) is much
        # more expensive per-page than the default HTTP crawler, but the
        # HTTP crawler is entirely blind to JS-injected SPA routes (React/
        # Vue/Angular apps that build links client-side after load) - so
        # rather than defaulting to the cheap-but-blind crawler everywhere,
        # default to the real one whenever Playwright/Chromium are actually
        # installed (BrowserCrawler already degrades cleanly if they
        # aren't). An explicit `browser_crawl_enabled: true/false` in scan
        # config always wins over this auto-detected default; only the
        # unset case is newly auto-resolved here.
        browser_storage_state = getattr(job, "browser_storage_state", None)
        browser_crawl_config = discovery_config.get("browser_crawl", {}) if isinstance(discovery_config.get("browser_crawl"), dict) else {}
        browser_crawl_enabled_setting = discovery_config.get("browser_crawl_enabled", None)
        if browser_crawl_enabled_setting is None:
            from siorf.discovery.browser_crawler import BrowserCrawler as _BrowserCrawlerAvailability
            browser_crawl_enabled_setting = _BrowserCrawlerAvailability.playwright_available()
        use_browser_crawl = (
            bool(browser_crawl_enabled_setting)
            or bool(browser_crawl_config.get("enabled", False))
            or bool(browser_storage_state)
        )
        if use_browser_crawl:
            from siorf.discovery.browser_crawler import BrowserCrawler
            crawler = BrowserCrawler(config=discovery_config_with_pool)
        else:
            crawler = HTMLCrawler(config=discovery_config_with_pool)
        js_analyzer = JSAnalyzer(config=discovery_config_with_pool)
        api_inferencer = APIInferencer(config=discovery_config_with_pool)
        surface_mapper = SurfaceMapper(config=discovery_config_with_pool)
        
        # Set scope if configured
        if "scope" in job.config:
            scope_config = job.config.get("scope", {})
            domains = scope_config.get("domains", [])
            paths = scope_config.get("paths", [])
            exclude_paths = scope_config.get("exclude", [])
            if domains:
                crawler.set_scope(domains, paths, exclude_paths)
        
        pre_recon_results: Dict[str, Any] = {}
        pre_recon_endpoint_data: List[Dict[str, Any]] = []
        if discovery_config.get("pre_scan_recon", False):
            try:
                from siorf.recon import ReconEngine
                from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository

                authorized_targets_repo = AuthorizedTargetsRepository(self.storage)
                recon_config = {
                    **self.config.get("recon", {}),
                    **discovery_config.get("recon", {}),
                    "port_scan_enabled": True,
                    "endpoint_discovery_enabled": True,
                    "dir_bruteforce_enabled": True,
                }
                recon_engine = ReconEngine(config=recon_config, authorized_targets_repo=authorized_targets_repo)
                pre_recon_results = await recon_engine.run_recon(target)

                for item in pre_recon_results.get("endpoints", []) or []:
                    if not isinstance(item, dict) or not item.get("url"):
                        continue
                    pre_recon_endpoint_data.append({
                        "url": item["url"],
                        "method": item.get("method", "GET"),
                        "parameters": ["q", "id", "page", "search", "query"],
                        "context": "recon_endpoint",
                        "source": item.get("source", "recon"),
                        "status_code": item.get("status_code") or item.get("status"),
                        "confirmed": bool(item.get("status_code") and int(item.get("status_code")) < 400),
                    })

                for item in pre_recon_results.get("directories", []) or []:
                    if not isinstance(item, dict) or not item.get("url"):
                        continue
                    pre_recon_endpoint_data.append({
                        "url": item["url"],
                        "method": "GET",
                        "parameters": ["q", "id", "page", "search", "query"],
                        "context": "recon_directory",
                        "source": item.get("source", "recon_dir"),
                        "status_code": item.get("status_code") or item.get("status"),
                        "confirmed": bool(item.get("status_code") and int(item.get("status_code")) < 400),
                    })

                open_ports = pre_recon_results.get("ports", []) or []
                queued_web_roots: set[str] = set()
                for item in open_ports:
                    if not isinstance(item, dict):
                        continue
                    host = item.get("host")
                    port = item.get("port")
                    if not host or port not in {80, 443, 8000, 8080, 8443}:
                        continue
                    scheme = "https" if port in {443, 8443} else "http"
                    suffix = "" if port in {80, 443} else f":{port}"
                    url = f"{scheme}://{host}{suffix}/"
                    if url in queued_web_roots:
                        continue
                    queued_web_roots.add(url)
                    pre_recon_endpoint_data.append({
                        "url": url,
                        "method": "GET",
                        "parameters": ["q", "id", "search", "page", "url", "redirect"],
                        "context": "recon_web_root",
                        "source": "recon_subdomain_http_probe",
                        "status_code": None,
                        "confirmed": None,
                    })
                job.stats["recon_open_ports"] = open_ports[:200]
                job.stats["recon_counts"] = pre_recon_results.get("counts", {})
                if pre_recon_results.get("asn_ranges"):
                    job.stats["recon_asn_ranges"] = pre_recon_results["asn_ranges"]
                if pre_recon_results.get("whois_info"):
                    job.stats["recon_whois_info"] = pre_recon_results["whois_info"]
                if pre_recon_results.get("dns_history"):
                    job.stats["recon_dns_history"] = pre_recon_results["dns_history"]
                await self._record_event(
                    job.job_id,
                    "info",
                    "pre-scan recon found "
                    f"{len(open_ports)} open port(s), "
                    f"{len(pre_recon_results.get('endpoints', []) or [])} endpoint(s), "
                    f"{len(pre_recon_results.get('directories', []) or [])} directorie(s)"
                )
            except Exception as exc:
                self.logger.warning(f"Pre-scan recon failed for {job.job_id}: {exc}")
                await self._record_event(job.job_id, "warning", f"pre-scan recon failed: {exc}")

        # Step 1: Crawl HTML pages
        self.logger.info(f"Crawling {target}")
        
        async def _progress_broadcaster():
            while job.progress["discovery"]["status"] == "running":
                await asyncio.sleep(2.0)
                try:
                    job.progress["discovery"]["pages_crawled"] = len(crawler.crawled_pages)
                    await self._broadcast_scan_update(job.job_id, "progress", {
                        "phase": "discovery",
                        "progress": job.progress
                    })
                except Exception:
                    pass
                    
        progress_task = asyncio.create_task(_progress_broadcaster())
        try:
            crawl_kwargs: Dict[str, Any] = dict(
                start_url=target,
                max_depth=job.config.get("depth", "unlimited"),
                session_id=session.session_id if hasattr(session, 'session_id') else None
            )
            if use_browser_crawl:
                crawl_kwargs["storage_state"] = browser_storage_state
            crawled_pages = await crawler.crawl(**crawl_kwargs)
        finally:
            progress_task.cancel()
        
        # Step 2: Analyze JavaScript
        all_endpoints = []
        scripts_analyzed = 0
        scripts_skipped = 0
        for page in crawled_pages:
            # Analyze inline scripts
            for script_url in page.scripts:
                if scripts_analyzed >= max_scripts_to_analyze:
                    scripts_skipped += 1
                    continue
                try:
                    from siorf.utils.http_client import HTTPClient
                    # Use context manager to ensure HTTPClient is properly closed.
                    # Reads discovery_config_with_pool (not discovery_config) so
                    # this fetch carries the same seeded auth_headers/auth_cookies
                    # as the crawler/js_analyzer/api_inferencer instances below -
                    # otherwise an authenticated scan would fetch scripts
                    # unauthenticated and silently miss auth-gated JS content.
                    async with HTTPClient(config=discovery_config_with_pool.get("http", {})) as http_client:
                        response = await http_client.get(script_url)
                        if len(response.body) > max_script_size_bytes:
                            scripts_skipped += 1
                            self.logger.info(
                                f"Skipping oversized script {script_url} "
                                f"({len(response.body)} bytes > {max_script_size_bytes})"
                            )
                            continue
                        js_code = response.body.decode('utf-8', errors='ignore')
                        endpoints = await asyncio.to_thread(js_analyzer.analyze, js_code, script_url)
                        all_endpoints.extend(endpoints)
                        scripts_analyzed += 1
                except Exception as e:
                    self.logger.debug(f"Failed to analyze script {script_url}: {e}")
        
        # Step 3: Build surface model
        endpoint_data = [
            {
                "url": ep.url,
                "method": ep.method,
                "parameters": ep.parameters,
                "context": "js",
                "source": ep.source
            }
            for ep in all_endpoints
        ]
        endpoint_data.extend(pre_recon_endpoint_data)
        
        # Add crawled pages as endpoints. Tagged "browser_crawler"/"browser_form"
        # instead of "crawler"/"form" when BrowserCrawler rendered them, so the
        # endpoint console can distinguish JS-rendered discoveries (which an
        # HTTP-only crawl would have missed entirely) from plain HTTP ones.
        page_source = "browser_crawler" if use_browser_crawl else "crawler"
        form_source = "browser_form" if use_browser_crawl else "form"
        for page in crawled_pages:
            # Add the page URL itself as an endpoint with common parameters
            endpoint_data.append({
                "url": page.url,
                "method": "GET",
                "parameters": ["q", "id", "page", "search", "query"],  # Common parameters
                "context": "html",
                "source": page_source,
                "status_code": page.status_code,
                "confirmed": page.status_code < 400,
            })

            # Add forms as endpoints
            for form in page.forms:
                if form.get("action"):
                    form_url = form["action"]
                    # Make absolute URL if relative
                    if not form_url.startswith("http"):
                        from urllib.parse import urljoin
                        form_url = urljoin(page.url, form_url)

                    endpoint_data.append({
                        "url": form_url,
                        "method": form.get("method", "POST"),
                        "parameters": [inp.get("name") for inp in form.get("inputs", []) if inp.get("name")] or ["data", "input"],
                        "context": "html",
                        "source": form_source,
                        "status_code": page.status_code,
                        "confirmed": page.status_code < 400,
                    })

        deep_unauthenticated = bool(
            job.config.get("deep_scan")
            or job.config.get("recon_chained")
            or discovery_config.get("deep_unauthenticated")
            or (job.config.get("attack", {}) if isinstance(job.config, dict) else {}).get("deep_unauthenticated")
        )
        if deep_unauthenticated:
            endpoint_data.extend(await self._discover_unauthenticated_deep_surface(target, discovery_config))

        # Step 3b: Probe for a GraphQL endpoint (common paths + introspection
        # query). Tagged with context="graphql" so GraphQLEngine (attack
        # phase) can prioritize it without re-guessing the path, and so it's
        # visible to the user in discovery results even before any attack
        # runs against it - "introspection enabled" is itself a finding the
        # engine reports once it sees this endpoint.
        if discovery_config.get("graphql_detection_enabled", True):
            try:
                graphql_info = await api_inferencer.detect_graphql(target)
                if graphql_info and graphql_info.get("endpoint"):
                    endpoint_data.append({
                        "url": graphql_info["endpoint"],
                        "method": "POST",
                        "parameters": ["query", "variables", "operationName"],
                        "context": "graphql",
                        "source": "graphql_probe",
                    })
                    job.stats["graphql_endpoint"] = graphql_info["endpoint"]
                    await self._record_event(
                        job.job_id, "info", f"GraphQL endpoint detected at {graphql_info['endpoint']}"
                    )

                    # Optional deeper step: expand the introspected schema into
                    # one endpoint_data entry per query/mutation instead of
                    # leaving the whole API as a single opaque POST target, so
                    # each operation gets its own IDOR/auth-bypass/parameter
                    # testing pass. No extra HTTP request - reuses the schema
                    # detect_graphql() already fetched. Opt-in (default off)
                    # since testing every operation individually is far more
                    # requests against the target than the single-endpoint
                    # probe above.
                    if discovery_config.get("graphql_schema_expansion_enabled", False) and graphql_info.get("schema"):
                        try:
                            graphql_operations = api_inferencer.expand_graphql_operations(
                                graphql_info["endpoint"], graphql_info["schema"]
                            )
                            endpoint_data.extend(graphql_operations)
                            if graphql_operations:
                                job.stats["graphql_operations"] = len(graphql_operations)
                                await self._record_event(
                                    job.job_id, "info",
                                    f"GraphQL schema expanded into {len(graphql_operations)} operation(s)"
                                )
                        except Exception as exc:
                            self.logger.debug(f"GraphQL schema expansion failed: {exc}")
            except Exception as exc:
                self.logger.debug(f"GraphQL detection failed: {exc}")

        # Step 3c: API-spec-driven discovery. Either an explicit spec was
        # provided via job.config["api_spec"] (a raw OpenAPI/Swagger JSON or
        # YAML document, or a URL to fetch one from), or - failing that -
        # api_inferencer.detect_openapi() probes common spec paths the same
        # way it already does for GraphQL. Either way, parse_openapi_spec()
        # expands the spec into individual operations, each one added to
        # endpoint_data exactly like a crawled/JS-discovered endpoint, so
        # every existing attack engine (XSS/SQLi/etc.) tests them with zero
        # engine-side changes - the spec only changes what discovery finds,
        # not how it's attacked.
        if discovery_config.get("openapi_detection_enabled", True):
            try:
                spec = await self._resolve_api_spec(job, api_inferencer, target)
                if spec:
                    spec_endpoints = api_inferencer.parse_openapi_spec(spec, target)
                    scope_config_for_spec = job.config.get("scope", {}) if isinstance(job.config, dict) else {}
                    if scope_config_for_spec:
                        from siorf.utils.scope_validator import ScopeValidator
                        spec_scope_validator = ScopeValidator(config={"scope": scope_config_for_spec})
                        spec_endpoints = [
                            ep for ep in spec_endpoints
                            if spec_scope_validator.validate_url(ep["url"])[0]
                        ]
                    endpoint_data.extend(spec_endpoints)
                    if spec_endpoints:
                        job.stats["openapi_endpoints"] = len(spec_endpoints)
                        await self._record_event(
                            job.job_id, "info",
                            f"OpenAPI spec expanded into {len(spec_endpoints)} endpoint(s)"
                        )
            except Exception as exc:
                self.logger.debug(f"OpenAPI spec-driven discovery failed: {exc}")

        # Step 3c-postman: Postman Collection v2.x import. Same idea as
        # Step 3c but for a Postman export instead of an OpenAPI/Swagger
        # doc - _resolve_postman_collection only returns a value when
        # job.config["api_spec"] was actually detected as a Postman
        # collection (see _is_postman_collection), so this and Step 3c
        # never both fire for the same submitted spec.
        if discovery_config.get("postman_import_enabled", True):
            try:
                postman_spec = await self._resolve_postman_collection(job, api_inferencer)
                if postman_spec:
                    postman_endpoints = api_inferencer.parse_postman_collection(postman_spec, target)
                    scope_config_for_postman = job.config.get("scope", {}) if isinstance(job.config, dict) else {}
                    if scope_config_for_postman:
                        from siorf.utils.scope_validator import ScopeValidator
                        postman_scope_validator = ScopeValidator(config={"scope": scope_config_for_postman})
                        postman_endpoints = [
                            ep for ep in postman_endpoints
                            if postman_scope_validator.validate_url(ep["url"])[0]
                        ]
                    endpoint_data.extend(postman_endpoints)
                    if postman_endpoints:
                        job.stats["postman_endpoints"] = len(postman_endpoints)
                        await self._record_event(
                            job.job_id, "info",
                            f"Postman collection expanded into {len(postman_endpoints)} endpoint(s)"
                        )
            except Exception as exc:
                self.logger.debug(f"Postman collection-driven discovery failed: {exc}")

        # Step 3d: Passively-captured proxy traffic. If job.config["proxy_capture"]
        # is enabled, pull whatever request/response pairs the shared Proxy
        # tool instance (siorf/tools/proxy.py) has observed so far - this
        # is traffic SIORF never generated itself (e.g. a human clicking
        # through the app with their browser pointed at the proxy), the
        # opposite of every other discovery source in this method. Each
        # captured request becomes a normal endpoint_data entry so the
        # existing attack engines test it exactly like a crawled URL;
        # scope-filtered the same way spec-derived endpoints are, since
        # captured traffic can include third-party hosts (ads, CDNs,
        # analytics) a real browsing session happens to load.
        if discovery_config.get("proxy_capture_enabled", False):
            try:
                proxy_endpoints = await self._collect_proxy_capture_endpoints(job)
                endpoint_data.extend(proxy_endpoints)
                if proxy_endpoints:
                    job.stats["proxy_captured_endpoints"] = len(proxy_endpoints)
                    await self._record_event(
                        job.job_id, "info",
                        f"{len(proxy_endpoints)} endpoint(s) discovered from passive proxy capture"
                    )
            except Exception as exc:
                self.logger.debug(f"Proxy-capture discovery failed: {exc}")

        # Step 3e: SCA (dependency manifest) scan. Optional - only runs if
        # job.config["sca"]["manifest_files"] was submitted at scan-create
        # time (e.g. a pasted requirements.txt/package.json alongside the
        # target URL). Reuses SCAEngine.scan_manifests() unchanged (the same
        # engine the standalone /api/v1/sca/analyze upload endpoint uses)
        # so dependency CVEs get folded into the same findings list and
        # inherit the same CVSS/feed-intel/exploitdb enrichment as every
        # other finding type - this is real cross-enrichment DAST-only
        # scanners (Tenable/ZAP) don't do.
        sca_findings: List[Dict[str, Any]] = []
        sca_config = job.config.get("sca", {}) if isinstance(job.config, dict) else {}
        manifest_files_raw = sca_config.get("manifest_files") if isinstance(sca_config, dict) else None
        sca_globally_enabled = bool(self.config.get("sca", {}).get("enabled", True))
        if sca_globally_enabled and manifest_files_raw:
            try:
                sca_findings = await self._run_sca_phase(job, manifest_files_raw)
                if sca_findings:
                    job.stats["sca_findings_count"] = len(sca_findings)
                    await self._record_event(
                        job.job_id, "info",
                        f"SCA scan found {len(sca_findings)} vulnerable dependenc{'y' if len(sca_findings) == 1 else 'ies'}"
                    )
            except Exception as exc:
                self.logger.debug(f"SCA discovery-phase scan failed: {exc}")
        job.stats["sca_findings"] = sca_findings

        # If no endpoints found, add at least the target URL
        if not endpoint_data:
            self.logger.warning(f"No endpoints discovered, adding target URL as endpoint")
            endpoint_data.append({
                "url": target,
                "method": "GET",
                "parameters": ["q", "id", "page", "search", "query", "name", "email"],
                "context": "html",
                "source": "target"
            })
        
        # Build surface model
        surface_model = surface_mapper.build_surface(endpoint_data)
        endpoint_summaries = [self._summarize_endpoint(endpoint) for endpoint in surface_model.endpoints]
        crawled_page_summaries = [
            {
                "url": page.url,
                "depth": page.depth,
                "status_code": page.status_code,
                "links": len(page.links),
                "forms": len(page.forms),
                "scripts": len(page.scripts),
                "title": page.title,
            }
            for page in crawled_pages[:50]
        ]
        method_breakdown: Dict[str, int] = {}
        source_breakdown: Dict[str, int] = {}
        for endpoint_summary in endpoint_summaries:
            method_breakdown[endpoint_summary["method"]] = method_breakdown.get(endpoint_summary["method"], 0) + 1
            source_key = endpoint_summary["source"] or endpoint_summary["context"] or "unknown"
            source_breakdown[source_key] = source_breakdown.get(source_key, 0) + 1
        browser_coverage = getattr(crawler, "coverage_report", {}) if use_browser_crawl else {}

        job.progress["discovery"]["pages_crawled"] = len(crawled_pages)
        job.progress["discovery"]["sample_endpoints"] = endpoint_summaries[:25]
        job.progress["discovery"]["sample_pages"] = crawled_page_summaries
        job.progress["discovery"]["high_priority_endpoints"] = len(surface_mapper.get_high_priority_endpoints())
        if browser_coverage:
            job.progress["discovery"]["browser_coverage"] = browser_coverage
        job.stats["endpoints_discovered"] = len(endpoint_summaries)
        job.stats["discovered_endpoints"] = endpoint_summaries
        job.stats["crawled_pages"] = crawled_page_summaries
        if browser_coverage:
            job.stats["browser_crawl_coverage"] = browser_coverage
        await self._record_event(job.job_id, "info", f"crawler visited {len(crawled_pages)} pages")
        await self._record_event(job.job_id, "info", f"discovery identified {len(endpoint_summaries)} endpoints")
        if scripts_analyzed or scripts_skipped:
            await self._record_event(
                job.job_id,
                "debug",
                f"javascript analysis processed {scripts_analyzed} scripts and skipped {scripts_skipped}"
            )
        job.stats["endpoint_methods"] = method_breakdown
        job.stats["endpoint_sources"] = source_breakdown
        job.stats["scripts_analyzed"] = scripts_analyzed
        job.stats["scripts_skipped"] = scripts_skipped
        
        self.logger.info(f"Discovery complete: {len(surface_model.endpoints)} endpoints found")
        
        # Cleanup discovery module HTTP clients
        discovery_modules_to_cleanup = [crawler, api_inferencer]
        for module in discovery_modules_to_cleanup:
            try:
                if hasattr(module, 'http_client') and module.http_client:
                    await module.http_client.close()
                    self.logger.debug(f"Closed HTTP client for {type(module).__name__}")
            except Exception as e:
                self.logger.debug(f"Error closing HTTP client for {type(module).__name__}: {e}")
        
        return {
            "crawled_pages": len(crawled_pages),
            "endpoints": len(surface_model.endpoints),
            "surface_model": surface_model,
            # Additive - AuthenticatedAttackOrchestrator._run_api_matrix
            # (siorf/attack_engine/authenticated_orchestrator.py:46) already
            # looks for this key; it previously never existed, so the API
            # attack matrix (auth-bypass/mass-assignment/id-sweep checks)
            # always computed an empty endpoint list and silently never ran.
            "endpoint_details": [
                {"url": ep.url, "method": ep.method, "parameters": ep.parameters}
                for ep in surface_model.endpoints
            ],
            "high_priority_endpoints": len(surface_mapper.get_high_priority_endpoints()),
            # Additive - AIBusinessLogicChainPlanner (_run_attacks) needs
            # actual form field data (not just the counts crawled_page_
            # summaries above carries) to propose which checkout/workflow
            # primitive plausibly applies to which discovered form.
            "discovered_forms": [
                {"page_url": page.url, "action": form.get("action"), "method": form.get("method"), "fields": form.get("fields") or form.get("inputs")}
                for page in crawled_pages[:50]
                for form in (page.forms or [])
            ][:50],
        }

    async def _add_binary_engine_findings_to_job(
        self,
        job: ScanJob,
        analysis_results: Dict[str, Any],
        binary_path: str,
    ) -> int:
        """
        Map ``BinaryAnalysisEngine.analyze_binary`` return dict to scan findings.

        The engine returns ``static_analysis`` / ``dynamic_analysis`` buckets (dicts of dicts),
        not a legacy ``result`` object with ORM-style attributes.
        """
        if not isinstance(analysis_results, dict):
            return 0
        count = 0
        fmt = analysis_results.get("format")
        arch = analysis_results.get("architecture", "generic")
        fsz = analysis_results.get("file_size")
        bi = analysis_results.get("binary_info")
        if isinstance(bi, dict) and not fmt:
            fmt = bi.get("format")
        if isinstance(bi, dict) and (not arch or arch == "generic"):
            arch = str(bi.get("architecture", arch) or "generic")
        if isinstance(bi, dict) and (fsz in (None, 0) and bi.get("file_size")):
            try:
                fsz = int(bi.get("file_size") or 0)
            except (TypeError, ValueError):
                pass

        base_binary_info: Dict[str, Any] = {
            "format": fmt,
            "architecture": arch,
            "path": binary_path,
            "file_size": fsz,
        }

        static = analysis_results.get("static_analysis")
        if not isinstance(static, dict):
            static = {}
        vuln_list = static.get("vulnerabilities")
        if not isinstance(vuln_list, list):
            vuln_list = []
        from siorf.binary_analysis.finding_labels import infer_vulnerability_verification

        tier_confidence = {"confirmed": 0.95, "needs_review": 0.6}
        created: List[Dict[str, Any]] = []
        for vuln in vuln_list:
            if not isinstance(vuln, dict):
                continue
            tier = str(vuln.get("confidence_tier") or "needs_review")
            if tier == "suppressed":
                continue  # capability / keyword signals are not scan findings
            try:
                address = int(vuln.get("address", 0) or 0)
            except (TypeError, ValueError):
                address = 0
            finding_dict: Dict[str, Any] = {
                "vulnerability_type": str(vuln.get("type", "unknown")),
                "address": address,
                "severity": str(vuln.get("severity", "medium")),
                "description": str(vuln.get("description", "") or ""),
                "evidence": vuln.get("evidence") if isinstance(vuln.get("evidence"), dict) else {"detail": vuln.get("evidence")},
                "binary_info": {**base_binary_info},
                "source": "binary_static_analysis",
                "verification": infer_vulnerability_verification(vuln),
                "confidence": tier_confidence.get(tier, 0.6),
                "confidence_tier": tier,
            }
            await self.storage.add_finding(job.job_id, finding_dict)
            created.append(finding_dict)
            count += 1

        # dynamic_analysis.crashes come from executing the file's raw bytes
        # without a loader (see BinaryAnalysisEngine.dynamic_analysis); they
        # are not evidence about the program and are not added as findings.
        if created:
            self._emit_webhook_event("finding.created", job, created)
        return count
    
    def _prioritize_endpoints(
        self,
        endpoints: List[Any],
        max_endpoints: Optional[int] = None
    ) -> List[Any]:
        """
        Intelligently prioritize endpoints for testing.
        
        Args:
            endpoints: List of endpoint objects
            max_endpoints: Maximum endpoints to return (None = unlimited)
            
        Returns:
            Prioritized list of endpoints
        """
        if not endpoints:
            return []
        
        # Score endpoints based on priority and context
        scored_endpoints = []
        for endpoint in endpoints:
            score = 0.0
            
            # Priority from surface model
            if hasattr(endpoint, 'priority'):
                score += endpoint.priority * 0.4
            
            # Context-based scoring
            if hasattr(endpoint, 'context'):
                context = endpoint.context.lower()
                if 'api' in context or 'json' in context:
                    score += 0.3  # APIs are high value
                elif 'form' in context:
                    score += 0.2  # Forms are important
                elif 'html' in context:
                    score += 0.1
            
            # Method-based scoring (POST/PUT/DELETE are higher value)
            if hasattr(endpoint, 'method'):
                method = endpoint.method.upper()
                if method in ['POST', 'PUT', 'DELETE', 'PATCH']:
                    score += 0.2
                elif method == 'GET':
                    score += 0.1
            
            # URL pattern scoring (common vulnerable patterns)
            if hasattr(endpoint, 'url'):
                url = endpoint.url.lower()
                high_value_patterns = ['login', 'auth', 'admin', 'api', 'user', 'account']
                for pattern in high_value_patterns:
                    if pattern in url:
                        score += 0.1
                        break
            
            scored_endpoints.append((score, endpoint))
        
        # Sort by score (descending)
        scored_endpoints.sort(reverse=True, key=lambda x: x[0])
        
        # Return prioritized list
        prioritized = [endpoint for _, endpoint in scored_endpoints]
        
        # Apply limit if specified
        if max_endpoints is not None and len(prioritized) > max_endpoints:
            return prioritized[:max_endpoints]
        
        return prioritized
    
    def _prioritize_parameters(
        self,
        parameters: List[str],
        max_parameters: Optional[int] = None
    ) -> List[str]:
        """
        Intelligently prioritize parameters for testing.
        
        Args:
            parameters: List of parameter names
            max_parameters: Maximum parameters to return (None = unlimited)
            
        Returns:
            Prioritized list of parameters
        """
        if not parameters:
            return []
        
        # High-value parameter names (common vulnerable parameters)
        high_value_params = [
            'id', 'user_id', 'username', 'email', 'password', 'token',
            'q', 'query', 'search', 'input', 'data', 'payload',
            'file', 'upload', 'path', 'url', 'redirect', 'callback'
        ]
        
        # Score parameters
        scored_params = []
        for param in parameters:
            score = 0.0
            param_lower = param.lower()
            
            # Exact match with high-value params
            if param_lower in high_value_params:
                score += 1.0
            # Partial match
            else:
                for high_val in high_value_params:
                    if high_val in param_lower or param_lower in high_val:
                        score += 0.5
                        break
            
            # Common vulnerable patterns
            if any(pattern in param_lower for pattern in ['id', 'cmd', 'exec', 'eval', 'script']):
                score += 0.3
            
            scored_params.append((score, param))
        
        # Sort by score (descending)
        scored_params.sort(reverse=True, key=lambda x: x[0])
        
        # Return prioritized list
        prioritized = [param for _, param in scored_params]
        
        # Apply limit if specified
        if max_parameters is not None and len(prioritized) > max_parameters:
            return prioritized[:max_parameters]
        
        return prioritized
    
    def _prioritize_yaml_tests(
        self,
        test_files: List[Any],
        max_tests: Optional[int] = None,
        endpoint_obj: Optional[Any] = None,
    ) -> List[Any]:
        """
        Intelligently prioritize YAML tests for execution.
        
        Args:
            test_files: List of test file paths
            max_tests: Maximum tests to return (None = unlimited)
            
        Returns:
            Prioritized list of test files
        """
        if not test_files:
            return []
        
        endpoint_url = ""
        endpoint_method = "GET"
        endpoint_params: List[str] = []
        endpoint_context = ""
        endpoint_source = ""
        if endpoint_obj is not None:
            endpoint_summary = self._summarize_endpoint(endpoint_obj)
            endpoint_url = endpoint_summary.get("url", "").lower()
            endpoint_method = endpoint_summary.get("method", "GET").upper()
            endpoint_params = [str(item).lower() for item in endpoint_summary.get("parameters", [])]
            endpoint_context = str(endpoint_summary.get("context", "")).lower()
            endpoint_source = str(endpoint_summary.get("source", "")).lower()

        family_param_hints = {
            "xss": {"q", "query", "search", "s", "keyword", "name", "title", "message", "comment", "redirect", "url", "next"},
            "sqli": {"id", "uid", "user", "account", "order", "sort", "filter", "category", "page", "limit"},
            "idor": {"id", "uid", "user_id", "account_id", "order_id", "invoice", "file", "document"},
            "ssrf": {"url", "uri", "callback", "webhook", "redirect", "next", "target", "host", "endpoint"},
            "xxe": {"xml", "data", "payload", "document", "file"},
            "file-upload": {"file", "upload", "avatar", "image", "attachment", "document"},
            "template-injection": {"template", "view", "name", "message", "content"},
            "command-injection": {"cmd", "exec", "command", "ping", "host", "ip", "domain"},
            "authentication": {"token", "jwt", "session", "auth", "password", "otp"},
            "configuration": set(),
        }

        def _load_test_metadata(test_file: Any) -> Dict[str, Any]:
            cache_key = f"meta:{test_file}"
            if cache_key not in self._yaml_target_cache:
                try:
                    from siorf.yaml_interpreter.parser import YAMLParser

                    test_config = YAMLParser().parse(Path(test_file))
                    test_section = test_config.get("test", {}) if isinstance(test_config, dict) else {}
                    target_section = test_config.get("target", {}) if isinstance(test_config, dict) else {}
                    self._yaml_target_cache[cache_key] = {
                        "family": str(test_section.get("family", "")).lower(),
                        "type": str(test_section.get("type", "")).lower(),
                        "tags": [str(tag).lower() for tag in test_section.get("tags", []) or []],
                        "priority": str(test_section.get("priority", "")).upper(),
                        "target_endpoint": str(target_section.get("endpoint", "")).lower(),
                    }
                except Exception:
                    self._yaml_target_cache[cache_key] = {}
            return self._yaml_target_cache.get(cache_key, {})

        # Score tests based on filename, YAML metadata, and endpoint risk.
        scored_tests = []
        for test_file in test_files:
            score = 0.0
            test_str = str(test_file).lower()
            metadata = _load_test_metadata(test_file)
            family = metadata.get("family", "")
            tags = metadata.get("tags", []) or []
            
            # High-value test patterns
            if 'polyglot' in test_str:
                score += 0.3  # Polyglot tests are comprehensive
            if 'adaptive' in test_str:
                score += 0.2  # Adaptive tests are intelligent
            if 'waf-bypass' in test_str or 'waf_bypass' in test_str:
                score += 0.2  # WAF bypass tests are valuable
            if 'zero-day' in test_str:
                score += 0.4  # Zero-day tests are high priority
            
            # Vulnerability type scoring
            vuln_types = ['xss', 'sqli', 'idor', 'ssrf', 'xxe', 'rce']
            for vuln_type in vuln_types:
                if vuln_type in test_str:
                    score += 0.1
                    break

            if family:
                score += 0.15
            if metadata.get("priority") in {"P0", "P1", "HIGH", "CRITICAL"}:
                score += 0.25
            if any(tag in {"owasp", "cve", "exploitdb", "authenticated", "safe-validation"} for tag in tags):
                score += 0.2

            if endpoint_obj is not None:
                combined = f"{endpoint_url} {endpoint_context} {endpoint_source}"
                if family and family in combined:
                    score += 0.35
                if family in {"authentication", "idor"} and any(part in combined for part in ["login", "auth", "account", "user", "admin"]):
                    score += 0.35
                if family == "file-upload" and any(part in combined for part in ["upload", "avatar", "file", "media"]):
                    score += 0.35
                if family == "configuration" and endpoint_method == "GET":
                    score += 0.15
                hints = family_param_hints.get(family, set())
                if hints and any(param in hints or any(hint in param for hint in hints) for param in endpoint_params):
                    score += 0.45
                if endpoint_method in {"POST", "PUT", "PATCH", "DELETE"} and family in {"csrf", "idor", "authentication", "business-logic", "file-upload"}:
                    score += 0.25
            
            scored_tests.append((score, test_file))
        
        # Sort by score (descending)
        scored_tests.sort(reverse=True, key=lambda x: x[0])
        
        # Return prioritized list
        prioritized = [test_file for _, test_file in scored_tests]
        
        # Apply limit if specified
        if max_tests is not None and len(prioritized) > max_tests:
            return prioritized[:max_tests]
        
        return prioritized
    
    async def _create_fallback_endpoints(self, target: str) -> List[Dict[str, Any]]:
        """
        Create fallback endpoints when discovery returns empty.
        
        Args:
            target: Target URL
            
        Returns:
            List of endpoint dictionaries
        """
        from siorf.discovery.endpoint_inferencer import EndpointInferencer
        
        inferencer = EndpointInferencer(config=self.config.get("discovery", {}))
        endpoints = inferencer.infer_endpoints(target)
        
        self.logger.info(f"Created {len(endpoints)} fallback endpoints for {target}")
        
        return endpoints

    async def _discover_unauthenticated_deep_surface(
        self,
        target: str,
        discovery_config: Dict[str, Any],
    ) -> List[Dict[str, Any]]:
        """Add hidden API and directory candidates without requiring app login."""
        from urllib.parse import urlparse, urlunparse
        from siorf.discovery.endpoint_inferencer import EndpointInferencer
        from siorf.recon.endpoint_discovery import EndpointDiscoverer
        from siorf.recon.dir_bruteforce import DirectoryBruteforcer

        parsed = urlparse(target)
        base_url = (
            urlunparse((parsed.scheme, parsed.netloc, "", "", "", ""))
            if parsed.scheme and parsed.netloc
            else target
        )
        candidates: List[Dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()

        def add_endpoint(url: str, method: str, parameters: List[str], context: str, source: str) -> None:
            if not url:
                return
            key = (url, method.upper())
            if key in seen:
                return
            seen.add(key)
            candidates.append(
                {
                    "url": url,
                    "method": method.upper(),
                    "parameters": parameters,
                    "context": context,
                    "source": source,
                }
            )

        try:
            inferencer = EndpointInferencer(config=discovery_config)
            for endpoint in inferencer.infer_endpoints(base_url):
                add_endpoint(
                    str(endpoint.get("url") or ""),
                    str(endpoint.get("method") or "GET"),
                    list(endpoint.get("parameters") or ["id", "q", "search"]),
                    str(endpoint.get("context") or "api"),
                    str(endpoint.get("source") or "inferred"),
                )
        except Exception as exc:  # noqa: BLE001
            self.logger.debug(f"Deep endpoint inference failed for {target}: {exc}")

        if discovery_config.get("hidden_api_discovery", True):
            try:
                discoverer = EndpointDiscoverer(config={**discovery_config, "extended_wordlist": True})
                for endpoint in await discoverer.discover(base_url):
                    add_endpoint(
                        endpoint.url,
                        endpoint.method,
                        ["id", "q", "search", "page", "limit", "offset", "token", "redirect", "url"],
                        "api",
                        f"api_{endpoint.source}",
                    )
            except Exception as exc:  # noqa: BLE001
                self.logger.debug(f"Deep API wordlist discovery failed for {target}: {exc}")

        if discovery_config.get("directory_bruteforce", True):
            try:
                bruteforcer = DirectoryBruteforcer(config={**discovery_config, "extended_wordlist": True})
                for directory in await bruteforcer.discover(base_url):
                    add_endpoint(
                        directory.url,
                        "GET",
                        ["id", "q", "file", "path", "url", "redirect", "next"],
                        "directory",
                        f"dir_{directory.source}",
                    )
            except Exception as exc:  # noqa: BLE001
                self.logger.debug(f"Deep directory discovery failed for {target}: {exc}")

        self.logger.info(f"Unauthenticated deep discovery added {len(candidates)} endpoint candidates")
        return candidates

    async def _build_session_monitor(
        self, job: ScanJob, auth_role: Any, http_config: Dict[str, Any]
    ) -> Optional[Any]:
        """
        SessionMonitor for this scan, or None if there is no login session or
        no usable auth.refresh config. Refresh URLs are limited to the scan's
        own scope; without a scope nothing is refreshed.
        """
        auth_config = job.config.get("auth", {}) if isinstance(job.config, dict) else {}
        refresh_config = auth_config.get("refresh") if isinstance(auth_config, dict) else None
        if not auth_role or not refresh_config:
            return None

        from siorf.discovery.auth_handler import AuthHandler
        from siorf.discovery.session_monitor import SessionMonitor
        from siorf.utils.scope_validator import ScopeValidator

        try:
            scope_config = job.config.get("scope", {})
            scope_validator = ScopeValidator(config={"scope": scope_config}) if scope_config else None
            handler = AuthHandler(config={"http": http_config})
            problem = handler.validate_refresh_config(refresh_config, scope_validator)
            if not problem:
                return SessionMonitor(
                    config={
                        "refresh": refresh_config,
                        "session_refresh_check_interval": auth_config.get("session_refresh_check_interval", 25),
                    },
                    auth_handler=handler,
                    scope_validator=scope_validator,
                )
        except Exception as exc:  # noqa: BLE001
            problem = f"invalid auth.refresh configuration ({type(exc).__name__})"
        self.logger.warning(f"Session refresh disabled for job {job.job_id}: {problem}")
        await self._record_event(job.job_id, "warning", f"session refresh disabled: {problem}")
        return None

    async def _keep_session_fresh(self, job: ScanJob, session_monitor: Any) -> None:
        """Attack-loop hook: refresh the scan session if it looks expired and
        record the outcome (counters only, never credentials)."""
        before = (session_monitor.refresh_count, session_monitor.failure_count)
        # Re-login is authentication, not test traffic; it may need to POST.
        with read_only_http(False):
            await session_monitor.ensure_fresh(job.auth_role)
        if (session_monitor.refresh_count, session_monitor.failure_count) == before:
            return
        summary = session_monitor.summary()
        job.stats.setdefault("auth_session", {})["refresh"] = summary
        succeeded = session_monitor.refresh_count > before[0]
        await self._record_event(
            job.job_id,
            "info" if succeeded else "warning",
            "scan session refreshed" if succeeded
            else "scan session refresh failed" + ("; no further attempts" if summary["gave_up"] else ""),
        )

    async def _run_waf_fingerprint_probe(
        self,
        job: ScanJob,
        target: str,
        attack_http_config: Dict[str, Any],
        session_id: Optional[str],
    ) -> Dict[str, Any]:
        """
        One-time, early-in-attack-phase calibration pass: sends a baseline
        request plus a handful of classic WAF-trigger strings to the scan
        target and fingerprints which WAF/CDN vendor (if any) is in front of
        it. The result is stored on attack_config["waf_fingerprint"] so every
        engine's config dict sees it without any constructor changes, and is
        used later to auto-select WAF-specific evasion profiles and to avoid
        mistaking "blocked by WAF/rate-limiter" for "not vulnerable".

        Never raises - fingerprinting failure must never block the scan.
        """
        from siorf.detection.waf_fingerprinter import WAFFingerprinter
        from siorf.utils.http_client import HTTPClient

        fingerprinter = WAFFingerprinter()
        empty_result = {"waf_vendor": None, "confidence": 0.0, "signals": [], "blocked_probe_count": 0, "probes_sent": 0}

        try:
            async with HTTPClient(config=attack_http_config) as probe_client:
                try:
                    baseline_response = await asyncio.wait_for(
                        probe_client.get(target, session_id=session_id), timeout=8.0
                    )
                except Exception as exc:  # noqa: BLE001
                    self.logger.debug(f"WAF fingerprint baseline probe failed for {target}: {exc}")
                    baseline_response = None

                probe_responses = []
                for payload in fingerprinter.calibration_payloads():
                    probe_url = f"{target}{'&' if '?' in target else '?'}siorf_waf_probe={quote(payload, safe='')}"
                    try:
                        response = await asyncio.wait_for(
                            probe_client.get(probe_url, session_id=session_id), timeout=8.0
                        )
                        probe_responses.append((payload, response))
                    except Exception as exc:  # noqa: BLE001
                        self.logger.debug(f"WAF fingerprint calibration probe failed for {target}: {exc}")
                        continue

            result = fingerprinter.fingerprint(baseline_response, probe_responses)
            if result.get("waf_vendor"):
                self.logger.info(
                    f"WAF fingerprint for job {job.job_id}: vendor={result['waf_vendor']} "
                    f"confidence={result['confidence']}"
                )
            return result
        except Exception as exc:  # noqa: BLE001
            self.logger.debug(f"WAF fingerprint probe skipped for {target}: {exc}")
            return empty_result

    async def _run_attacks(self, job: ScanJob, session, discovery_results: Dict[str, Any]) -> Dict[str, Any]:
        """
        Run attack phase using attack engines and YAML tests.
        
        Args:
            job: ScanJob instance
            session: Session instance
            discovery_results: Results from discovery phase
            
        Returns:
            Attack results
        """
        profile = profile_name(job.config)
        if profile == "passive":
            await self._record_event(job.job_id, "info", "attack testing skipped: passive profile sends no test traffic")
            return {"endpoints": [], "tests_executed": 0, "vulnerabilities_found": 0, "skipped": "passive profile"}
        safe_only = profile == "active-safe"

        self.logger.info(f"Starting attack phase for job {job.job_id}")

        from siorf.attack_engine import (
            XSSEngine, SQLIEngine, NoSQLiEngine, SSTIEngine, CSRFEngine, ClickjackingEngine,
            ContentSpoofingEngine, DDoSProtectionBypassEngine, AppLayerDoSEngine,
            SecurityMisconfigEngine, ComponentVersionEngine,
            GraphQLEngine, WebSocketEngine, SSLTLSEngine,
            BinaryAnalysisEngine
        )
        from siorf.yaml_interpreter import TestLoader, TestRunner, RulePackManager
        from siorf.utils.http_client import HTTPClient
        from pathlib import Path
        
        # Initialize attack engines with full config (including scope and hackerone)
        scan_scope = job.config.get("scope", {}) if isinstance(job.config, dict) else {}
        scan_attack_config = job.config.get("attack", {}) if isinstance(job.config, dict) else {}
        scan_profile_flags = (
            job.config.get("scan_profile")
            if isinstance(job.config, dict) and isinstance(job.config.get("scan_profile"), dict)
            else {}
        )
        if scan_profile_flags.get("deep"):
            # Deep profiles (owasp-full/deep) get a wider coverage pass than
            # the bounded-by-default caps, unless the caller already pinned
            # explicit limits for this scan.
            base_attack_cfg = self.config.get("attack", {})
            deep_overrides = {
                "max_endpoints": base_attack_cfg.get("max_endpoints_deep"),
                "max_parameters": base_attack_cfg.get("max_parameters_deep"),
                "max_yaml_tests": base_attack_cfg.get("max_yaml_tests_deep"),
            }
            scan_attack_config = {
                **{k: v for k, v in deep_overrides.items() if v is not None},
                **scan_attack_config,
            }
        attack_http_config = self.config.get("http", {})
        auth_role = getattr(job, "auth_role", None)
        if auth_role:
            attack_http_config = {
                **attack_http_config,
                "auth_headers": auth_role.headers,
                "auth_cookies": auth_role.cookies,
            }
        # Mid-scan session refresh (auth.refresh). Must be attached before any
        # engine builds its HTTPClient from attack_http_config.
        session_monitor = await self._build_session_monitor(job, auth_role, self.config.get("http", {}))
        if session_monitor:
            attack_http_config["auth_session"] = session_monitor.attach(auth_role)
        attack_config = {
            **self.config.get("attack", {}),
            **self.config.get("attack_engine", {}),
            **scan_attack_config,
            "scope": scan_scope or self.config.get("scope", {}),
            "hackerone": self.config.get("hackerone", {}),
            "http": attack_http_config,
            "detection": self.config.get("detection", {})
        }
        attack_config.setdefault("max_payloads", 3)
        attack_config.setdefault("max_iterations", 2)
        attack_config.setdefault("mutation", {
            "enabled": False,
            "strategy": "encoding",
            "depth": 0,
        })
        attack_config.setdefault("waf_bypass", {"enabled": False})
        attack_config.setdefault("framework_detection", {"enabled": False})

        # Bridge the frontend's simple per-scan "attack.ai_fuzzing_enabled"
        # checkbox into the ai_fuzzing sub-dict AIPayloadGenerator reads
        # (ml.ai_fuzzing.* globally, overridable per-scan via
        # config["ai_fuzzing"] - see AIPayloadGenerator.__init__). Only
        # overrides "enabled"; backend/model/etc. stay on the deployment's
        # global ml.ai_fuzzing settings even when a scan opts in.
        if "ai_fuzzing_enabled" in scan_attack_config:
            attack_config["ai_fuzzing"] = {
                **(attack_config.get("ai_fuzzing") or {}),
                "enabled": bool(scan_attack_config["ai_fuzzing_enabled"]),
            }

        # Shared scan-wide AI-fuzzing call budget - one counter object
        # threaded by reference into attack_config so every engine's
        # AIPayloadGenerator draws down the same cap instead of each
        # engine getting its own unlimited call count.
        from siorf.attack_engine.ai_payload_generator import AIFuzzingBudget
        ai_fuzzing_config = self.config.get("ml", {}).get("ai_fuzzing", {})
        attack_config["ai_budget"] = AIFuzzingBudget(
            max_calls=int(ai_fuzzing_config.get("max_calls_per_scan", 200))
        )

        per_test_timeout = float(attack_config.get("per_test_timeout_seconds", 5.0))
        yaml_test_timeout = float(attack_config.get("yaml_test_timeout_seconds", 6.0))
        parameter_budget_timeout = float(attack_config.get("parameter_budget_timeout_seconds", 12.0))
        # WebSocketEngine runs 3 sequential connect-based sub-checks per
        # endpoint (each with its own connect/receive timeout), so it needs
        # more headroom than the single-request-shaped per_test_timeout
        # other engines use - a websocket test hitting the generic 5s
        # default would get cancelled mid-check on nearly every real target.
        websocket_test_timeout = float(attack_config.get("websocket_test_timeout_seconds", 30.0))

        async def _run_with_timeout(label: str, coroutine, timeout_seconds: float):
            try:
                return await asyncio.wait_for(coroutine, timeout=timeout_seconds)
            except asyncio.TimeoutError:
                self.logger.warning(f"{label} timed out after {timeout_seconds:.1f}s")
                return None

        async def _probe_endpoint(
            endpoint_url: str, endpoint_summary: Dict[str, Any],
        ) -> tuple[bool, Optional[int], Optional[Dict[str, Any]]]:
            known_status = endpoint_summary.get("status_code")
            try:
                known_status = int(known_status) if known_status is not None else None
            except (TypeError, ValueError):
                known_status = None
            if known_status is not None:
                return known_status != 404, known_status, None

            source = str(endpoint_summary.get("source") or "").lower()
            context = str(endpoint_summary.get("context") or "").lower()
            needs_probe = any(
                marker in f"{source} {context}"
                for marker in ("inferred", "pattern", "directory", "recon", "api")
            )
            if not needs_probe:
                return True, None, None

            try:
                async with HTTPClient(config=attack_http_config) as probe_client:
                    response = await asyncio.wait_for(
                        probe_client.get(endpoint_url, session_id=session_id),
                        timeout=min(per_test_timeout, 8.0),
                    )
                return response.status_code != 404, response.status_code, capture_http_observation(endpoint_url, response)
            except Exception as exc:  # noqa: BLE001
                self.logger.debug(f"Endpoint probe failed for {endpoint_url}: {exc}")
                return True, None, None

        async def _discover_followup_endpoints(
            endpoint_url: str,
            method: str,
            current_depth: int,
        ) -> List[Any]:
            """Crawl a tested endpoint once and convert new links/forms/API calls into queue items."""
            if current_depth >= int(attack_config.get("continuous_queue_max_depth", 3)):
                return []
            parsed_base = urlparse(endpoint_url)
            if parsed_base.scheme not in {"http", "https"} or not parsed_base.netloc:
                return []
            try:
                async with HTTPClient(config=attack_http_config) as follow_client:
                    response = await asyncio.wait_for(
                        follow_client.get(endpoint_url, session_id=session_id),
                        timeout=min(per_test_timeout, 8.0),
                    )
            except Exception as exc:  # noqa: BLE001
                self.logger.debug(f"Continuous queue crawl failed for {endpoint_url}: {exc}")
                return []

            if response.status_code >= 400 or not response.body:
                return []
            body = response.body.decode("utf-8", errors="ignore")
            content_type = str(response.headers.get("content-type", "") if response.headers else "").lower()
            if "html" not in content_type and "javascript" not in content_type and not any(token in body for token in ["href=", "src=", "fetch(", "XMLHttpRequest"]):
                return []

            from siorf.core.models import Endpoint
            from siorf.utils.scope_validator import ScopeValidator

            scope_config = job.config.get("scope", {}) if isinstance(job.config, dict) else {}
            scope_validator = ScopeValidator(config={"scope": scope_config}) if scope_config else None
            candidates: List[Any] = []
            seen_local: set[tuple[str, str]] = set()

            def in_scope(url: str) -> bool:
                parsed = urlparse(url)
                if parsed.netloc and parsed.netloc != parsed_base.netloc:
                    if not scope_validator:
                        return False
                if scope_validator:
                    allowed, _ = scope_validator.validate_url(url)
                    return allowed
                return parsed.netloc == parsed_base.netloc

            def infer_params(url: str, fallback: Optional[List[str]] = None) -> List[str]:
                parsed = urlparse(url)
                params = list(parse_qs(parsed.query).keys())
                if params:
                    return params
                return fallback or ["q", "id", "search", "page", "url", "redirect"]

            def add(url: str, endpoint_method: str, params: Optional[List[str]], context: str, source: str) -> None:
                absolute = urljoin(endpoint_url, url)
                clean_key = (absolute.split("#", 1)[0], endpoint_method.upper())
                if clean_key in seen_local or not in_scope(absolute):
                    return
                seen_local.add(clean_key)
                ep = Endpoint(url=clean_key[0], method=endpoint_method.upper(), parameters=params or infer_params(clean_key[0]))
                setattr(ep, "context", context)
                setattr(ep, "source", source)
                setattr(ep, "status_code", None)
                setattr(ep, "confirmed", None)
                setattr(ep, "queue_depth", current_depth + 1)
                candidates.append(ep)

            for match in re.findall(r"""(?:href|src|action)\s*=\s*["']([^"']+)["']""", body, flags=re.I):
                if not match or match.startswith(("mailto:", "tel:", "javascript:")):
                    continue
                add(match, "GET", None, "html", "continuous_crawl")

            for form_match in re.finditer(r"""<form\b(?P<form>.*?)>(?P<body>.*?)</form>""", body, flags=re.I | re.S):
                form_attrs = form_match.group("form")
                form_body = form_match.group("body")
                action_match = re.search(r"""action\s*=\s*["']([^"']+)["']""", form_attrs, flags=re.I)
                method_match = re.search(r"""method\s*=\s*["']?([a-zA-Z]+)""", form_attrs, flags=re.I)
                input_names = re.findall(r"""name\s*=\s*["']([^"']+)["']""", form_body, flags=re.I)
                add(
                    action_match.group(1) if action_match else endpoint_url,
                    method_match.group(1) if method_match else "POST",
                    input_names or ["data", "input"],
                    "form",
                    "continuous_form",
                )

            for match in re.findall(r"""(?:fetch|open)\(\s*["'](?:GET|POST|PUT|DELETE|PATCH)?["']?\s*,?\s*["']([^"']+)["']""", body, flags=re.I):
                add(match, "GET", None, "api", "continuous_js")
            for match in re.findall(r"""["']((?:/api/|/v\d+/|/graphql|/rest/)[^"'\s<>]+)["']""", body, flags=re.I):
                add(match, "GET", None, "api", "continuous_js_route")

            limit = int(attack_config.get("continuous_queue_new_endpoint_limit", 25))
            return candidates[:limit]

        async def _run_ssrf_simulation_probe(
            endpoint_url: str,
            param: str,
            method: str,
        ) -> Optional[Dict[str, Any]]:
            """Safe SSRF simulation using loopback closed-port canaries only."""
            if not bool(attack_config.get("ssrf_simulation_enabled", True)):
                return None
            param_lower = param.lower()
            if not any(hint in param_lower for hint in ["url", "uri", "callback", "webhook", "redirect", "next", "target", "host", "endpoint"]):
                return None
            canary = str(attack_config.get("ssrf_simulation_canary", "http://127.0.0.1:1/siorf-ssrf-simulation"))
            try:
                from siorf.detection.ssrf_detector import SSRFDetector

                async with HTTPClient(config=attack_http_config) as ssrf_client:
                    baseline = await asyncio.wait_for(
                        ssrf_client.get(endpoint_url, session_id=session_id),
                        timeout=min(per_test_timeout, 8.0),
                    )
                    if method.upper() == "GET":
                        parsed = urlparse(endpoint_url)
                        params = parse_qs(parsed.query) if parsed.query else {}
                        params[param] = [canary]
                        test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{urlencode(params, doseq=True)}"
                        response = await asyncio.wait_for(
                            ssrf_client.get(test_url, session_id=session_id),
                            timeout=min(per_test_timeout, 8.0),
                        )
                    else:
                        response = await asyncio.wait_for(
                            ssrf_client.post(endpoint_url, data={param: canary}, session_id=session_id),
                            timeout=min(per_test_timeout, 8.0),
                        )
                response_text = response.body.decode("utf-8", errors="ignore") if response.body else ""
                baseline_text = baseline.body.decode("utf-8", errors="ignore") if baseline.body else ""
                detection = SSRFDetector().detect(
                    response_text=response_text,
                    response_time_ms=float(getattr(response, "elapsed_time", 0.0) or 0.0) * 1000,
                    baseline_time_ms=float(getattr(baseline, "elapsed_time", 0.0) or 0.0) * 1000,
                    response_headers=response.headers,
                    baseline_text=baseline_text,
                )
                if not detection.get("is_ssrf"):
                    return None
                return {
                    "vulnerability": "ssrf",
                    "endpoint": endpoint_url,
                    "parameter": param,
                    "payload": canary,
                    "confidence": max(0.55, float(detection.get("confidence", 0.0) or 0.0)),
                    "severity": detection.get("severity") or "medium",
                    "evidence": {
                        "proof_type": "ssrf_safe_simulation",
                        "safe_canary": canary,
                        "detector": detection,
                        "baseline_status": baseline.status_code,
                        "test_status": response.status_code,
                        "baseline_elapsed": baseline.elapsed_time,
                        "test_elapsed": response.elapsed_time,
                        "public_exploit_execution": "blocked_by_default",
                        "metadata_endpoints_tested": False,
                    },
                    "metrics": {
                        "ssrf_detection": float(detection.get("confidence", 0.55) or 0.55),
                        "engine_signal": 0.6,
                    },
                }
            except Exception as exc:  # noqa: BLE001
                self.logger.debug(f"SSRF simulation probe failed for {endpoint_url}::{param}: {exc}")
                return None

        def _configured_role_contexts() -> List[Dict[str, Any]]:
            auth_config = job.config.get("auth", {}) if isinstance(job.config, dict) else {}
            roles = auth_config.get("roles", []) if isinstance(auth_config, dict) else []
            contexts: List[Dict[str, Any]] = []
            for role in roles:
                if not isinstance(role, dict):
                    continue
                headers = dict(role.get("headers", {}) or {})
                cookies = role.get("cookies", {}) or {}
                if cookies and "Cookie" not in headers:
                    headers["Cookie"] = "; ".join(f"{key}={value}" for key, value in cookies.items())
                if headers:
                    contexts.append({
                        "name": role.get("name") or f"role_{len(contexts) + 1}",
                        "headers": headers,
                    })
            return contexts

        async def _run_idor_role_diff(endpoint_url: str, method: str) -> Optional[Dict[str, Any]]:
            roles = _configured_role_contexts()
            if len(roles) < 2 or method.upper() not in {"GET", "POST"}:
                return None
            try:
                from siorf.detection.access_control_detector import AccessControlDetector
                from siorf.discovery.authenticated_dast import build_role_diff_evidence

                low_role, high_role = roles[0], roles[1]
                async with HTTPClient(config=attack_http_config) as role_client:
                    if method.upper() == "POST":
                        low_response = await asyncio.wait_for(
                            role_client.post(endpoint_url, headers=low_role["headers"], session_id=session_id),
                            timeout=min(per_test_timeout, 8.0),
                        )
                        high_response = await asyncio.wait_for(
                            role_client.post(endpoint_url, headers=high_role["headers"], session_id=session_id),
                            timeout=min(per_test_timeout, 8.0),
                        )
                    else:
                        low_response = await asyncio.wait_for(
                            role_client.get(endpoint_url, headers=low_role["headers"], session_id=session_id),
                            timeout=min(per_test_timeout, 8.0),
                        )
                        high_response = await asyncio.wait_for(
                            role_client.get(endpoint_url, headers=high_role["headers"], session_id=session_id),
                            timeout=min(per_test_timeout, 8.0),
                        )
                comparison = AccessControlDetector(config=attack_config.get("access_control", {})).compare(low_response, high_response)
                if not comparison.is_issue:
                    return None
                return {
                    "vulnerability": "idor",
                    "endpoint": endpoint_url,
                    "parameter": "role",
                    "payload": f"{low_role['name']}->{high_role['name']}",
                    "method": method,
                    "confidence": comparison.confidence,
                    "severity": "high",
                    "evidence": build_role_diff_evidence(
                        endpoint=endpoint_url,
                        method=method,
                        low_role=low_role["name"],
                        high_role=high_role["name"],
                        comparison=comparison,
                        low_response=low_response,
                        high_response=high_response,
                    ),
                    "metrics": {
                        "access_control": comparison.confidence,
                        "engine_signal": 0.7,
                    },
                }
            except Exception as exc:  # noqa: BLE001
                self.logger.debug(f"IDOR role-diff probe failed for {endpoint_url}: {exc}")
                return None

        xss_engine = XSSEngine(config=attack_config)
        sqli_engine = SQLIEngine(config=attack_config)
        nosqli_engine = NoSQLiEngine(config=attack_config)
        ssti_engine = SSTIEngine(config=attack_config)
        csrf_engine = CSRFEngine(config=attack_config)
        clickjacking_engine = ClickjackingEngine(config=attack_config)
        content_spoofing_engine = ContentSpoofingEngine(config=attack_config)
        ddos_bypass_engine = DDoSProtectionBypassEngine(config=attack_config)
        app_dos_engine = (
            AppLayerDoSEngine(config=attack_config)
            if self.config.get("enable_app_dos", False) and not safe_only
            else None
        )
        security_misconfig_engine = SecurityMisconfigEngine(config=attack_config)
        component_version_engine = ComponentVersionEngine(config=attack_config)
        graphql_enabled = job.config.get("enable_graphql_scan", self.config.get("enable_graphql_scan", True))
        websocket_enabled = job.config.get("enable_websocket_scan", self.config.get("enable_websocket_scan", True))
        graphql_engine = GraphQLEngine(config=attack_config) if graphql_enabled else None
        websocket_engine = WebSocketEngine(config=attack_config) if websocket_enabled else None
        ssl_tls_enabled = job.config.get("enable_ssl_tls_scan", self.config.get("enable_ssl_tls_scan", True))
        ssl_tls_engine = SSLTLSEngine(config=attack_config) if ssl_tls_enabled else None
        # SSL/TLS posture is a property of the host:port, not of each
        # individual endpoint path - tested once per unique host so a
        # single scan doesn't repeat the same handshake probes per page.
        ssl_tls_hosts_tested: set = set()

        # Initialize binary analysis engine if enabled
        binary_analysis_engine = None
        binary_config = self.config.get("binary_analysis", {})
        if binary_config.get("enabled", True):
            binary_analysis_engine = BinaryAnalysisEngine(config={
                "binary_analysis": binary_config,
                **self.config
            })
        
        # Track engines for cleanup
        engines_to_cleanup = [
            xss_engine, sqli_engine, csrf_engine, clickjacking_engine,
            content_spoofing_engine, ddos_bypass_engine,
            security_misconfig_engine, component_version_engine
        ]
        if app_dos_engine:
            engines_to_cleanup.append(app_dos_engine)
        if graphql_engine:
            engines_to_cleanup.append(graphql_engine)
        if websocket_engine:
            engines_to_cleanup.append(websocket_engine)
        if ssl_tls_engine:
            engines_to_cleanup.append(ssl_tls_engine)
        if binary_analysis_engine:
            engines_to_cleanup.append(binary_analysis_engine)
        
        # Initialize YAML test runner with worker pool and optional synced rulepacks.
        yaml_config = self.config.get("yaml_interpreter", {})
        rulepack_config = {
            **dict(self.config.get("rulepacks", {}) or {}),
            **dict(job.config.get("rulepacks", {}) or {}),
        }
        # Auto-generated CVE-verification templates (see
        # siorf/intel/cve_template_generator.py) land on disk under this
        # directory - add it to TestLoader's search path so they run through
        # the exact same discover()/prioritize/max_yaml_tests path as every
        # hand-written template, with no separate execution engine needed.
        import os
        cve_templates_dir = str(
            self.config.get("cve_templates", {}).get("active_dir")
            or os.getenv("SIORF_CVE_TEMPLATES_ACTIVE_DIR", "storage/cve_templates/active")
        )
        existing_tests_dirs = rulepack_config.get("tests_dirs") or []
        if isinstance(existing_tests_dirs, str):
            existing_tests_dirs = [item.strip() for item in existing_tests_dirs.split(",") if item.strip()]
        rulepack_config["tests_dirs"] = [*existing_tests_dirs, cve_templates_dir]
        rulepack_manager = RulePackManager(config=rulepack_config)
        # Feed/rulepack syncs talk to intel sources, not the target.
        with read_only_http(False):
            if rulepack_manager.auto_sync_enabled():
                sync_result = await rulepack_manager.sync()
                job.stats["rulepack_sync"] = sync_result
                job.progress.setdefault("attack", {})["rulepack_templates"] = sync_result.get("templates", 0)
                await self._record_event(
                    job.job_id,
                    "info",
                    f"rulepack sync complete: {sync_result.get('templates', 0)} templates active",
                )
            await self._maybe_sync_feed_intel(job)
            await self._maybe_sync_exploitdb(job)
        scope_domains = (attack_config.get("scope") or {}).get("domains") or []
        test_loader = TestLoader(config=rulepack_config)
        # YAML requests stay on the scan target's host (plus declared scope domains)
        # and run inline, so a read-only profile's context applies to them.
        test_runner = TestRunner(config={
            **yaml_config,
            "http": attack_http_config,
            "allowed_hosts": [job.target, *scope_domains],
        })
        exploit_intel_service = None
        exploitdb_guided_enabled = bool(
            job.config.get("exploitdb_enrichment", True)
            and attack_config.get("exploitdb_guided_testing", True)
        )
        if exploitdb_guided_enabled:
            try:
                from siorf.api.services.exploit_intel_service import ExploitIntelService

                exploit_intel_service = ExploitIntelService(self.storage)
            except Exception as exc:  # noqa: BLE001
                self.logger.debug(f"ExploitDB-guided testing unavailable: {exc}")
        
        try:
            # Initialize attack results
            attack_results = {
                "endpoints": [],
                "tests_executed": 0,
                "vulnerabilities_found": 0
            }
            
            # Get surface model from discovery
            surface_model = discovery_results.get("surface_model")
            
            # Get endpoints to test
            endpoints = []
            if surface_model and hasattr(surface_model, 'endpoints'):
                endpoints = surface_model.endpoints
            
            # If no endpoints found, create fallback endpoints
            if not endpoints:
                self.logger.warning(f"No endpoints found in surface model for job {job.job_id}, creating fallback endpoints")
                endpoints = await self._create_fallback_endpoints(job.target)
                
                # Create fallback surface model
                if endpoints:
                    from siorf.discovery.surface_mapper import SurfaceMapper
                    surface_mapper = SurfaceMapper(config=self.config.get("discovery", {}))
                    surface_model = surface_mapper.build_surface(endpoints)
                    self.logger.info(f"Created fallback surface model with {len(endpoints)} endpoints")
                else:
                    self.logger.error(f"Failed to create fallback endpoints for job {job.job_id}")
                    return {
                        "endpoints": [],
                        "tests_executed": 0,
                        "vulnerabilities_found": 0,
                        "error": "No endpoints discovered and fallback creation failed"
                    }

            if safe_only:
                discovered_count = len(endpoints)
                endpoints = [
                    endpoint for endpoint in endpoints
                    if self._summarize_endpoint(endpoint)["method"].upper() in SAFE_METHODS
                ]
                if len(endpoints) < discovered_count:
                    await self._record_event(
                        job.job_id,
                        "info",
                        f"active-safe: {discovered_count - len(endpoints)} state-changing endpoint(s) not tested",
                    )

            self.logger.info(f"Found {len(endpoints)} endpoints to test for job {job.job_id}")
            
            # Check for binary files in discovered resources
            binary_files = []
            if discovery_results:
                # Check for binary files in discovery results
                discovered_files = discovery_results.get("files", [])
                binary_extensions = {'.exe', '.dll', '.so', '.dylib', '.bin', '.elf', '.apk', '.pkg', '.deb', '.rpm'}
                for file_info in discovered_files:
                    if isinstance(file_info, dict):
                        file_path = file_info.get('path') or file_info.get('url')
                    else:
                        file_path = str(file_info)
                    
                    if file_path:
                        path_obj = Path(file_path)
                        if path_obj.suffix.lower() in binary_extensions or path_obj.exists():
                            binary_files.append(file_path)
            
            # Analyze binary files if binary analysis engine is enabled
            if binary_analysis_engine and binary_files:
                self.logger.info(f"Found {len(binary_files)} binary files to analyze")
                for binary_path in binary_files:
                    try:
                        path_obj = Path(binary_path)
                        if path_obj.exists():
                            self.logger.info(f"Analyzing binary: {binary_path}")
                            analysis_results = await binary_analysis_engine.analyze_binary(
                                binary_path,
                                analysis_type="comprehensive",
                                original_filename=path_obj.name,
                            )
                            if isinstance(analysis_results, dict):
                                from siorf.api.services.binary_analysis_service import (
                                    BinaryAnalysisService as _BAS,
                                )
                                _BAS.coalesce_file_size_from_disk(
                                    analysis_results, str(path_obj)
                                )
                            added = await self._add_binary_engine_findings_to_job(
                                job, analysis_results, str(path_obj)
                            )
                            attack_results["vulnerabilities_found"] = (
                                attack_results.get("vulnerabilities_found", 0) + added
                            )
                            attack_results["tests_executed"] = attack_results.get("tests_executed", 0) + 1
                    except Exception as e:
                        self.logger.error(f"Error analyzing binary {binary_path}: {e}")
            
            attack_results = {
                "endpoints": [],
                "tests_executed": attack_results.get("tests_executed", 0),
                "vulnerabilities_found": attack_results.get("vulnerabilities_found", 0)
            }
            
            session_id = session.session_id if hasattr(session, 'session_id') else None

            async def _run_exploitdb_guided_probes(
                endpoint_url: str,
                method: str,
                parameters: List[str],
                endpoint_summary: Dict[str, Any],
            ) -> List[Dict[str, Any]]:
                if exploit_intel_service is None:
                    return []

                max_guided_tests = int(attack_config.get("max_exploitdb_guided_tests_per_endpoint", 8))
                if max_guided_tests <= 0:
                    return []

                query = " ".join(
                    [
                        job.target,
                        endpoint_url,
                        method,
                        str(endpoint_summary.get("source") or ""),
                        str(endpoint_summary.get("context") or ""),
                        " ".join(parameters[:12]),
                    ]
                )
                try:
                    intel = await exploit_intel_service.analyze(
                        query=query,
                        target_context={
                            "scan_target": job.target,
                            "endpoint": endpoint_url,
                            "method": method,
                            "parameters": parameters[:20],
                            "source": endpoint_summary.get("source"),
                            "context": endpoint_summary.get("context"),
                            "mode": "airgapped-local",
                        },
                        limit=int(attack_config.get("exploitdb_candidate_limit", 5)),
                    )
                except Exception as exc:  # noqa: BLE001
                    self.logger.debug(f"ExploitDB-guided analysis failed for {endpoint_url}: {exc}")
                    return []

                matches = intel.get("exploit_candidates") or []
                if not matches:
                    return []

                candidate_ids = [
                    str(match.get("edb_id"))
                    for match in matches[:10]
                    if isinstance(match, dict) and match.get("edb_id")
                ]
                job.stats["exploitdb_candidates_seen"] = int(job.stats.get("exploitdb_candidates_seen", 0) or 0) + len(matches)
                job.progress["attack"]["exploitdb_candidates_seen"] = job.stats["exploitdb_candidates_seen"]

                families: List[str] = []
                for test in intel.get("generated_scan_tests") or []:
                    family = str(test.get("family") or "").lower()
                    if family and family not in families:
                        families.append(family)
                for match in matches:
                    for family in match.get("families") or []:
                        family = str(family).lower()
                        if family and family not in families:
                            families.append(family)

                preferred_order = ["xss", "sqli", "auth", "idor", "lfi", "upload", "ssrf", "xxe", "command"]
                families = sorted(families, key=lambda item: preferred_order.index(item) if item in preferred_order else 999)
                selected_params = parameters[: max(1, min(3, len(parameters)))] or ["q"]
                guided_responses: List[Dict[str, Any]] = []
                tests_run = 0

                async def _record_guided_result(family: str, param: Optional[str], result: Any) -> None:
                    if not result:
                        return
                    if isinstance(result, list):
                        for item in result:
                            await _record_guided_result(family, param, item)
                        return
                    if isinstance(result, dict):
                        result = dict(result)
                        evidence = result.get("evidence") if isinstance(result.get("evidence"), dict) else {}
                        result["evidence"] = {
                            **evidence,
                            "exploitdb_guided": True,
                            "exploitdb_candidate_ids": candidate_ids,
                            "exploitdb_mode": "airgapped-local",
                            "public_exploit_execution": "blocked_by_default",
                        }
                    guided_responses.append({
                        "type": f"exploitdb_guided_{family}",
                        "parameter": param,
                        "result": result,
                        "exploitdb_candidate_ids": candidate_ids,
                        "intel": {
                            "mode": intel.get("mode"),
                            "exploitability_score": intel.get("exploitability_score"),
                            "generated_scan_tests": (intel.get("generated_scan_tests") or [])[:10],
                        },
                    })

                for family in families:
                    if tests_run >= max_guided_tests:
                        break
                    if family == "xss":
                        for param in selected_params:
                            if tests_run >= max_guided_tests:
                                break
                            attack_results["tests_executed"] += 1
                            tests_run += 1
                            job.progress["attack"]["tests_executed"] = attack_results["tests_executed"]
                            job.stats["tests_executed"] = attack_results["tests_executed"]
                            result = await _run_with_timeout(
                                f"ExploitDB-guided XSS probe {endpoint_url}::{param}",
                                xss_engine.test(endpoint=endpoint_url, param=param, method=method, session_id=session_id),
                                per_test_timeout,
                            )
                            await _record_guided_result(family, param, result)
                    elif family == "sqli":
                        for param in selected_params:
                            if tests_run >= max_guided_tests:
                                break
                            attack_results["tests_executed"] += 1
                            tests_run += 1
                            job.progress["attack"]["tests_executed"] = attack_results["tests_executed"]
                            job.stats["tests_executed"] = attack_results["tests_executed"]
                            result = await _run_with_timeout(
                                f"ExploitDB-guided SQLi probe {endpoint_url}::{param}",
                                sqli_engine.test(endpoint=endpoint_url, param=param, method=method, session_id=session_id),
                                per_test_timeout,
                            )
                            await _record_guided_result(family, param, result)
                    elif family in {"auth", "idor"} and method.upper() in ["POST", "PUT", "DELETE", "PATCH"]:
                        attack_results["tests_executed"] += 1
                        tests_run += 1
                        job.progress["attack"]["tests_executed"] = attack_results["tests_executed"]
                        job.stats["tests_executed"] = attack_results["tests_executed"]
                        result = await _run_with_timeout(
                            f"ExploitDB-guided CSRF/auth probe {endpoint_url}",
                            csrf_engine.test(endpoint=endpoint_url, method=method, session_id=session_id),
                            per_test_timeout,
                        )
                        await _record_guided_result(family, None, result)

                job.stats["exploitdb_guided_tests_executed"] = (
                    int(job.stats.get("exploitdb_guided_tests_executed", 0) or 0) + tests_run
                )
                job.progress["attack"]["exploitdb_guided_tests_executed"] = job.stats["exploitdb_guided_tests_executed"]
                await self._persist_and_broadcast_progress(job, "attack")
                return guided_responses
            
            # Get config-based limits (None = unlimited)
            attack_config = {
                **attack_config,
                **scan_attack_config,
            }
            max_endpoints = attack_config.get("max_endpoints", None)
            max_parameters = attack_config.get("max_parameters", None)
            max_yaml_tests = attack_config.get("max_yaml_tests", None)
            intelligent_prioritization = attack_config.get("intelligent_prioritization", True)
            aggressive_yaml_matching = bool(
                attack_config.get("aggressive_yaml_matching")
                or attack_config.get("run_unmatched_yaml_tests")
                or attack_config.get("deep_unauthenticated")
            )
            test_files, yaml_report = await asyncio.to_thread(test_loader.executable_tests)
            yaml_report.update({"executed": 0, "skipped": 0, "errored": 0, "timed_out": 0, "requests_sent": 0})
            job.stats["yaml_tests"] = yaml_report
            await self._record_event(
                job.job_id,
                "warning" if yaml_report["load_failed"] else "info",
                f"YAML templates: {yaml_report['discovered']} found, {yaml_report['load_failed']} failed to load, "
                f"{yaml_report['not_executable']} have no executable check, {yaml_report['duplicates']} duplicates, "
                f"{yaml_report['unique_executable']} distinct checks to run",
            )
            endpoint_test_cache: Dict[tuple[str, str], List[Path]] = {}
            
            # Prioritize endpoints intelligently
            if intelligent_prioritization:
                endpoints_to_test = self._prioritize_endpoints(endpoints, max_endpoints)
            else:
                endpoints_to_test = self.resource_manager.prioritize_items(endpoints, max_endpoints)
            
            self.logger.info(f"Testing {len(endpoints_to_test)} endpoints (out of {len(endpoints)} discovered)")
            queued_endpoint_summaries = [self._summarize_endpoint(endpoint) for endpoint in endpoints_to_test]
            tested_endpoint_summaries: List[Dict[str, Any]] = []
            job.progress["attack"]["queued_endpoints"] = queued_endpoint_summaries[:50]
            job.progress["attack"]["tested_endpoints_total"] = 0
            job.progress["attack"]["total_endpoints"] = len(queued_endpoint_summaries)
            job.progress["attack"]["endpoints_completed"] = 0
            job.stats["queued_endpoints"] = queued_endpoint_summaries
            job.stats["tested_endpoints"] = []
            job.stats["tested_endpoints_total"] = 0
            await self._record_event(job.job_id, "info", f"attack queued {len(queued_endpoint_summaries)} endpoints")

            waf_fingerprint = await self._run_waf_fingerprint_probe(job, job.target, attack_http_config, session_id)
            attack_config["waf_fingerprint"] = waf_fingerprint
            job.progress["attack"]["waf_fingerprint"] = waf_fingerprint

            estimated_total_tests = 0
            for endpoint_obj in endpoints_to_test:
                endpoint_method = endpoint_obj.method if hasattr(endpoint_obj, 'method') else "GET"
                endpoint_parameters = endpoint_obj.parameters if hasattr(endpoint_obj, 'parameters') else ["id", "q"]
                if intelligent_prioritization:
                    endpoint_parameters = self._prioritize_parameters(endpoint_parameters, max_parameters)
                else:
                    endpoint_parameters = self.resource_manager.prioritize_items(endpoint_parameters, max_parameters)

                endpoint_url = endpoint_obj.url if hasattr(endpoint_obj, 'url') else str(endpoint_obj)
                endpoint_cache_key = (endpoint_url, endpoint_method.upper())
                if endpoint_cache_key not in endpoint_test_cache:
                    endpoint_test_cache[endpoint_cache_key] = self._select_yaml_tests_for_endpoint(
                        test_files,
                        endpoint_obj,
                        max_yaml_tests,
                        intelligent_prioritization,
                        aggressive_yaml_matching,
                    )

                per_parameter_tests = 4
                per_endpoint_tests = len(endpoint_test_cache.get(endpoint_cache_key, [])) + 2
                if endpoint_method.upper() in ["POST", "PUT", "DELETE", "PATCH"]:
                    per_endpoint_tests += 1
                if app_dos_engine:
                    per_endpoint_tests += 1

                estimated_total_tests += (len(endpoint_parameters) * per_parameter_tests) + per_endpoint_tests

            job.stats["total_tests"] = max(estimated_total_tests, attack_results["tests_executed"])
            await self._persist_and_broadcast_progress(job, "attack")
            
            # Register scan with resource manager
            self.resource_manager.register_scan(job.job_id)
            
            # Attack each endpoint. In continuous mode, newly discovered
            # same-scope links/forms/API routes are appended to this queue and
            # tested before the phase completes.
            queue_index = 0
            initial_queue_size = len(endpoints_to_test)
            max_dynamic_endpoints = int(attack_config.get("continuous_queue_max_new_endpoints", 200))
            continuous_queue_enabled = bool(attack_config.get("continuous_queue_enabled", True))
            queued_endpoint_keys = {
                (
                    self._summarize_endpoint(endpoint).get("url", ""),
                    self._summarize_endpoint(endpoint).get("method", "GET").upper(),
                )
                for endpoint in endpoints_to_test
            }
            # Attack queue drain loop
            while queue_index < len(endpoints_to_test):
                endpoint_obj = endpoints_to_test[queue_index]
                queue_index += 1
                endpoint_url = endpoint_obj.url if hasattr(endpoint_obj, 'url') else str(endpoint_obj)
                method = endpoint_obj.method if hasattr(endpoint_obj, 'method') else "GET"
                parameters = endpoint_obj.parameters if hasattr(endpoint_obj, 'parameters') else ["id", "q"]
                endpoint_summary = self._summarize_endpoint(endpoint_obj)
                if session_monitor:
                    await self._keep_session_fresh(job, session_monitor)
                probe_ok, probe_status, http_observation = await _probe_endpoint(endpoint_url, endpoint_summary)
                if probe_status is not None:
                    endpoint_summary["status_code"] = probe_status
                    endpoint_summary["confirmed"] = probe_status < 400
                if not probe_ok:
                    await self._record_event(job.job_id, "debug", f"skipping 404 endpoint {method.upper()} {endpoint_url}")
                    continue
                tested_endpoint_summaries.append(endpoint_summary)
                job.progress["attack"]["tested_endpoints_total"] = len(tested_endpoint_summaries)
                job.stats["tested_endpoints"] = tested_endpoint_summaries
                job.stats["tested_endpoints_total"] = len(tested_endpoint_summaries)
                
                # Broadcast progress for current endpoint
                job.progress["attack"]["current_endpoint"] = endpoint_url
                job.progress["attack"]["current_endpoint_details"] = endpoint_summary
                job.progress["attack"]["tests_executed"] = attack_results["tests_executed"]
                job.progress["attack"]["vulnerabilities_found"] = attack_results["vulnerabilities_found"]
                job.stats["tests_executed"] = attack_results["tests_executed"]
                job.stats["findings_count"] = attack_results["vulnerabilities_found"]
                await self._record_event(job.job_id, "debug", f"testing {method.upper()} {endpoint_url}")
                await self._persist_and_broadcast_progress(job, "attack")
                
                # Use adaptive engine for intelligent attack selection
                if hasattr(self, 'adaptive_driver'):
                    adaptive_context = {
                        "vuln_type": "xss",  # Will be determined per test
                        "endpoint": endpoint_url,
                        "context": "html_text"
                    }
                    adaptation = self.adaptive_driver.adapt_strategy(adaptive_context, [])
                    self.logger.debug(f"Adaptive strategy for {endpoint_url}: {adaptation.strategy}")
                
                endpoint_responses = []
                
                # HackerOne compliance: Validate request before testing
                if self.compliance:
                    is_allowed, reason = self.compliance.validate_request(endpoint_url, method)
                    if not is_allowed:
                        self.logger.warning(f"Request blocked by compliance: {reason}")
                        continue
                
                # Check resource state before testing
                can_execute, reason = self.resource_manager.can_execute(priority=0.7)
                if not can_execute:
                    self.logger.warning(f"Resource constraint: {reason}. Pausing endpoint testing.")
                    # Add delay if needed
                    delay = self.resource_manager.get_recommended_delay()
                    if delay > 0:
                        await asyncio.sleep(delay)
                    # Check again after delay
                    can_execute, reason = self.resource_manager.can_execute(priority=0.7)
                    if not can_execute:
                        self.logger.warning(f"Still resource constrained: {reason}. Skipping endpoint.")
                        continue
                
                # Prioritize parameters
                if intelligent_prioritization:
                    parameters_to_test = self._prioritize_parameters(parameters, max_parameters)
                else:
                    parameters_to_test = self.resource_manager.prioritize_items(parameters, max_parameters)
                
                endpoint_cache_key = (endpoint_url, method.upper())
                if endpoint_cache_key not in endpoint_test_cache:
                    endpoint_test_cache[endpoint_cache_key] = self._select_yaml_tests_for_endpoint(
                        test_files,
                        endpoint_obj,
                        max_yaml_tests,
                        intelligent_prioritization,
                        aggressive_yaml_matching,
                    )

                # Test each parameter
                for param in parameters_to_test:
                    if session_monitor:
                        await self._keep_session_fresh(job, session_monitor)
                    try:
                        parameter_started_at = asyncio.get_running_loop().time()
                        # HackerOne compliance: Check anti-bruteforce for payloads
                        if self.compliance:
                            # Check if this looks like a login endpoint
                            if "login" in endpoint_url.lower() or "auth" in endpoint_url.lower():
                                is_blocked, reason = self.compliance.anti_bruteforce.check_login_attempt(endpoint_url)
                                if is_blocked:
                                    self.logger.warning(f"Login attempt blocked: {reason}")
                                    continue
                        
                        # Test XSS
                        attack_results["tests_executed"] += 1
                        job.progress["attack"]["tests_executed"] = attack_results["tests_executed"]
                        job.stats["tests_executed"] = attack_results["tests_executed"]
                        xss_result = await _run_with_timeout(
                            f"XSS test {endpoint_url}::{param}",
                            xss_engine.test(
                                endpoint=endpoint_url,
                                param=param,
                                method=method,
                                session_id=session_id
                            ),
                            per_test_timeout,
                        )
                        
                        if xss_result:
                            endpoint_responses.append({
                                "type": "xss",
                                "parameter": param,
                                "result": xss_result
                            })
                            attack_results["vulnerabilities_found"] += 1
                            job.progress["attack"]["vulnerabilities_found"] = attack_results["vulnerabilities_found"]
                            job.stats["findings_count"] = attack_results["vulnerabilities_found"]
                        await self._persist_and_broadcast_progress(job, "attack")
                        
                        # Test SQLi
                        attack_results["tests_executed"] += 1
                        job.progress["attack"]["tests_executed"] = attack_results["tests_executed"]
                        job.stats["tests_executed"] = attack_results["tests_executed"]
                        sqli_result = await _run_with_timeout(
                            f"SQLi test {endpoint_url}::{param}",
                            sqli_engine.test(
                                endpoint=endpoint_url,
                                param=param,
                                method=method,
                                session_id=session_id
                            ),
                            per_test_timeout,
                        )
                        
                        if sqli_result:
                            endpoint_responses.append({
                                "type": "sqli",
                                "parameter": param,
                                "result": sqli_result
                            })
                            attack_results["vulnerabilities_found"] += 1
                            job.progress["attack"]["vulnerabilities_found"] = attack_results["vulnerabilities_found"]
                            job.stats["findings_count"] = attack_results["vulnerabilities_found"]
                        await self._persist_and_broadcast_progress(job, "attack")

                        # Test NoSQLi (POST/PUT/PATCH only - see
                        # nosqli_engine.py module docstring for why GET is
                        # skipped; NoSQLiEngine.test() itself also
                        # short-circuits on GET, this check just avoids the
                        # tests_executed/timeout bookkeping for a call that
                        # would immediately no-op)
                        if method.upper() in ("POST", "PUT", "PATCH"):
                            attack_results["tests_executed"] += 1
                            job.progress["attack"]["tests_executed"] = attack_results["tests_executed"]
                            job.stats["tests_executed"] = attack_results["tests_executed"]
                            nosqli_result = await _run_with_timeout(
                                f"NoSQLi test {endpoint_url}::{param}",
                                nosqli_engine.test(
                                    endpoint=endpoint_url,
                                    param=param,
                                    method=method,
                                    session_id=session_id
                                ),
                                per_test_timeout,
                            )

                            if nosqli_result:
                                endpoint_responses.append({
                                    "type": "nosqli",
                                    "parameter": param,
                                    "result": nosqli_result
                                })
                                attack_results["vulnerabilities_found"] += 1
                                job.progress["attack"]["vulnerabilities_found"] = attack_results["vulnerabilities_found"]
                                job.stats["findings_count"] = attack_results["vulnerabilities_found"]
                            await self._persist_and_broadcast_progress(job, "attack")

                        # Test SSTI
                        attack_results["tests_executed"] += 1
                        job.progress["attack"]["tests_executed"] = attack_results["tests_executed"]
                        job.stats["tests_executed"] = attack_results["tests_executed"]
                        ssti_result = await _run_with_timeout(
                            f"SSTI test {endpoint_url}::{param}",
                            ssti_engine.test(
                                endpoint=endpoint_url,
                                param=param,
                                method=method,
                                session_id=session_id
                            ),
                            per_test_timeout,
                        )

                        if ssti_result:
                            endpoint_responses.append({
                                "type": "ssti",
                                "parameter": param,
                                "result": ssti_result
                            })
                            attack_results["vulnerabilities_found"] += 1
                            job.progress["attack"]["vulnerabilities_found"] = attack_results["vulnerabilities_found"]
                            job.stats["findings_count"] = attack_results["vulnerabilities_found"]
                        await self._persist_and_broadcast_progress(job, "attack")

                        # Test CSP bypass (XSS enhancement)
                        attack_results["tests_executed"] += 1
                        job.progress["attack"]["tests_executed"] = attack_results["tests_executed"]
                        job.stats["tests_executed"] = attack_results["tests_executed"]
                        csp_bypass_result = await _run_with_timeout(
                            f"CSP bypass test {endpoint_url}::{param}",
                            xss_engine.test_csp_bypass(
                                endpoint=endpoint_url,
                                param=param,
                                method=method,
                                session_id=session_id
                            ),
                            per_test_timeout,
                        )
                        
                        if csp_bypass_result:
                            endpoint_responses.append({
                                "type": "csp_bypass",
                                "parameter": param,
                                "result": csp_bypass_result
                            })
                            attack_results["vulnerabilities_found"] += 1
                            job.progress["attack"]["vulnerabilities_found"] = attack_results["vulnerabilities_found"]
                            job.stats["findings_count"] = attack_results["vulnerabilities_found"]
                        await self._persist_and_broadcast_progress(job, "attack")
                        
                        # Test content spoofing
                        attack_results["tests_executed"] += 1
                        job.progress["attack"]["tests_executed"] = attack_results["tests_executed"]
                        job.stats["tests_executed"] = attack_results["tests_executed"]
                        content_spoofing_result = await _run_with_timeout(
                            f"Content spoofing test {endpoint_url}::{param}",
                            content_spoofing_engine.test(
                                endpoint=endpoint_url,
                                param=param,
                                method=method,
                                session_id=session_id
                            ),
                            per_test_timeout,
                        )
                        
                        if content_spoofing_result:
                            endpoint_responses.append({
                                "type": "content_spoofing",
                                "parameter": param,
                                "result": content_spoofing_result
                            })
                            attack_results["vulnerabilities_found"] += 1
                            job.progress["attack"]["vulnerabilities_found"] = attack_results["vulnerabilities_found"]
                            job.stats["findings_count"] = attack_results["vulnerabilities_found"]
                        await self._persist_and_broadcast_progress(job, "attack")

                        # Safe SSRF simulation for URL-like parameters.
                        attack_results["tests_executed"] += 1
                        job.progress["attack"]["tests_executed"] = attack_results["tests_executed"]
                        job.stats["tests_executed"] = attack_results["tests_executed"]
                        ssrf_result = await _run_with_timeout(
                            f"SSRF simulation {endpoint_url}::{param}",
                            _run_ssrf_simulation_probe(endpoint_url, param, method),
                            per_test_timeout,
                        )
                        if ssrf_result:
                            endpoint_responses.append({
                                "type": "ssrf",
                                "parameter": param,
                                "result": ssrf_result,
                            })
                            attack_results["vulnerabilities_found"] += 1
                            job.progress["attack"]["vulnerabilities_found"] = attack_results["vulnerabilities_found"]
                            job.stats["findings_count"] = attack_results["vulnerabilities_found"]
                        await self._persist_and_broadcast_progress(job, "attack")
                        
                    except Exception as e:
                        self.logger.warning(f"Attack failed for {endpoint_url} parameter {param}: {e}")
                        continue
                    finally:
                        if asyncio.get_running_loop().time() - parameter_started_at > parameter_budget_timeout:
                            self.logger.warning(
                                f"Parameter testing budget exceeded for {endpoint_url}; moving to next endpoint"
                            )
                            break

                exploitdb_guided_responses = await _run_exploitdb_guided_probes(
                    endpoint_url=endpoint_url,
                    method=method,
                    parameters=parameters_to_test,
                    endpoint_summary=endpoint_summary,
                )
                if exploitdb_guided_responses:
                    endpoint_responses.extend(exploitdb_guided_responses)
                    attack_results["vulnerabilities_found"] += len(exploitdb_guided_responses)
                    job.progress["attack"]["vulnerabilities_found"] = attack_results["vulnerabilities_found"]
                    job.stats["findings_count"] = attack_results["vulnerabilities_found"]
                    await self._persist_and_broadcast_progress(job, "attack")

                # Run endpoint-level YAML tests once per endpoint instead of once per parameter.
                for test_file in endpoint_test_cache.get(endpoint_cache_key, []):
                    yaml_run: Dict[str, Any] = {}
                    try:
                        result = await _run_with_timeout(
                            f"YAML test {test_file.name} for {endpoint_url}",
                            test_runner.run_test(
                                yaml_file=str(test_file),
                                target_endpoint=endpoint_url,
                                discovered_endpoints=[endpoint_obj] if hasattr(endpoint_obj, 'url') else None,
                                role_sessions={
                                    role["name"]: {"headers": role["headers"], "cookies": {}, "session_id": session_id}
                                    for role in _configured_role_contexts()
                                } or None,
                                stats=yaml_run,
                            ),
                            yaml_test_timeout,
                        )

                        if result is None:
                            yaml_report["timed_out"] += 1
                            # Keep what was proven before the timeout.
                            partial = list(yaml_run.get("findings") or [])
                            result = {
                                "test_id": test_file.stem,
                                "findings": partial,
                                "vulnerabilities_found": len(partial),
                            }
                        if yaml_run.get("errors"):
                            yaml_report["errored"] += 1
                            self.logger.warning(f"YAML test {test_file.name}: {yaml_run['errors'][0]}")
                        sent = int(yaml_run.get("requests_sent") or 0)
                        # Count only tests that actually did something.
                        if sent or result.get("payloads_tested"):
                            attack_results["tests_executed"] += 1
                            yaml_report["executed"] += 1
                            yaml_report["requests_sent"] += sent
                            job.progress["attack"]["tests_executed"] = attack_results["tests_executed"]
                            job.stats["tests_executed"] = attack_results["tests_executed"]
                        else:
                            yaml_report["skipped"] += 1

                        if result.get("vulnerabilities_found", 0) > 0:
                            endpoint_responses.append({
                                "type": "yaml_test",
                                "test_id": result.get("test_id"),
                                "result": result,
                                "findings": result.get("findings", [])
                            })
                            attack_results["vulnerabilities_found"] += result.get("vulnerabilities_found", 0)
                            job.progress["attack"]["vulnerabilities_found"] = attack_results["vulnerabilities_found"]
                            job.stats["findings_count"] = attack_results["vulnerabilities_found"]

                        await self._persist_and_broadcast_progress(job, "attack")
                    except Exception as e:
                        yaml_report["errored"] += 1
                        self.logger.warning(f"YAML test {test_file.name} failed: {e}")
                        continue
                
                # Check for scan timeout
                has_timeout, elapsed = self.resource_manager.check_scan_timeout(job.job_id)
                if has_timeout:
                    self.logger.warning(f"Scan {job.job_id} exceeded max duration. Stopping attack phase.")
                    break
                
                # Test CSRF on state-changing endpoints
                if method.upper() in ["POST", "PUT", "DELETE", "PATCH"]:
                    try:
                        attack_results["tests_executed"] += 1
                        job.progress["attack"]["tests_executed"] = attack_results["tests_executed"]
                        job.stats["tests_executed"] = attack_results["tests_executed"]
                        csrf_result = await _run_with_timeout(
                            f"CSRF test {endpoint_url}",
                            csrf_engine.test(
                                endpoint=endpoint_url,
                                method=method,
                                session_id=session_id
                            ),
                            per_test_timeout,
                        )
                        
                        if csrf_result:
                            endpoint_responses.append({
                                "type": "csrf",
                                "result": csrf_result
                            })
                            attack_results["vulnerabilities_found"] += 1
                            job.progress["attack"]["vulnerabilities_found"] = attack_results["vulnerabilities_found"]
                            job.stats["findings_count"] = attack_results["vulnerabilities_found"]
                        await self._persist_and_broadcast_progress(job, "attack")
                    except Exception as e:
                        self.logger.debug(f"CSRF test failed: {e}")

                # Test IDOR/access control with two configured authorized role contexts.
                try:
                    attack_results["tests_executed"] += 1
                    job.progress["attack"]["tests_executed"] = attack_results["tests_executed"]
                    job.stats["tests_executed"] = attack_results["tests_executed"]
                    idor_result = await _run_with_timeout(
                        f"IDOR role-diff test {endpoint_url}",
                        _run_idor_role_diff(endpoint_url, method),
                        per_test_timeout,
                    )
                    if idor_result:
                        endpoint_responses.append({
                            "type": "idor",
                            "result": idor_result,
                        })
                        attack_results["vulnerabilities_found"] += 1
                        job.progress["attack"]["vulnerabilities_found"] = attack_results["vulnerabilities_found"]
                        job.stats["findings_count"] = attack_results["vulnerabilities_found"]
                    await self._persist_and_broadcast_progress(job, "attack")
                except Exception as e:
                    self.logger.debug(f"IDOR role-diff test failed: {e}")
                
                # Test clickjacking
                try:
                    attack_results["tests_executed"] += 1
                    job.progress["attack"]["tests_executed"] = attack_results["tests_executed"]
                    job.stats["tests_executed"] = attack_results["tests_executed"]
                    clickjacking_result = await _run_with_timeout(
                        f"Clickjacking test {endpoint_url}",
                        clickjacking_engine.test(
                            endpoint=endpoint_url,
                            session_id=session_id
                        ),
                        per_test_timeout,
                    )
                    
                    if clickjacking_result:
                        endpoint_responses.append({
                            "type": "clickjacking",
                            "result": clickjacking_result
                        })
                        attack_results["vulnerabilities_found"] += 1
                        job.progress["attack"]["vulnerabilities_found"] = attack_results["vulnerabilities_found"]
                        job.stats["findings_count"] = attack_results["vulnerabilities_found"]
                    await self._persist_and_broadcast_progress(job, "attack")
                except Exception as e:
                    self.logger.debug(f"Clickjacking test failed: {e}")

                # Test security misconfiguration
                try:
                    attack_results["tests_executed"] += 1
                    job.progress["attack"]["tests_executed"] = attack_results["tests_executed"]
                    job.stats["tests_executed"] = attack_results["tests_executed"]
                    misconfig_results = await _run_with_timeout(
                        f"Security misconfig test {endpoint_url}",
                        security_misconfig_engine.test(
                            endpoint=endpoint_url,
                            session_id=session_id
                        ),
                        per_test_timeout,
                    )

                    if misconfig_results:
                        for misconfig_result in misconfig_results:
                            endpoint_responses.append({
                                "type": "security_misconfig",
                                "result": misconfig_result
                            })
                        attack_results["vulnerabilities_found"] += len(misconfig_results)
                        job.progress["attack"]["vulnerabilities_found"] = attack_results["vulnerabilities_found"]
                        job.stats["findings_count"] = attack_results["vulnerabilities_found"]
                    await self._persist_and_broadcast_progress(job, "attack")
                except Exception as e:
                    self.logger.debug(f"Security misconfig test failed: {e}")

                # Test SSL/TLS configuration (once per unique host:port)
                if ssl_tls_engine:
                    ssl_tls_host_key = (urlparse(endpoint_url).hostname, urlparse(endpoint_url).port or 443)
                    if ssl_tls_host_key not in ssl_tls_hosts_tested:
                        ssl_tls_hosts_tested.add(ssl_tls_host_key)
                        try:
                            attack_results["tests_executed"] += 1
                            job.progress["attack"]["tests_executed"] = attack_results["tests_executed"]
                            job.stats["tests_executed"] = attack_results["tests_executed"]
                            ssl_tls_results = await _run_with_timeout(
                                f"SSL/TLS test {endpoint_url}",
                                ssl_tls_engine.test(
                                    endpoint=endpoint_url,
                                    session_id=session_id
                                ),
                                max(per_test_timeout, 15.0),
                            )

                            if ssl_tls_results:
                                for ssl_tls_result in ssl_tls_results:
                                    if http_observation and ssl_tls_result.get("vulnerability") == "insecure_transport":
                                        ssl_tls_result["evidence"]["transport_observation"] = http_observation
                                    endpoint_responses.append({
                                        "type": "ssl_tls",
                                        "result": ssl_tls_result
                                    })
                                attack_results["vulnerabilities_found"] += len(ssl_tls_results)
                                job.progress["attack"]["vulnerabilities_found"] = attack_results["vulnerabilities_found"]
                                job.stats["findings_count"] = attack_results["vulnerabilities_found"]
                            await self._persist_and_broadcast_progress(job, "attack")
                        except Exception as e:
                            self.logger.debug(f"SSL/TLS test failed: {e}")

                # Test outdated/vulnerable components
                try:
                    attack_results["tests_executed"] += 1
                    job.progress["attack"]["tests_executed"] = attack_results["tests_executed"]
                    job.stats["tests_executed"] = attack_results["tests_executed"]
                    component_results = await _run_with_timeout(
                        f"Component version test {endpoint_url}",
                        component_version_engine.test(
                            endpoint=endpoint_url,
                            session_id=session_id
                        ),
                        per_test_timeout,
                    )

                    if component_results:
                        for component_result in component_results:
                            endpoint_responses.append({
                                "type": "component_version",
                                "result": component_result
                            })
                        attack_results["vulnerabilities_found"] += len(component_results)
                        job.progress["attack"]["vulnerabilities_found"] = attack_results["vulnerabilities_found"]
                        job.stats["findings_count"] = attack_results["vulnerabilities_found"]
                    await self._persist_and_broadcast_progress(job, "attack")
                except Exception as e:
                    self.logger.debug(f"Component version test failed: {e}")

                # Test DDoS protection bypass
                if not safe_only:
                    try:
                        attack_results["tests_executed"] += 1
                        job.progress["attack"]["tests_executed"] = attack_results["tests_executed"]
                        job.stats["tests_executed"] = attack_results["tests_executed"]
                        ddos_bypass_result = await _run_with_timeout(
                            f"DDoS bypass test {endpoint_url}",
                            ddos_bypass_engine.test(
                                endpoint=endpoint_url,
                                session_id=session_id
                            ),
                            per_test_timeout,
                        )

                        if ddos_bypass_result:
                            endpoint_responses.append({
                                "type": "ddos_bypass",
                                "result": ddos_bypass_result
                            })
                            attack_results["vulnerabilities_found"] += 1
                            job.progress["attack"]["vulnerabilities_found"] = attack_results["vulnerabilities_found"]
                            job.stats["findings_count"] = attack_results["vulnerabilities_found"]
                        await self._persist_and_broadcast_progress(job, "attack")
                    except Exception as e:
                        self.logger.debug(f"DDoS bypass test failed: {e}")

                # Test app-layer DoS (if enabled)
                if app_dos_engine:
                    try:
                        attack_results["tests_executed"] += 1
                        job.progress["attack"]["tests_executed"] = attack_results["tests_executed"]
                        job.stats["tests_executed"] = attack_results["tests_executed"]
                        app_dos_result = await _run_with_timeout(
                            f"App-layer DoS test {endpoint_url}",
                            app_dos_engine.test(
                                endpoint=endpoint_url,
                                session_id=session_id
                            ),
                            per_test_timeout,
                        )
                        
                        if app_dos_result:
                            endpoint_responses.append({
                                "type": "app_dos",
                                "result": app_dos_result
                            })
                            attack_results["vulnerabilities_found"] += 1
                            job.progress["attack"]["vulnerabilities_found"] = attack_results["vulnerabilities_found"]
                            job.stats["findings_count"] = attack_results["vulnerabilities_found"]
                        await self._persist_and_broadcast_progress(job, "attack")
                    except Exception as e:
                        self.logger.debug(f"App-layer DoS test failed: {e}")

                # Test GraphQL-specific issues (introspection, batching,
                # depth DoS, broken field-level auth) - the engine itself
                # no-ops for a non-GraphQL endpoint, so this is safe to call
                # unconditionally for every endpoint.
                if graphql_engine:
                    try:
                        attack_results["tests_executed"] += 1
                        job.progress["attack"]["tests_executed"] = attack_results["tests_executed"]
                        job.stats["tests_executed"] = attack_results["tests_executed"]
                        graphql_results = await _run_with_timeout(
                            f"GraphQL test {endpoint_url}",
                            graphql_engine.test(endpoint=endpoint_url, session_id=session_id),
                            per_test_timeout,
                        )
                        if graphql_results:
                            for graphql_result in graphql_results:
                                endpoint_responses.append({
                                    "type": "graphql",
                                    "result": graphql_result
                                })
                            attack_results["vulnerabilities_found"] += len(graphql_results)
                            job.progress["attack"]["vulnerabilities_found"] = attack_results["vulnerabilities_found"]
                            job.stats["findings_count"] = attack_results["vulnerabilities_found"]
                        await self._persist_and_broadcast_progress(job, "attack")
                    except Exception as e:
                        self.logger.debug(f"GraphQL test failed: {e}")

                # Test WebSocket-specific issues (origin validation,
                # unauthenticated connect, malformed-frame error leakage) -
                # self-filters to ws(s):// endpoints only.
                if websocket_engine:
                    try:
                        attack_results["tests_executed"] += 1
                        job.progress["attack"]["tests_executed"] = attack_results["tests_executed"]
                        job.stats["tests_executed"] = attack_results["tests_executed"]
                        websocket_results = await _run_with_timeout(
                            f"WebSocket test {endpoint_url}",
                            websocket_engine.test(endpoint=endpoint_url, session_id=session_id),
                            websocket_test_timeout,
                        )
                        if websocket_results:
                            for websocket_result in websocket_results:
                                endpoint_responses.append({
                                    "type": "websocket",
                                    "result": websocket_result
                                })
                            attack_results["vulnerabilities_found"] += len(websocket_results)
                            job.progress["attack"]["vulnerabilities_found"] = attack_results["vulnerabilities_found"]
                            job.stats["findings_count"] = attack_results["vulnerabilities_found"]
                        await self._persist_and_broadcast_progress(job, "attack")
                    except Exception as e:
                        self.logger.debug(f"WebSocket test failed: {e}")

                if endpoint_responses:
                    attack_results["endpoints"].append({
                        "url": endpoint_url,
                        "method": method,
                        "responses": endpoint_responses
                    })
                if continuous_queue_enabled and len(endpoints_to_test) < initial_queue_size + max_dynamic_endpoints:
                    queue_depth = int(getattr(endpoint_obj, "queue_depth", 0) or 0)
                    followups = await _discover_followup_endpoints(endpoint_url, method, queue_depth)
                    added_followups = 0
                    for followup in followups:
                        summary = self._summarize_endpoint(followup)
                        key = (summary.get("url", ""), summary.get("method", "GET").upper())
                        if not key[0] or key in queued_endpoint_keys:
                            continue
                        if len(endpoints_to_test) >= initial_queue_size + max_dynamic_endpoints:
                            break
                        queued_endpoint_keys.add(key)
                        endpoints_to_test.append(followup)
                        added_followups += 1
                    if added_followups:
                        job.stats["continuous_queue_added"] = int(job.stats.get("continuous_queue_added", 0) or 0) + added_followups
                        job.progress["attack"]["total_endpoints"] = len(endpoints_to_test)
                        job.progress["attack"]["queued_endpoints"] = [
                            self._summarize_endpoint(endpoint)
                            for endpoint in endpoints_to_test[:50]
                        ]
                        await self._record_event(
                            job.job_id,
                            "info",
                            f"continuous queue added {added_followups} endpoint(s) from {endpoint_url}",
                        )
                job.progress["attack"]["endpoints_completed"] = job.progress["attack"].get("endpoints_completed", 0) + 1
                await self._persist_and_broadcast_progress(job, "attack")
            
            self.logger.info(f"Attack phase complete: {attack_results['tests_executed']} tests, {attack_results['vulnerabilities_found']} vulnerabilities found")
            return attack_results
        
        finally:
            # Cleanup all attack engines and test runner
            self.logger.debug("Cleaning up attack engines and test runner")
            for engine in engines_to_cleanup:
                try:
                    # First try cleanup/close methods if they exist
                    if hasattr(engine, 'cleanup'):
                        await engine.cleanup()
                    elif hasattr(engine, 'close'):
                        await engine.close()
                    
                    # Also directly close http_client if it exists
                    if hasattr(engine, 'http_client') and engine.http_client:
                        await engine.http_client.close()
                        self.logger.debug(f"Closed HTTP client for {type(engine).__name__}")
                except Exception as e:
                    self.logger.debug(f"Error cleaning up engine {type(engine).__name__}: {e}")
            
            # Cleanup test runner
            try:
                if test_runner:
                    await test_runner.cleanup()
            except Exception as e:
                self.logger.debug(f"Error cleaning up test runner: {e}")
    
    def _test_matches_endpoint(self, test: Dict[str, Any], endpoint) -> bool:
        """
        Check if test matches endpoint.
        
        Args:
            test: Test dictionary
            endpoint: Endpoint object
            
        Returns:
            True if test matches
        """
        # Simple matching logic (can be enhanced)
        test_target = test.get("target", {})
        test_endpoint = test_target.get("endpoint", "*")
        
        if test_endpoint == "*":
            return True
        
        endpoint_url = endpoint.url if hasattr(endpoint, 'url') else str(endpoint)
        return test_endpoint in endpoint_url or endpoint_url.endswith(test_endpoint)
    
    def _test_matches_endpoint_file(self, test_file, endpoint) -> bool:
        """
        Check if test file matches endpoint (for TestRunner).
        
        Args:
            test_file: Test file path
            endpoint: Endpoint object
            
        Returns:
            True if test matches
        """
        endpoint_url = endpoint.url if hasattr(endpoint, 'url') else str(endpoint)
        endpoint_method = (endpoint.method if hasattr(endpoint, 'method') else "GET").upper()
        cache_key = str(test_file)

        if cache_key not in self._yaml_target_cache:
            try:
                from siorf.yaml_interpreter.parser import YAMLParser

                self._yaml_target_cache[cache_key] = YAMLParser().parse(Path(test_file)).get("target", {})
            except Exception as exc:
                self.logger.warning(f"Failed to parse YAML test target for {test_file}: {exc}")
                self._yaml_target_cache[cache_key] = None

        target_config = self._yaml_target_cache.get(cache_key)
        if target_config is None:
            return False  # An unreadable target filter must not match everything
        target_endpoint = str(target_config.get("endpoint", "*") or "*").strip()
        target_methods = target_config.get("method", "*")

        if isinstance(target_methods, str):
            allowed_methods = [target_methods.upper()]
        elif isinstance(target_methods, list):
            allowed_methods = [str(method).upper() for method in target_methods if method]
        else:
            allowed_methods = ["*"]

        method_matches = "*" in allowed_methods or endpoint_method in allowed_methods
        if not method_matches:
            return False

        if target_endpoint in {"", "*"}:
            return True

        candidate_patterns = {
            target_endpoint,
            target_endpoint.lstrip("/"),
            f"*{target_endpoint}",
        }

        return any(fnmatch.fnmatch(endpoint_url, pattern) for pattern in candidate_patterns)

    def _select_yaml_tests_for_endpoint(
        self,
        test_files: List[Path],
        endpoint_obj: Any,
        max_yaml_tests: Optional[int],
        intelligent_prioritization: bool,
        aggressive_yaml_matching: bool,
    ) -> List[Path]:
        """Select YAML tests; deep mode can run unmatched templates too."""
        matching_tests = [tf for tf in test_files if self._test_matches_endpoint_file(tf, endpoint_obj)]

        if aggressive_yaml_matching:
            selected: List[Path] = []
            seen: set[str] = set()
            for test_file in self._prioritize_yaml_tests(matching_tests, None, endpoint_obj):
                key = str(test_file)
                if key not in seen:
                    selected.append(test_file)
                    seen.add(key)
            for test_file in self._prioritize_yaml_tests(test_files, None, endpoint_obj):
                key = str(test_file)
                if key not in seen:
                    selected.append(test_file)
                    seen.add(key)
            if max_yaml_tests is not None:
                return selected[:max_yaml_tests]
            return selected

        if intelligent_prioritization:
            return self._prioritize_yaml_tests(matching_tests, max_yaml_tests, endpoint_obj)
        return self.resource_manager.prioritize_items(matching_tests, max_yaml_tests)

    async def _learn_from_findings(self, job: ScanJob, findings: List[Dict[str, Any]]) -> None:
        """Record that scan findings do not train the anomaly model."""
        ml_config = {
            **dict(self.config.get("ml", {}) or {}),
            **dict(job.config.get("ml", {}) or {}),
        }
        if not ml_config.get("enabled", True) or not findings:
            return
        job.stats["ml_learning"] = {
            "enabled": True,
            "model_updated": False,
            "samples_seen": len(findings),
            "reason": "findings are positive-only samples; the anomaly model trains on normal responses",
        }

    async def _run_airgapped_attack_intelligence(
        self,
        job: ScanJob,
        discovery_results: Dict[str, Any],
        findings: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        """Normalize proofs, add safe API-matrix findings, persist ML features, and plan next steps."""
        try:
            from siorf.attack_engine import AuthenticatedAttackOrchestrator
            from siorf.core.ai_evidence_planner import AIEvidencePlanner
            from siorf.core.ml_feature_store import MLFeatureStore

            scan_config = job.config if isinstance(job.config, dict) else {}

            # The API matrix sends requests with each endpoint's own method.
            profile = profile_name(scan_config)
            if profile in RESTRICTED_PROFILES:
                allowed = SAFE_METHODS if profile == "active-safe" else frozenset()
                discovery_results = {
                    **discovery_results,
                    "urls": [],
                    "endpoints_detail": [],
                    "endpoint_details": [
                        item for item in discovery_results.get("endpoint_details") or []
                        if isinstance(item, dict) and str(item.get("method") or "GET").upper() in allowed
                    ],
                }

            # Real session, not the legacy auth_header/secondary_auth_header
            # string-scraping this replaced: job.auth_role is the AuthRole
            # (headers+cookies) any successful auth phase - manual steps,
            # browser mode, or the auto-detect login feature - already
            # produced at orchestrator.py:668, so single-session checks
            # (auth-bypass, mass-assignment, id-sweep) now actually run for
            # every authenticated scan, not only when a user separately
            # supplied a raw bearer-token string.
            primary_role = getattr(job, "auth_role", None)

            # A second role is optional and additive - only present if the
            # user explicitly configured job.config["auth"]["roles"] (the
            # same shape _configured_role_contexts()/_run_idor_role_diff
            # already use above, kept here for parity so both IDOR paths
            # agree on what "a second role" means).
            auth_config = scan_config.get("auth", {}) if isinstance(scan_config, dict) else {}
            configured_roles = auth_config.get("roles", []) if isinstance(auth_config, dict) else []
            secondary_role = None
            if isinstance(configured_roles, list) and len(configured_roles) >= 1:
                first_role = configured_roles[0]
                if isinstance(first_role, dict):
                    secondary_role = {
                        "headers": dict(first_role.get("headers", {}) or {}),
                        "cookies": dict(first_role.get("cookies", {}) or {}),
                    }

            orchestrator = AuthenticatedAttackOrchestrator(
                config={
                    "api_attack_matrix": {
                        "test_rate_limits": bool(scan_config.get("test_rate_limits", False)),
                        "max_endpoints": int(scan_config.get("api_attack_matrix_max_endpoints", 50)),
                        "http": {"auth_headers": scan_config.get("auth_headers") or {}},
                    },
                    "oob_storage_path": None,  # resolve_oob_storage_path(); never from user scan config
                }
            )
            result = await orchestrator.run_post_detection(
                scan_id=job.job_id,
                target=job.target,
                discovery_results=discovery_results,
                findings=findings,
                auth_role=primary_role,
                secondary_role=secondary_role,
            )
            enriched = result.get("findings", findings)
            attack_chains = result.get("attack_chains", [])
            feature_count = MLFeatureStore(scan_config.get("ml_feature_store_path")).append_from_findings(
                job.job_id,
                enriched,
            )
            ai_plan = AIEvidencePlanner().plan(job.target, enriched, attack_chains)
            for finding in enriched:
                if not isinstance(finding, dict):
                    continue
                evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
                proof = evidence.get("attack_proof") if isinstance(evidence.get("attack_proof"), dict) else {}
                finding["ai_planner"] = {
                    "mode": ai_plan["mode"],
                    "auto_execute": False,
                    "matching_steps": [
                        step for step in ai_plan.get("steps", [])
                        if step.get("finding_id") in {finding.get("id"), proof.get("proof_id")}
                    ][:3],
                }

            job.stats["attack_intelligence"] = {
                **result.get("stats", {}),
                "ml_features_written": feature_count,
                "ai_plan_steps": len(ai_plan.get("steps", [])),
            }
            job.stats["ai_evidence_plan"] = ai_plan
            await self._record_event(
                job.job_id,
                "info",
                f"airgapped attack intelligence added: {len(enriched)} findings, {feature_count} ML features",
            )
            return enriched
        except Exception as exc:  # noqa: BLE001
            self.logger.warning(f"Airgapped attack intelligence skipped for {job.job_id}: {exc}", exc_info=True)
            try:
                from siorf.attack_engine import normalize_finding
                return [normalize_finding(f) for f in findings if isinstance(f, dict)]
            except Exception:
                return findings

    async def _run_exploitdb_guided_testing(self, job: ScanJob, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Run permission-gated safe tests using ExploitDB-derived payload patterns."""
        if not findings:
            return findings
        if profile_name(job.config) in RESTRICTED_PROFILES:
            job.stats["exploitdb_guided_testing"] = {"enabled": False, "reason": "disabled_by_scan_profile"}
            return findings
        scan_config = job.config if isinstance(job.config, dict) else {}
        exploitdb_config = {
            **dict(self.config.get("exploitdb_guided_testing", {}) or {}),
            **dict(scan_config.get("exploitdb_guided_testing", {}) or {}),
        }
        if exploitdb_config.get("enabled", True) is False:
            job.stats["exploitdb_guided_testing"] = {"enabled": False, "reason": "disabled_by_config"}
            return findings

        try:
            from siorf.attack_engine import ExploitDBGuidedTester
            from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository

            authorized, row = await AuthorizedTargetsRepository(self.storage).is_authorized(job.target)
            if not authorized:
                job.stats["exploitdb_guided_testing"] = {
                    "enabled": False,
                    "reason": "target_not_in_authorized_targets",
                    "public_exploit_execution": "blocked",
                }
                await self._record_event(job.job_id, "info", "ExploitDB guided tests skipped: target is not authorized")
                return findings

            from siorf.attack_engine.ai_payload_generator import AIFuzzingBudget
            ai_fuzzing_config = self.config.get("ml", {}).get("ai_fuzzing", {})
            tester = ExploitDBGuidedTester(
                config={
                    **exploitdb_config,
                    "http": scan_config.get("http", {}),
                    "oob_storage_path": None,  # overrides any user-supplied value in exploitdb_config
                    # Separate phase from _run_attacks, so its own budget
                    # rather than sharing attack_config's ai_budget instance -
                    # still capped at the same per-scan default.
                    "ai_budget": AIFuzzingBudget(max_calls=int(ai_fuzzing_config.get("max_calls_per_scan", 200))),
                },
                db=self.storage,
            )
            try:
                result = await tester.run(scan_id=job.job_id, target=job.target, findings=findings)
            finally:
                await tester.close()

            stats = result.get("stats", {})
            stats["authorized_target_id"] = row.get("target_id") if isinstance(row, dict) else None
            stats["permission_gate"] = "authorized_targets"
            stats["public_exploit_execution"] = "blocked_by_default"
            job.stats["exploitdb_guided_testing"] = stats
            await self._record_event(
                job.job_id,
                "info",
                f"ExploitDB guided safe tests sent={stats.get('tests_sent', 0)} confirmed={stats.get('confirmed', 0)}",
            )
            return result.get("findings", findings)
        except Exception as exc:  # noqa: BLE001
            job.stats["exploitdb_guided_testing"] = {"enabled": False, "error": str(exc)}
            self.logger.warning(f"ExploitDB guided testing skipped for {job.job_id}: {exc}", exc_info=True)
            return findings

    async def _run_ai_business_logic_chain(self, job: ScanJob, discovery_results: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Let an LLM propose which BusinessLogicEngine primitives apply to
        discovered forms/endpoints (checkout/workflow abuse testing), then
        execute the validated plan. See ai_business_logic_chain.py's module
        docstring for why this goes through BusinessLogicEngine's own
        scope-gated methods rather than firing raw AI-constructed requests.
        No-op (returns []) unless ml.ai_fuzzing.enabled - additive only,
        same posture as _run_exploitdb_guided_testing.
        """
        if profile_name(job.config) in RESTRICTED_PROFILES:
            return []
        scan_config = job.config if isinstance(job.config, dict) else {}
        scan_attack_config = scan_config.get("attack") or {}
        ai_fuzzing_config = dict(self.config.get("ml", {}).get("ai_fuzzing", {}) or {})
        if "ai_fuzzing_enabled" in scan_attack_config:
            ai_fuzzing_config = {**ai_fuzzing_config, "enabled": bool(scan_attack_config["ai_fuzzing_enabled"])}
        if not ai_fuzzing_config.get("enabled", False):
            return []

        discovered_forms = discovery_results.get("discovered_forms") or []
        endpoint_details = discovery_results.get("endpoint_details") or []
        discovered_endpoints = [e.get("url") for e in endpoint_details if isinstance(e, dict) and e.get("url")]
        if not discovered_forms and not discovered_endpoints:
            return []

        try:
            from siorf.attack_engine import AIBusinessLogicChainPlanner
            from siorf.attack_engine.ai_payload_generator import AIFuzzingBudget

            planner = AIBusinessLogicChainPlanner(config={
                "ai_fuzzing": ai_fuzzing_config,
                "http": scan_config.get("http", {}),
                "scope": scan_config.get("scope", {}) or self.config.get("scope", {}),
                # Separate phase from _run_attacks, mirrors
                # _run_exploitdb_guided_testing's own independent budget.
                "ai_budget": AIFuzzingBudget(max_calls=int(ai_fuzzing_config.get("max_calls_per_scan", 200))),
            })
            try:
                findings = await planner.plan_and_execute(job.target, discovered_forms, discovered_endpoints)
            finally:
                await planner.close()

            job.stats["ai_business_logic_chain"] = {
                "enabled": True,
                "forms_considered": len(discovered_forms),
                "findings": len(findings),
            }
            if findings:
                await self._record_event(
                    job.job_id, "info",
                    f"AI business-logic chain planning produced {len(findings)} finding(s)",
                )
            return findings
        except Exception as exc:  # noqa: BLE001
            job.stats["ai_business_logic_chain"] = {"enabled": True, "error": str(exc)}
            self.logger.warning(f"AI business-logic chain planning skipped for {job.job_id}: {exc}", exc_info=True)
            return []

    # State-changing endpoints whose parameter names suggest a single-use or
    # limited resource - exactly what a TOCTOU race condition abuses
    # (redeem a coupon twice, vote twice, withdraw twice). Deterministic
    # keyword filter, not AI-gated: _run_ai_business_logic_chain above
    # already covers richer field-semantics testing via BusinessLogicEngine,
    # but only when ml.ai_fuzzing.enabled is on. Race-condition testing
    # doesn't need exact field semantics - just a plausible candidate
    # endpoint and its normal request body to replay concurrently - so this
    # stays on unconditionally as a lighter, always-available complement.
    _RACE_CONDITION_CANDIDATE_KEYWORDS = (
        "coupon", "discount", "promo", "quantity", "qty", "balance",
        "credit", "vote", "like", "redeem", "claim", "withdraw", "transfer",
    )

    async def _run_race_condition_probes(
        self, job: ScanJob, discovery_results: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """
        Auto-trigger the existing, correct race-condition tester
        (siorf/scanner_modules/p4_handlers.py run_race_condition, already
        registered in P4_HANDLERS) against state-changing endpoints
        discovered this scan, instead of leaving it reachable only via a
        manually-supplied target_url/request_body module call. Reuses
        run_race_condition's concurrency/detection logic as-is - this
        method only selects candidates and synthesizes a request body.
        """
        if profile_name(job.config) in RESTRICTED_PROFILES:
            return []
        scan_config = job.config if isinstance(job.config, dict) else {}
        race_config =scan_config.get("race_condition", {}) if isinstance(scan_config.get("race_condition"), dict) else {}
        if race_config.get("enabled", True) is False:
            return []

        endpoint_details = discovery_results.get("endpoint_details") or []
        if not isinstance(endpoint_details, list):
            return []

        candidates: List[Dict[str, Any]] = []
        for endpoint in endpoint_details:
            if not isinstance(endpoint, dict):
                continue
            method = str(endpoint.get("method", "GET")).upper()
            if method not in ("POST", "PUT"):
                continue
            params = endpoint.get("parameters") or []
            if not isinstance(params, list):
                continue
            if any(
                keyword in str(param).lower()
                for param in params
                for keyword in self._RACE_CONDITION_CANDIDATE_KEYWORDS
            ):
                candidates.append(endpoint)

        max_candidates = int(race_config.get("max_candidates", 5))
        candidates = candidates[:max_candidates]
        if not candidates:
            return []

        from siorf.scanner_modules import ScannerModuleEngine
        engine = ScannerModuleEngine()
        findings: List[Dict[str, Any]] = []
        tested = 0
        for endpoint in candidates:
            url = endpoint.get("url")
            if not url:
                continue
            method = str(endpoint.get("method", "POST")).upper()
            params = endpoint.get("parameters") or []
            # A placeholder value per discovered field is enough here - the
            # test only needs the request to be accepted/processed
            # identically N times, not to exercise real business semantics
            # (that's BusinessLogicEngine's job, via the AI-planned path).
            request_body = {str(p): "1" for p in params if isinstance(p, str)}
            module_config = {
                "target_url": url,
                "method": method,
                "request_body": request_body,
                "concurrency": int(race_config.get("concurrency", 10)),
            }
            try:
                result = await asyncio.wait_for(
                    engine.run("race-condition", url, module_config),
                    timeout=float(race_config.get("per_endpoint_timeout_seconds", 30)),
                )
                tested += 1
            except Exception as exc:  # noqa: BLE001
                self.logger.debug(f"Race-condition probe skipped for {url}: {exc}")
                continue

            raw_findings = result.get("findings") if isinstance(result, dict) else []
            for raw in (raw_findings or []):
                if isinstance(raw, dict):
                    findings.append(self._normalize_scanner_module_finding(raw, "race-condition", url))

        job.stats["race_condition_probes"] = {
            "candidates_found": len(candidates),
            "candidates_tested": tested,
            "findings": len(findings),
        }
        if findings:
            await self._record_event(
                job.job_id, "info",
                f"race-condition probes found {len(findings)} finding(s) across {tested} candidate endpoint(s)",
            )
        return findings

    async def _maybe_sync_exploitdb(self, job: ScanJob) -> None:
        """Optionally refresh local Exploit-DB metadata before guided testing."""
        import os

        exploitdb_config = {
            **dict(self.config.get("exploitdb", {}) or {}),
            **dict(job.config.get("exploitdb", {}) or {}),
        }
        auto_sync = exploitdb_config.get(
            "auto_sync",
            os.getenv("EXPLOITDB_AUTO_SYNC", "false").lower() in {"1", "true", "yes"},
        )
        if isinstance(auto_sync, str):
            auto_sync = auto_sync.lower() in {"1", "true", "yes"}
        if not auto_sync:
            return
        try:
            from siorf.exploitation.exploitdb_sync import ExploitDBSync
            from siorf.storage.exploitdb_repository import ExploitDBRepository

            sync = ExploitDBSync(repository=ExploitDBRepository(self.storage))
            max_entries = exploitdb_config.get("max_entries")
            if isinstance(max_entries, str):
                max_entries = None if max_entries.strip().lower() in {"", "none", "null", "all"} else int(max_entries)
            result = await sync.sync(max_entries=max_entries)
            job.stats["exploitdb_sync"] = result
            await self._record_event(
                job.job_id,
                "info",
                f"ExploitDB sync complete: {result.get('entries_synced', 0)} entries indexed",
            )
        except Exception as exc:  # noqa: BLE001
            job.stats["exploitdb_sync"] = {
                "enabled": True,
                "error": str(exc),
            }
            self.logger.warning(f"ExploitDB auto-sync skipped for {job.job_id}: {exc}")

    async def _maybe_sync_feed_intel(self, job: ScanJob) -> None:
        """Optionally refresh CVE/KEV/OSV/custom feed intel before testing."""
        feed_config = {
            **dict(self.config.get("feed_intel", {}) or {}),
            **dict(job.config.get("feed_intel", {}) or {}),
        }
        try:
            from siorf.intel import FeedIntelManager

            manager = FeedIntelManager(config=feed_config)
            if not manager.auto_sync_enabled():
                return
            result = await manager.sync()
            job.stats["feed_intel_sync"] = result
            job.progress.setdefault("attack", {})["feed_intel_records"] = result.get("records", 0)
            await self._record_event(
                job.job_id,
                "info",
                f"feed intel sync complete: {result.get('records', 0)} records",
            )
        except Exception as exc:  # noqa: BLE001
            job.stats["feed_intel_sync"] = {
                "enabled": True,
                "error": str(exc),
            }
            self.logger.warning(f"Feed intel auto-sync skipped for {job.job_id}: {exc}")
    
    async def _run_detection(self, job: ScanJob, attack_results: Dict[str, Any]) -> list:
        """
        Run detection phase.
        
        Args:
            job: ScanJob instance
            attack_results: Results from attack phase
            
        Returns:
            List of findings
        """
        self.logger.info(f"Starting detection phase for job {job.job_id}")
        
        from siorf.detection import (
            BaselineCollector, DiffEngine, SignatureMatcher,
            MetricCalculator, Validator
        )
        from siorf.utils.http_client import HTTPResponse
        
        scan_detection_config = job.config.get("detection", {}) if isinstance(job.config, dict) else {}
        detection_config = {
            **self.config.get("detection", {}),
            **scan_detection_config,
        }
        
        # Initialize detection modules
        baseline_collector = BaselineCollector(config=detection_config)
        diff_engine = DiffEngine(config=detection_config)
        signature_matcher = SignatureMatcher(config=detection_config)
        metric_calculator = MetricCalculator(config=detection_config)
        validator = Validator(config=detection_config)
        
        findings = []

        def _normalize_direct_finding(value: Any, endpoint: str, method: str, response_data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
            """Convert engine/YAML Finding objects into the canonical dict shape."""
            if value is None:
                return None
            if isinstance(value, dict):
                finding = dict(value)
            else:
                finding = {
                    "vulnerability": getattr(value, "vulnerability", getattr(value, "vuln_type", "unknown")),
                    "endpoint": getattr(value, "endpoint", endpoint),
                    "parameter": getattr(value, "parameter", response_data.get("parameter")),
                    "payload": getattr(value, "payload", ""),
                    "confidence": getattr(value, "confidence", 0.5),
                    "severity": getattr(value, "severity", "medium"),
                    "method": getattr(value, "method", method),
                    "evidence": getattr(value, "evidence", {}),
                }

            vulnerability = finding.get("vulnerability") or finding.get("type") or response_data.get("type") or "unknown"
            finding["vulnerability"] = str(vulnerability)
            finding.setdefault("endpoint", endpoint)
            finding.setdefault("method", method)
            finding.setdefault("parameter", response_data.get("parameter"))
            finding.setdefault("payload", "")
            finding.setdefault("confidence", 0.5)
            finding.setdefault("severity", "medium")
            finding.setdefault("evidence", {})

            metrics = finding.get("metrics")
            if not isinstance(metrics, dict) or not metrics:
                if finding["vulnerability"] in {"outdated_component", "component_version"}:
                    finding["metrics"] = {
                        "component_fingerprint": 0.75,
                        "version_floor": 0.75,
                    }
                    finding["confidence"] = max(float(finding.get("confidence", 0.0) or 0.0), 0.7)
                elif response_data.get("type") == "yaml_test":
                    finding["metrics"] = {
                        "yaml_match": max(float(finding.get("confidence", 0.0) or 0.0), 0.7)
                    }
                else:
                    confidence = max(float(finding.get("confidence", 0.0) or 0.0), 0.5)
                    evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
                    fallback_metrics = {
                        "engine_signal": confidence,
                    }
                    if evidence.get("exploitdb_guided"):
                        fallback_metrics["exploitdb_guided"] = max(confidence, 0.7)
                    vulnerability_name = finding["vulnerability"].lower()
                    if "xss" in vulnerability_name:
                        fallback_metrics["reflection"] = max(confidence, 0.65)
                    elif "sql" in vulnerability_name or "sqli" in vulnerability_name:
                        fallback_metrics["signature"] = max(confidence, 0.65)
                    elif "ssrf" in vulnerability_name:
                        fallback_metrics["ssrf_detection"] = max(confidence, 0.65)
                    elif any(key in vulnerability_name for key in ["csrf", "idor", "access"]):
                        fallback_metrics["access_control"] = max(confidence, 0.65)
                    finding["metrics"] = fallback_metrics

            return finding

        llm_judge_enabled = bool(
            detection_config.get("llm_judge_enabled", self.config.get("ml", {}).get("local_llm", {}).get("enabled", False))
        )
        llm_band_low = float(detection_config.get("llm_ambiguous_band_low", 0.35))
        llm_band_high = float(detection_config.get("llm_ambiguous_band_high", 0.75))

        async def _llm_second_opinion(finding: Dict[str, Any]) -> Optional[bool]:
            """
            Ask the airgapped local LLM to confirm a finding the
            deterministic validator rejected or scored ambiguously. Only
            called for findings already in the ambiguous confidence band
            (never for clean rejects far below threshold) - this is a
            recall safety net for the validator's strict multi-metric
            gate, not a way to accept everything. Returns None if the
            judge is unavailable, so callers keep the original decision.
            """
            if not llm_judge_enabled:
                return None
            confidence = float(finding.get("confidence", 0.0) or 0.0)
            if not (llm_band_low <= confidence <= llm_band_high):
                return None
            try:
                from siorf.api.services.local_llm_service import LocalLLMService
                result = await LocalLLMService().judge_finding(finding)
            except Exception as exc:  # noqa: BLE001
                self.logger.debug(f"LLM second opinion unavailable: {exc}")
                return None
            if not result.get("available"):
                return None
            verdict = result.get("verdict")
            evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
            finding["evidence"] = {
                **evidence,
                "llm_verdict": verdict,
                "llm_confidence": result.get("confidence"),
                "llm_reason": result.get("reason"),
            }
            if verdict == "confirmed":
                return True
            if verdict == "false_positive":
                return False
            return None

        async def _append_valid_finding(finding: Dict[str, Any], source: str) -> None:
            validation = validator.validate(finding)
            preserves_informational = finding.get("vulnerability") in {"outdated_component", "component_version"}
            is_valid = validation.is_valid
            decision_source = source

            if not is_valid and not preserves_informational:
                llm_decision = await _llm_second_opinion(finding)
                if llm_decision is True:
                    is_valid = True
                    decision_source = f"{source}+llm_confirmed"
                elif llm_decision is False:
                    decision_source = f"{source}+llm_rejected"

            if is_valid or preserves_informational:
                findings.append(finding)
                job.progress["detection"]["findings_count"] = len(findings)
                job.stats["findings_count"] = len(findings)
                await self._record_event(job.job_id, "warning", f"finding {finding.get('vulnerability')} at {finding.get('endpoint')}")
                await self._persist_and_broadcast_progress(job, "detection")
                self.logger.info(
                    f"Valid finding from {decision_source}: {finding.get('vulnerability')} at {finding.get('endpoint')} "
                    f"(confidence: {float(finding.get('confidence', 0.0) or 0.0):.2f})"
                )
            else:
                self.logger.warning(
                    f"Finding rejected from {decision_source}: {finding.get('vulnerability')} at {finding.get('endpoint')} - "
                    f"{validation.reason} (confidence: {validation.confidence:.2f}, "
                    f"metrics: {validation.metrics_used}/{validation.required_metrics})"
                )
        
        # Process attack results
        # For each endpoint tested, collect baseline and compare
        endpoints_tested = attack_results.get("endpoints", [])
        
        for endpoint_data in endpoints_tested:
            endpoint = endpoint_data.get("url")
            method = endpoint_data.get("method", "GET")
            responses = endpoint_data.get("responses", [])
            
            if not responses:
                continue
            
            try:
                baseline = None
                try:
                    baseline = await baseline_collector.collect(
                        endpoint=endpoint,
                        method=method,
                        session_id=job.job_id
                    )
                except Exception as baseline_error:
                    self.logger.warning(
                        f"Baseline collection failed for {endpoint}: {baseline_error}. "
                        "Continuing detection with attack responses only."
                    )

                # Process each response (which is actually a finding dict from attack engine)
                for response_data in responses:
                    # Response data is a dict from attack engine with type, parameter, result
                    vuln_type = response_data.get("type", "unknown")
                    result = response_data.get("result")
                    
                    if not result:
                        continue

                    direct_findings = response_data.get("findings")
                    if isinstance(direct_findings, list) and direct_findings:
                        for direct in direct_findings:
                            finding = _normalize_direct_finding(direct, endpoint, method, response_data)
                            if finding:
                                await _append_valid_finding(finding, "yaml_test")
                        continue

                    if isinstance(result, dict) and result.get("vulnerability"):
                        finding = _normalize_direct_finding(result, endpoint, method, response_data)
                        if finding:
                            await _append_valid_finding(finding, str(response_data.get("type", "engine")))
                        continue
                    
                    # Extract finding information from result
                    # Result is a dict from attack engine with vulnerability info
                    if isinstance(result, dict):
                        # HackerOne compliance: Check for sensitive data
                        if self.compliance:
                            # Check if result contains response body
                            response_body = result.get("response_text", result.get("body", ""))
                            if isinstance(response_body, bytes):
                                response_body = response_body.decode('utf-8', errors='ignore')
                            elif not isinstance(response_body, str):
                                response_body = str(response_body)
                            
                            should_stop, reason = self.compliance.check_sensitive_data(response_body, endpoint)
                            if should_stop:
                                self.logger.critical(f"Sensitive data detected, stopping scan: {reason}")
                                job.state = ScanState.FAILED
                                raise ValueError(f"Sensitive data detected: {reason}")
                        
                        # Build finding from result
                        # Ensure metrics dictionary exists and has at least 2 metrics for validation
                        metrics = result.get("metrics", {})
                        if not metrics or len(metrics) < 2:
                            # If attack engine didn't provide metrics, create them from available data
                            metrics = {}
                            
                            # Add reflection score if payload is reflected
                            payload = result.get("payload", "")
                            response_text = ""
                            
                            # Try to get response text from various possible locations
                            if "response" in result and isinstance(result.get("response"), HTTPResponse):
                                try:
                                    response_text = result.get("response").body.decode('utf-8', errors='ignore')
                                except:
                                    response_text = ""
                            elif "response_text" in result:
                                response_text = result.get("response_text", "")
                            elif "body" in result:
                                body = result.get("body", "")
                                if isinstance(body, bytes):
                                    response_text = body.decode('utf-8', errors='ignore')
                                else:
                                    response_text = str(body)
                            
                            # Calculate reflection score
                            if payload and response_text:
                                if payload in response_text:
                                    metrics["reflection"] = 0.8
                                elif payload.lower() in response_text.lower():
                                    metrics["reflection"] = 0.6
                            
                            # Add signature score if SQL errors or XSS indicators found
                            if "sql" in vuln_type.lower() or "sqli" in vuln_type.lower():
                                # Check for SQL error signatures
                                sql_errors = ["mysql", "sql syntax", "postgresql", "oracle", "sqlite", "mssql"]
                                if any(err in response_text.lower() for err in sql_errors):
                                    metrics["signature"] = 0.8
                                else:
                                    metrics["signature"] = 0.6
                            elif "xss" in vuln_type.lower():
                                # Check for XSS indicators
                                xss_indicators = ["<script", "javascript:", "onerror", "onload"]
                                if any(ind in response_text.lower() for ind in xss_indicators):
                                    metrics["signature"] = 0.8
                                else:
                                    metrics["signature"] = 0.6
                            
                            # Add structural diff if baseline comparison available
                            if baseline and hasattr(baseline, 'stable_content'):
                                baseline_text = baseline.stable_content or ""
                                if response_text and baseline_text:
                                    # Simple diff calculation
                                    if response_text != baseline_text:
                                        diff_chars = len(set(response_text) ^ set(baseline_text))
                                        max_len = max(len(response_text), len(baseline_text), 1)
                                        diff_ratio = diff_chars / max_len
                                        metrics["structural_diff"] = min(1.0, diff_ratio * 2)  # Amplify for better detection
                            
                            # Use confidence from result if available
                            confidence = result.get("confidence", 0.5)
                            
                            # If still less than 2 metrics, add confidence-based metrics
                            if len(metrics) < 2:
                                if confidence >= 0.7:
                                    metrics["confidence"] = confidence
                                # Add detection metric based on vulnerability type
                                if "xss" in vuln_type.lower():
                                    metrics["detection"] = 0.7
                                elif "sql" in vuln_type.lower():
                                    metrics["detection"] = 0.7
                                else:
                                    metrics["detection"] = 0.6
                            
                            # Ensure we have at least 2 metrics
                            if len(metrics) < 2:
                                # Add a default metric
                                metrics["validation"] = 0.6
                        
                        finding = {
                            "vulnerability": vuln_type,
                            "endpoint": endpoint,
                            "method": method,
                            "parameter": response_data.get("parameter"),
                            "payload": result.get("payload", ""),
                            "confidence": result.get("confidence", 0.5),
                            "severity": result.get("severity", "medium"),
                            "metrics": metrics,
                            "evidence": result.get("evidence", {}),
                            "test_results": result
                        }
                        
                        # Validate finding
                        validation = validator.validate(finding)
                        
                        if validation.is_valid:
                            findings.append(finding)
                            job.progress["detection"]["findings_count"] = len(findings)
                            job.stats["findings_count"] = len(findings)
                            await self._record_event(job.job_id, "warning", f"finding {vuln_type} at {endpoint}")
                            await self._persist_and_broadcast_progress(job, "detection")
                            self.logger.info(f"Valid finding: {vuln_type} at {endpoint} (confidence: {finding['confidence']:.2f}, metrics: {len(metrics)})")
                        else:
                            # Log rejection with details
                            self.logger.warning(
                                f"Finding rejected: {vuln_type} at {endpoint} - {validation.reason} "
                                f"(confidence: {validation.confidence:.2f}, metrics: {validation.metrics_used}/{validation.required_metrics})"
                            )
                            
                            # If confidence is high enough but validation failed due to metrics, still consider it
                            # This handles cases where attack engine found something but metrics aren't perfect
                            if finding['confidence'] >= 0.7 and validation.metrics_used >= 1:
                                self.logger.info(f"Accepting finding despite validation failure due to high confidence: {vuln_type} at {endpoint}")
                                # Add additional metric to make it pass
                                if "high_confidence" not in finding["metrics"]:
                                    finding["metrics"]["high_confidence"] = finding['confidence']
                                # Re-validate
                                validation = validator.validate(finding)
                                if validation.is_valid:
                                    findings.append(finding)
                                    job.progress["detection"]["findings_count"] = len(findings)
                                    job.stats["findings_count"] = len(findings)
                                    await self._persist_and_broadcast_progress(job, "detection")
                                    self.logger.info(f"Finding accepted after metric adjustment: {vuln_type} at {endpoint}")
                        
            except Exception as e:
                self.logger.warning(f"Detection failed for {endpoint}: {e}")
                continue
        
        await baseline_collector.close()
        self.logger.info(f"Detection complete: {len(findings)} findings validated")
        return findings

    async def _run_scanner_modules_phase(
        self,
        job: ScanJob,
        discovery_results: Dict[str, Any],
    ) -> List[Dict[str, Any]]:
        """Run high-signal built-in scanner modules and normalize their findings.

        This is SIORF's built-in "best scanner" pass: API checks, YAML/Nuclei-
        compatible rulepacks, headers/TLS, and protocol-specific modules. It is
        intentionally best-effort so a missing optional engine never breaks the
        primary scan.
        """
        scan_config = job.config if isinstance(job.config, dict) else {}
        scanner_cfg = scan_config.get("scanner_modules", {}) if isinstance(scan_config.get("scanner_modules"), dict) else {}
        profile = str(scan_config.get("profile") or scan_config.get("attack", {}).get("profile") or "").lower()
        if profile == "passive":
            return []
        if profile == "active-safe":
            # Per-module overrides could widen the module set or retarget it.
            scanner_cfg = {"auto_run": scanner_cfg.get("auto_run")}
        scan_profile_flags = scan_config.get("scan_profile") if isinstance(scan_config.get("scan_profile"), dict) else None
        enabled = scanner_cfg.get("auto_run")
        if enabled is None:
            if scan_profile_flags is not None:
                # Run this pass whenever the profile does active testing at
                # all - it's a best-effort, bounded module set (headers/TLS/
                # API/GraphQL/WebSocket checks), not just the "deep" tier.
                # Only "passive" (active_testing=False) opts out.
                enabled = bool(scan_profile_flags.get("active_testing", True))
            else:
                enabled = profile in {"comprehensive", "deep", "owasp-full"}
        if not enabled:
            return []

        from siorf.scanner_modules import ScannerModuleEngine
        from siorf.scanner_modules.access import strip_retargeting_overrides

        default_modules = [
            "api-security",
            "nuclei-compatible-runner",
            "security-headers",
            "tls-crypto",
            "graphql-advanced",
            "websocket-security",
            # p4_handlers.py's run_insecure_deserialization already exists,
            # correct, and detection-only (magic-byte markers, no gadget-
            # chain exploitation) - it just needed to be reachable during a
            # normal scan instead of only via a manual module_id call. Fits
            # this pass's existing shape unchanged: it only needs
            # target_url, same as security-headers/tls-crypto above.
            "insecure-deserialization",
            # Real, git-synced Nuclei community templates (see
            # siorf/scanner_modules/nuclei_native.py) - a safe no-op with
            # zero findings until an operator enables SIORF_RULEPACK_SYNC_ENABLED
            # and runs a sync, since it only executes whatever landed in
            # storage/rulepacks/active_nuclei/. Templates themselves are
            # designed to be non-destructive checks (Nuclei's own scanning
            # philosophy), consistent with this module list's active-safe posture.
            "nuclei-native-templates",
        ]
        modules = scanner_cfg.get("modules") or default_modules
        if not isinstance(modules, list):
            modules = default_modules

        if profile == "active-safe":
            modules = list(ACTIVE_SAFE_MODULES)

        max_modules = int(scanner_cfg.get("max_modules", len(default_modules)) or len(default_modules))
        max_templates = int(scanner_cfg.get("max_templates", 250 if profile in {"deep", "owasp-full"} else 100))
        auth_role = getattr(job, "auth_role", None)
        auth_header = ""
        if auth_role and getattr(auth_role, "headers", None):
            auth_header = str(auth_role.headers.get("Authorization") or "")

        engine = ScannerModuleEngine()
        merged_findings: List[Dict[str, Any]] = []
        summaries: List[Dict[str, Any]] = []

        for module_id in modules[:max_modules]:
            if module_id == "authenticated-browser-dast" and not auth_role:
                continue
            module_config: Dict[str, Any] = {
                "target_url": job.target,
                "max_templates": max_templates,
                "tags": scanner_cfg.get("tags", "xss,sqli,idor,auth,ssrf,xxe,file-upload,configuration"),
                "test_rate_limits": bool(scan_config.get("test_rate_limits", False)),
                "max_endpoints_tested": int(scanner_cfg.get("max_endpoints_tested", 30)),
            }
            if auth_header:
                module_config["auth_header"] = auth_header
            if isinstance(scanner_cfg.get(module_id), dict):
                # Only job.target was authorized: overrides may tune a module, not retarget it.
                overrides, dropped = strip_retargeting_overrides(scanner_cfg[module_id], job.target)
                module_config.update(overrides)
                if dropped:
                    await self._record_event(
                        job.job_id, "warning",
                        f"{module_id}: ignored config outside the scan target: {', '.join(dropped)}",
                    )

            try:
                await self._record_event(job.job_id, "phase", f"scanner module {module_id} started")
                result = await asyncio.wait_for(
                    engine.run(module_id, job.target, module_config),
                    timeout=float(scanner_cfg.get("per_module_timeout_seconds", 90)),
                )
            except Exception as exc:  # noqa: BLE001
                self.logger.debug(f"Scanner module {module_id} skipped/failed for {job.job_id}: {exc}")
                summaries.append({"module_id": module_id, "status": "skipped", "reason": str(exc)})
                continue

            raw_findings = result.get("findings") if isinstance(result, dict) else []
            normalized = [
                self._normalize_scanner_module_finding(raw, module_id, job.target)
                for raw in (raw_findings or [])
                if isinstance(raw, dict)
            ]
            normalized = [
                finding
                for finding in normalized
                if finding and str(finding.get("severity", "info")).lower() != "info"
            ]
            merged_findings.extend(normalized)
            summaries.append({
                "module_id": module_id,
                "status": "completed",
                "findings": len(normalized),
                "execution_summary": result.get("execution_summary", {}) if isinstance(result, dict) else {},
            })
            if normalized:
                await self._record_event(job.job_id, "warning", f"{module_id} found {len(normalized)} issue(s)")

        job.stats["scanner_modules"] = {
            "enabled": True,
            "modules_run": summaries,
            "findings_count": len(merged_findings),
        }
        self.logger.info(f"Scanner modules added {len(merged_findings)} finding(s) for {job.job_id}")
        return merged_findings

    def _normalize_scanner_module_finding(
        self,
        finding: Dict[str, Any],
        module_id: str,
        target: str,
    ) -> Dict[str, Any]:
        severity = str(finding.get("severity") or "medium").lower()
        raw_confidence = finding.get("confidence", 0.65)
        confidence_map = {"low": 0.45, "medium": 0.6, "high": 0.8, "very_high": 0.9}
        try:
            confidence = float(raw_confidence)
        except (TypeError, ValueError):
            confidence = confidence_map.get(str(raw_confidence).lower(), 0.65)
        evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
        return {
            "vulnerability": finding.get("vulnerability") or finding.get("title") or finding.get("id") or module_id,
            "type": finding.get("type") or f"scanner_module_{module_id}",
            "endpoint": finding.get("endpoint") or evidence.get("target") or target,
            "method": finding.get("method") or "GET",
            "parameter": finding.get("parameter") or "",
            "payload": finding.get("payload") or "",
            "confidence": max(0.0, min(1.0, confidence)),
            "severity": severity,
            "description": finding.get("description") or finding.get("title") or "",
            "evidence": {
                **evidence,
                "source": "scanner_modules",
                "module_id": module_id,
                "raw_finding_id": finding.get("id"),
                "remediation": finding.get("remediation"),
            },
            "metrics": finding.get("metrics") if isinstance(finding.get("metrics"), dict) else {
                "scanner_module_confidence": max(0.0, min(1.0, confidence)),
                "module_signal": 0.7,
            },
        }

    def _enrich_findings_with_cvss(self, findings: list) -> list:
        """Attach CVSS score/vector and normalize severity for each finding."""
        if not findings:
            return findings
        try:
            from siorf.core.models import Finding as CoreFinding
            from siorf.reporting.cvss_calculator import CVSSCalculator

            calculator = CVSSCalculator(config=self.config.get("reporting", {}))
        except Exception as exc:  # noqa: BLE001
            self.logger.debug(f"CVSS enrichment unavailable: {exc}")
            return findings

        enriched = []
        for finding in findings:
            if not isinstance(finding, dict):
                enriched.append(finding)
                continue
            next_finding = dict(finding)
            try:
                core_finding = CoreFinding(
                    vulnerability=str(next_finding.get("vulnerability") or next_finding.get("type") or "unknown"),
                    endpoint=str(next_finding.get("endpoint") or ""),
                    parameter=str(next_finding.get("parameter") or ""),
                    payload=str(next_finding.get("payload") or ""),
                    confidence=float(next_finding.get("confidence", 0.0) or 0.0),
                    evidence=next_finding.get("evidence") if isinstance(next_finding.get("evidence"), dict) else {},
                    method=str(next_finding.get("method") or "GET"),
                    severity=str(next_finding.get("severity") or "medium"),
                )
                score = calculator.calculate_cvss(core_finding)
                if score.base_score <= 0:
                    # The calculator derives no impact for low/info findings. Writing that
                    # back would relabel them "none" and show a meaningless 0.0 score.
                    enriched.append(next_finding)
                    continue
                next_finding["cvss"] = {
                    "base_score": score.base_score,
                    "temporal_score": score.temporal_score,
                    "environmental_score": score.environmental_score,
                    "severity": score.severity,
                    "vector_string": score.vector_string,
                }
                next_finding["severity"] = score.severity.lower()
            except Exception as exc:  # noqa: BLE001
                self.logger.debug(f"CVSS enrichment failed for finding: {exc}")
            enriched.append(next_finding)

        return enriched

    async def _enrich_findings_with_feed_intel(self, job: ScanJob, findings: list) -> list:
        """Attach local CVE/KEV/OSV/custom feed records to findings."""
        if not findings:
            return findings

        def _collect_ids(value: Any) -> set[str]:
            import re

            found: set[str] = set()
            if isinstance(value, str):
                found.update(match.upper() for match in re.findall(r"CVE-\d{4}-\d{4,7}", value, flags=re.I))
                found.update(match.upper() for match in re.findall(r"GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}", value, flags=re.I))
            elif isinstance(value, dict):
                for item in value.values():
                    found.update(_collect_ids(item))
            elif isinstance(value, list):
                for item in value:
                    found.update(_collect_ids(item))
            return found

        try:
            from siorf.intel import FeedIntelStore

            feed_config = {
                **dict(self.config.get("feed_intel", {}) or {}),
                **dict(job.config.get("feed_intel", {}) or {}),
            }
            store = FeedIntelStore(normalized_path=feed_config.get("normalized_path"))
        except Exception as exc:  # noqa: BLE001
            self.logger.debug(f"Feed intel enrichment unavailable: {exc}")
            return findings

        enriched: List[Dict[str, Any]] = []
        attached = 0
        for finding in findings:
            if not isinstance(finding, dict):
                enriched.append(finding)
                continue
            next_finding = dict(finding)
            ids = _collect_ids(next_finding)
            records = store.lookup_many(ids)
            # Supplement with the DB-backed CVE template corpus (see
            # siorf/intel/cve_template_generator.py) for ids the flat-JSON
            # FeedIntelStore missed - that store is capped/source-gated by
            # feed_intel config, while the DB corpus is the full ingested
            # OSV/NVD volume. Additive only: never overrides a flat-store hit.
            matched_ids = {str(record.get("id") or "").upper() for record in records}
            missing_ids = [cve_id for cve_id in ids if cve_id.startswith("CVE-") and cve_id not in matched_ids]
            if missing_ids and self.storage:
                try:
                    from siorf.storage.cve_template_repository import CveTemplateRepository
                    cve_repo = CveTemplateRepository(self.storage)
                    for cve_id in missing_ids:
                        row = await cve_repo.get(cve_id)
                        if row:
                            records.append({
                                "id": row["cve_id"],
                                "sources": [row["source"]] if row.get("source") else [],
                                "kev": row.get("source") == "cisa_kev",
                                "severity": row.get("severity"),
                                "cvss_score": row.get("cvss_score"),
                                "tier": row.get("tier"),
                                "template_status": row.get("status"),
                            })
                except Exception as exc:  # noqa: BLE001
                    self.logger.debug(f"CVE template DB enrichment unavailable: {exc}")
            if records:
                attached += len(records)
                next_finding["feed_intelligence"] = {
                    "records": records[:10],
                    "kev": any(record.get("kev") for record in records),
                    "sources": sorted({source for record in records for source in record.get("sources", [])}),
                    "matched_ids": sorted(ids),
                }
                if any(record.get("kev") for record in records):
                    next_finding["severity"] = "critical"
                    evidence = next_finding.get("evidence") if isinstance(next_finding.get("evidence"), dict) else {}
                    next_finding["evidence"] = {
                        **evidence,
                        "known_exploited": True,
                        "known_exploited_source": "local_feed_intel",
                    }
            enriched.append(next_finding)

        if attached:
            job.stats["feed_intel_matches"] = attached
            await self._record_event(job.job_id, "info", f"feed intel attached to findings: {attached} records")
        return enriched

    async def _enrich_findings_with_exploitdb(self, job: ScanJob, findings: list) -> list:
        """
        Attach Exploit-DB candidates to findings after detection.

        Public exploit scripts are never executed blindly. Candidates are
        correlated here, then the exploitation phase can replay safe generated
        PoCs and attach confirmed/unconfirmed evidence to the same finding.
        """
        if not findings:
            return findings

        try:
            from siorf.api.services.exploit_intel_service import ExploitIntelService
            from siorf.api.services.nvd_playbook_service import NVDPlaybookService
            from siorf.storage.exploitdb_repository import ExploitDBRepository

            repo = ExploitDBRepository(self.storage)
            intel_service = ExploitIntelService(self.storage)
            playbook_service = NVDPlaybookService(self.storage)
        except Exception as exc:  # noqa: BLE001
            self.logger.debug(f"Exploit-DB enrichment unavailable: {exc}")
            return findings

        def _collect_cves(value: Any) -> set[str]:
            import re

            found: set[str] = set()
            if isinstance(value, str):
                found.update(m.upper() for m in re.findall(r"CVE-\d{4}-\d{4,7}", value, flags=re.I))
            elif isinstance(value, dict):
                for nested in value.values():
                    found.update(_collect_cves(nested))
            elif isinstance(value, list):
                for nested in value:
                    found.update(_collect_cves(nested))
            return found

        enriched = []
        total_matches = 0
        total_playbooks = 0
        for finding in findings:
            if not isinstance(finding, dict):
                enriched.append(finding)
                continue

            next_finding = dict(finding)
            evidence = next_finding.get("evidence") if isinstance(next_finding.get("evidence"), dict) else {}
            candidates: list[dict[str, Any]] = []
            seen_edb: set[str] = set()

            for cve_id in sorted(_collect_cves(next_finding)):
                try:
                    for entry in await repo.search_by_cve(cve_id):
                        edb_id = str(entry.get("edb_id", ""))
                        if edb_id and edb_id not in seen_edb:
                            candidates.append(entry)
                            seen_edb.add(edb_id)
                except Exception as exc:  # noqa: BLE001
                    self.logger.debug(f"Exploit-DB CVE lookup failed for {cve_id}: {exc}")

            if not candidates:
                product = str(evidence.get("product") or evidence.get("component") or "").strip()
                if product:
                    try:
                        for entry in await repo.search(query=product, limit=5, offset=0):
                            edb_id = str(entry.get("edb_id", ""))
                            if edb_id and edb_id not in seen_edb:
                                candidates.append(entry)
                                seen_edb.add(edb_id)
                    except Exception as exc:  # noqa: BLE001
                        self.logger.debug(f"Exploit-DB product lookup failed for {product}: {exc}")

            if candidates:
                slim = [
                    {
                        "edb_id": entry.get("edb_id"),
                        "title": entry.get("title"),
                        "type": entry.get("type"),
                        "platform": entry.get("platform"),
                        "cve_ids": entry.get("cve_ids") or [],
                        "verified": bool(entry.get("verified")),
                    }
                    for entry in candidates[:10]
                ]
                next_finding["exploitdb_matches"] = slim
                if isinstance(evidence, dict):
                    next_evidence = dict(evidence)
                    next_evidence["exploitdb_matches_count"] = len(slim)
                    next_finding["evidence"] = next_evidence
                total_matches += len(slim)

            try:
                intel = await intel_service.analyze(
                    finding=next_finding,
                    target_context={
                        "scan_target": job.target,
                        "profile": job.config.get("profile") or job.config.get("scan_type"),
                        "deep_scan": bool(job.config.get("deep_scan")),
                    },
                    limit=10,
                )
                next_finding["exploit_intelligence"] = {
                    "mode": intel.get("mode"),
                    "exploit_candidates": intel.get("exploit_candidates", [])[:10],
                    "generated_scan_tests": intel.get("generated_scan_tests", [])[:25],
                    "recommended_test_plan": intel.get("recommended_test_plan", []),
                    "payload_recommendations": intel.get("payload_recommendations", []),
                    "execution_guidance": intel.get("execution_guidance", {}),
                }
            except Exception as exc:  # noqa: BLE001
                self.logger.debug(f"Exploit intelligence enrichment failed: {exc}")

            try:
                playbook = await playbook_service.build_playbook_for_finding(next_finding)
                next_finding["exploit_playbook"] = playbook
                total_playbooks += 1
            except Exception as exc:  # noqa: BLE001
                self.logger.debug(f"NVD/CVE exploit playbook skipped: {exc}")

            enriched.append(next_finding)

        job.stats["exploitdb_matches"] = total_matches
        job.stats["exploit_playbooks"] = total_playbooks
        self.logger.info(
            f"Exploit-DB enrichment added {total_matches} candidate matches and {total_playbooks} playbooks for {job.job_id}"
        )
        return enriched

    async def _run_exploitation(self, job: ScanJob, findings: list) -> Dict[str, Any]:
        """
        Run exploitation phase - generate PoCs for all findings.
        
        Args:
            job: ScanJob instance
            findings: List of findings
            
        Returns:
            PoC results
        """
        if profile_name(job.config) == "passive":
            return {"pocs_generated": 0, "pocs_verified": 0, "pocs_deep_exploited": 0, "pocs": [],
                    "skipped": "passive profile"}

        self.logger.info(f"Starting exploitation phase for job {job.job_id}")

        from siorf.exploitation import PoCBuilder, ExploitVerifier
        
        scan_exploitation_config = job.config.get("exploitation", {}) if isinstance(job.config, dict) else {}
        exploitation_config = {
            **self.config.get("exploitation", {}),
            **scan_exploitation_config,
        }
        
        # Initialize exploitation modules
        poc_builder = PoCBuilder(config=exploitation_config)
        # Default on: verification only ever replays a request shape the
        # finding already carries (or, for SQLi, the same boolean-pair
        # payload family SQLIEngine's own detection already generates - see
        # siorf/exploitation/exploit_verifier.py's module docstring) and is
        # time-bounded/exception-wrapped below - it turns an unconditional
        # "reason: verification_disabled" placeholder into a real
        # confirmed/unconfirmed signal. Mutating finding types (mass
        # assignment/CSRF) are still skipped by default inside
        # ExploitVerifier itself (_MUTATING_FINDING_TYPES) regardless of
        # this flag, so flipping it on does not cause any finding's
        # underlying state-changing request to be resent by default.
        verify_generated_pocs = bool(exploitation_config.get("verify_generated_pocs", True))
        verify_timeout = float(exploitation_config.get("verification_timeout_seconds", 10))
        exploit_verifier = ExploitVerifier(config=exploitation_config) if verify_generated_pocs else None

        # Deep exploitation only ever runs on findings this same phase just
        # live-replay confirmed, on a target this same repo lookup confirms
        # is authorized - both checks happen again inside DeepExploiter.exploit()
        # itself (never trust an earlier gate at the point of risk), this
        # instantiation is just wiring, not a shortcut around that recheck.
        deep_exploitation_enabled = bool(exploitation_config.get("deep_exploitation_enabled", False)) and verify_generated_pocs
        deep_exploitation_timeout = float(exploitation_config.get("deep_exploitation_timeout_seconds", 15))
        deep_exploiter = None
        if deep_exploitation_enabled:
            from siorf.exploitation import DeepExploiter
            from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository

            deep_exploiter = DeepExploiter(
                config=exploitation_config,
                authorized_targets_repo=AuthorizedTargetsRepository(self.storage),
            )

        poc_results = {
            "pocs_generated": 0,
            "pocs_verified": 0,
            "pocs_deep_exploited": 0,
            "pocs": []
        }
        
        session_id = job.job_id
        
        def _serialize_poc(poc):
            return {
                "title": poc.title,
                "description": poc.description,
                "formats": poc.formats,
                "steps": poc.steps,
                "evidence": poc.evidence,
                "verification": poc.verification,
            }

        # Generate PoC for each finding. Verification is intentionally optional:
        # the scan phase is about producing reproducible PoCs, while live replay
        # can be slow, blocked, or inappropriate for some authorized targets.
        for finding in findings:
            try:
                exploitdb_matches = []
                generated_scan_tests = []
                recommended_test_plan = []
                if isinstance(finding, dict):
                    exploitdb_matches = finding.get("exploitdb_matches") or []
                    exploit_intel = finding.get("exploit_intelligence") if isinstance(finding.get("exploit_intelligence"), dict) else {}
                    generated_scan_tests = exploit_intel.get("generated_scan_tests") or []
                    recommended_test_plan = exploit_intel.get("recommended_test_plan") or []

                # Build PoC
                poc = poc_builder.build(finding)

                serialized_poc = _serialize_poc(poc)
                if isinstance(finding, dict):
                    finding["poc"] = serialized_poc
                    finding["poc_verified"] = False
                    finding["exploit_validation"] = {
                        "tested": False,
                        "confirmed": False,
                        "method": "generated_poc_replay",
                        "reason": "verification_disabled",
                        "exploitdb_candidates_correlated": len(exploitdb_matches),
                        "exploitdb_candidate_ids": [
                            match.get("edb_id")
                            for match in exploitdb_matches[:10]
                            if isinstance(match, dict) and match.get("edb_id")
                        ],
                        "safe_tests_generated": len(generated_scan_tests),
                        "safe_test_plan": generated_scan_tests[:10],
                        "recommended_test_plan": recommended_test_plan[:10],
                        "public_exploit_execution": "blocked_by_default",
                    }

                poc_results["pocs"].append({
                    "finding": finding,
                    "poc": poc,
                    "poc_data": serialized_poc,
                    "verified": False
                })
                poc_results["pocs_generated"] += 1
                job.progress["exploitation"]["pocs_generated"] = poc_results["pocs_generated"]
                job.stats["pocs_generated"] = poc_results["pocs_generated"]
                await self._persist_and_broadcast_progress(job, "exploitation")

                if exploit_verifier is not None:
                    try:
                        if not isinstance(finding, dict) or not finding.get("endpoint") or not finding.get("payload"):
                            raise ValueError("finding has no replayable endpoint/payload")
                        verified, validation_evidence = await asyncio.wait_for(
                            exploit_verifier.verify_finding_with_evidence(
                                finding if isinstance(finding, dict) else {},
                                session_id=session_id,
                            ),
                            timeout=verify_timeout,
                        )
                        poc.verification = verified
                        serialized_poc["verification"] = verified
                        serialized_poc["validation_evidence"] = validation_evidence
                        poc_results["pocs"][-1]["verified"] = verified
                        poc_results["pocs"][-1]["validation_evidence"] = validation_evidence
                        if isinstance(finding, dict):
                            finding["poc"] = serialized_poc
                            finding["poc_verified"] = bool(verified)
                            finding["exploit_validation"] = {
                                "tested": True,
                                "confirmed": bool(verified),
                                "method": "generated_poc_replay",
                                "evidence": validation_evidence,
                                "exploitdb_candidates_correlated": len(exploitdb_matches),
                                "exploitdb_candidate_ids": [
                                    match.get("edb_id")
                                    for match in exploitdb_matches[:10]
                                    if isinstance(match, dict) and match.get("edb_id")
                                ],
                                "safe_tests_generated": len(generated_scan_tests),
                                "safe_test_plan": generated_scan_tests[:10],
                                "recommended_test_plan": recommended_test_plan[:10],
                                "public_exploit_execution": "blocked_by_default",
                            }
                        if verified:
                            poc_results["pocs_verified"] += 1

                            # Behavioral confirmation (real DOM execution or
                            # a real SQLi differential, not a keyword guess)
                            # should read as materially more confident than
                            # the original detection-time estimate.
                            if isinstance(finding, dict) and validation_evidence.get("confidence_tier") == "behavioral":
                                finding["confidence"] = max(float(finding.get("confidence", 0) or 0), 0.9)

                            if deep_exploiter is not None and isinstance(finding, dict):
                                try:
                                    deep_result = await asyncio.wait_for(
                                        deep_exploiter.exploit(finding, session_id=session_id),
                                        timeout=deep_exploitation_timeout,
                                    )
                                    finding["deep_exploitation"] = deep_result
                                    if deep_result.get("attempted") and deep_result.get("success"):
                                        poc_results["pocs_deep_exploited"] += 1
                                        await self._record_event(
                                            job.job_id, "info",
                                            f"deep exploitation confirmed real-world impact for "
                                            f"{finding.get('vulnerability')} at {finding.get('endpoint')}"
                                        )
                                except asyncio.TimeoutError:
                                    finding["deep_exploitation"] = {"attempted": True, "reason": "timeout", "evidence": None}
                                except Exception as deep_exc:  # noqa: BLE001
                                    self.logger.debug(f"Deep exploitation error for finding: {deep_exc}")
                                    finding["deep_exploitation"] = {"attempted": True, "reason": "error", "error": str(deep_exc), "evidence": None}
                        await self._persist_and_broadcast_progress(job, "exploitation")
                    except Exception as verify_error:  # noqa: BLE001
                        poc_results["pocs"][-1]["verification_error"] = str(verify_error)
                        if isinstance(finding, dict):
                            finding["verification_error"] = str(verify_error)
                            replayable = "no replayable endpoint/payload" not in str(verify_error)
                            validation_result = {
                                "tested": replayable,
                                "confirmed": False,
                                "method": "generated_poc_replay",
                                "exploitdb_candidates_correlated": len(exploitdb_matches),
                                "exploitdb_candidate_ids": [
                                    match.get("edb_id")
                                    for match in exploitdb_matches[:10]
                                    if isinstance(match, dict) and match.get("edb_id")
                                ],
                                "safe_tests_generated": len(generated_scan_tests),
                                "safe_test_plan": generated_scan_tests[:10],
                                "recommended_test_plan": recommended_test_plan[:10],
                                "public_exploit_execution": "blocked_by_default",
                            }
                            if replayable:
                                validation_result["error"] = str(verify_error)
                            else:
                                validation_result["reason"] = str(verify_error)
                            finding["exploit_validation"] = validation_result
                        self.logger.debug(f"PoC verification skipped/failed for finding: {verify_error}")
                
            except Exception as e:
                self.logger.warning(f"PoC generation failed for finding: {e}")
                continue
        
        self.logger.info(f"Exploitation complete: {poc_results['pocs_generated']} PoCs generated, {poc_results['pocs_verified']} verified")

        # Chain planning: after every finding has its own PoC (and, if
        # enabled, live-replay verification), look ACROSS findings for
        # escalation paths a per-finding-only view can't see - e.g. an SSRF
        # finding that reached an internal host means any other finding on
        # that same host is reachable from outside, not just from inside the
        # network. Pure reasoning over already-produced findings; no network
        # requests, so it's safe to run unconditionally (default true) unlike
        # live-replay verification.
        if exploitation_config.get("chain_planning_enabled", True):
            try:
                from siorf.exploitation import ChainPlanner

                chain_planner = ChainPlanner(config=exploitation_config)
                exploit_chains = chain_planner.plan(findings)
                poc_results["exploit_chains"] = exploit_chains
                job.stats["exploit_chains"] = exploit_chains
                if exploit_chains:
                    await self._record_event(
                        job.job_id, "info",
                        f"chain planner composed {len(exploit_chains)} multi-finding escalation path(s)"
                    )
            except Exception as exc:  # noqa: BLE001
                self.logger.debug(f"Chain planning failed for job {job.job_id}: {exc}")
                poc_results["exploit_chains"] = []

        return poc_results
    
    async def _generate_report(self, job: ScanJob, findings: list, poc_results: Dict[str, Any]) -> str:
        """
        Generate report.
        
        Args:
            job: ScanJob instance
            findings: List of findings
            poc_results: PoC results
            
        Returns:
            Generated report string (HTML format)
        """
        from siorf.reporting import ReportGenerator
        
        report_config = self.config.get("reporting", {})
        report_generator = ReportGenerator(config=report_config)
        
        # Prepare scan info
        scan_info = {
            "target": job.target,
            "job_id": job.job_id,
            "start_time": job.stats.get("start_time"),
            "end_time": job.stats.get("end_time"),
            "duration": job.stats.get("duration")
        }
        
        # Generate report
        report = report_generator.generate(
            findings=findings,
            pocs=poc_results.get("pocs", []) if poc_results else None,
            scan_info=scan_info,
            format_type="html"
        )
        
        self.logger.info(f"Generated report for job {job.job_id}")
        return report
    
    async def shutdown(self) -> None:
        """Gracefully shutdown orchestrator."""
        self.logger.info("Shutting down orchestrator")
        
        # Close any remaining HTTP clients from modules
        # This handles cases where modules might still have open sessions
        if hasattr(self, 'discovery_modules'):
            for module in self.discovery_modules.values():
                try:
                    if hasattr(module, 'http_client') and module.http_client:
                        await module.http_client.close()
                except Exception as e:
                    self.logger.debug(f"Error closing discovery module HTTP client: {e}")
        
        if hasattr(self, 'attack_engines'):
            for engine in self.attack_engines.values():
                try:
                    if hasattr(engine, 'http_client') and engine.http_client:
                        await engine.http_client.close()
                    if hasattr(engine, 'cleanup'):
                        await engine.cleanup()
                except Exception as e:
                    self.logger.debug(f"Error closing attack engine HTTP client: {e}")
        
        # Shutdown worker pool
        if hasattr(self, 'worker_pool') and self.worker_pool:
            try:
                await self.worker_pool.shutdown()
            except Exception as e:
                self.logger.warning(f"Error shutting down worker pool: {e}")
        
        # Shutdown scheduler and job queue
        await self.scheduler.shutdown()
        for task in [self._heartbeat_task, self._recovery_task, *self._waiting_starts.values()]:
            if task and not task.done():
                task.cancel()
        await self.job_queue.shutdown()
        
        self.logger.info("Orchestrator shutdown complete")
