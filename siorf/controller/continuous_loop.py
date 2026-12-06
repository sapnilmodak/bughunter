"""
Continuous Scan Loop - Autonomous recurring scan/detection loop

Re-triggers scanning + detection for configured targets on a fixed
interval, and immediately on newly-discovered targets (e.g. from ASM).
Exploitation execution is deliberately excluded from this automatic
loop: findings surface for review, and PoC verification only ever
runs in the safe/local mode the orchestrator already defaults to.
This loop never fires an exploit unattended.
"""

import asyncio
import time
from typing import Any, Awaitable, Callable, Dict, Optional, Set

from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository
from siorf.utils.logger import Logger


class ContinuousScanLoop:
    """
    Autonomous loop that keeps configured targets under continuous
    scan/detection coverage without requiring a manual re-trigger.

    Two trigger paths, both driving the same `_scan_target`:
      - a fixed-interval sweep over `targets`
      - `trigger_now(target)`, called externally (e.g. by ASMService)
        when a new asset is discovered, for an immediate out-of-cycle scan
    """

    def __init__(
        self,
        orchestrator: Any,
        config: Optional[Dict[str, Any]] = None,
    ):
        self.orchestrator = orchestrator
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)

        self.enabled: bool = bool(self.config.get("enabled", False))
        self.interval_seconds: float = float(self.config.get("interval_seconds", 3600))
        self.targets: Set[str] = set(self.config.get("targets", []) or [])
        # Airgapped: never let loop-triggered scans reach out to external
        # feeds (exploit-db sync, CVE feeds, etc). Scanner modules that hit
        # third-party services must consult this flag and no-op.
        self.airgapped: bool = bool(self.config.get("airgapped", True))
        # Base scan config merged into every loop-triggered job. Exploitation
        # is forced safe regardless of what's in here (see _job_config).
        self.scan_config: Dict[str, Any] = dict(self.config.get("scan_config", {}))

        self._task: Optional[asyncio.Task] = None
        self._stopping = asyncio.Event()
        self._last_run: Dict[str, float] = {}

    def _job_config(self) -> Dict[str, Any]:
        """Build the per-job config for a loop-triggered scan.

        Exploitation is always run in generate+verify-only mode - deep
        exploitation (live PoC firing) is never enabled for a scan this
        loop starts on its own, no matter what scan_config says. A human
        has to explicitly launch exploitation for a specific job.
        """
        cfg = dict(self.scan_config)
        exploitation_cfg = dict(cfg.get("exploitation", {}))
        exploitation_cfg["deep_exploitation_enabled"] = False
        cfg["exploitation"] = exploitation_cfg
        if self.airgapped:
            cfg["airgapped"] = True
        return cfg

    async def _is_authorized(self, target: str) -> bool:
        """Same gate manual scans pass. Any failure to check means "no".

        This loop launches via orchestrator.create_scan_job directly (not
        scan_service), so it routes through TargetAuthorizationService here to
        get the same registry + governance + fail-closed IP/DNS-rebinding policy
        as a manual scan, rather than a bare allow-list lookup.
        """
        try:
            await self.orchestrator._ensure_storage()
            from siorf.core.target_authorization import authorize_target, WEB_SCAN

            decision = await authorize_target(
                AuthorizedTargetsRepository(self.orchestrator.storage), target,
                operation=WEB_SCAN, soft_resolution=True)
        except Exception as e:
            self.logger.error(f"Continuous loop could not check authorization for {target}: {e}")
            return False
        if not decision.allowed:
            self.logger.warning(
                f"Continuous loop authorization denied for {target}: {decision.reason}")
        return bool(decision.allowed)

    async def _scan_target(self, target: str) -> None:
        # Checked on every run: an entry can expire or be revoked while the
        # target stays in the loop, and ASM adds assets nobody has approved.
        if not await self._is_authorized(target):
            self.logger.warning(f"Continuous loop skipped {target}: not in Authorized Targets")
            return
        try:
            job = await self.orchestrator.create_scan_job(target, config=self._job_config())
            await self.orchestrator.start_scan(job.job_id)
            self._last_run[target] = time.time()
            self.logger.info(f"Continuous loop started scan {job.job_id} for {target}")
        except Exception as e:
            self.logger.error(f"Continuous loop failed to start scan for {target}: {e}")

    async def trigger_now(self, target: str) -> None:
        """Trigger an immediate out-of-cycle scan for a newly seen target."""
        if not self.enabled:
            return
        self.targets.add(target)
        await self._scan_target(target)

    def add_target(self, target: str) -> None:
        self.targets.add(target)

    def remove_target(self, target: str) -> None:
        self.targets.discard(target)
        self._last_run.pop(target, None)

    def status(self) -> Dict[str, Any]:
        return {
            "enabled": self.enabled,
            "running": bool(self._task and not self._task.done()),
            "interval_seconds": self.interval_seconds,
            "airgapped": self.airgapped,
            "targets": sorted(self.targets),
            "last_run": dict(self._last_run),
        }

    async def _run(self) -> None:
        self.logger.info(
            f"Continuous scan loop starting (interval={self.interval_seconds}s, "
            f"targets={len(self.targets)}, airgapped={self.airgapped})"
        )
        while not self._stopping.is_set():
            for target in list(self.targets):
                if self._stopping.is_set():
                    break
                await self._scan_target(target)
            try:
                await asyncio.wait_for(self._stopping.wait(), timeout=self.interval_seconds)
            except asyncio.TimeoutError:
                pass
        self.logger.info("Continuous scan loop stopped")

    def start(self) -> bool:
        if not self.enabled:
            return False
        if self._task and not self._task.done():
            return False
        self._stopping.clear()
        self._task = asyncio.create_task(self._run())
        return True

    async def stop(self) -> None:
        if not self._task:
            return
        self._stopping.set()
        try:
            await self._task
        finally:
            self._task = None

    async def set_enabled(self, enabled: bool) -> Dict[str, Any]:
        """Toggle the loop at runtime (e.g. from the UI), without restarting the server."""
        self.enabled = enabled
        if enabled:
            self.start()
        else:
            await self.stop()
        return self.status()
