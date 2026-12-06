"""
ML Auto-Trainer - keeps MLPatternRecognizer continuously up to date by
periodically re-running the existing MLTrainingPipeline against recently
completed scans, with zero changes to ml_training.py or
ml_pattern_recognizer.py themselves.

Runs as a single background asyncio task (started from the FastAPI
lifespan, mirroring every other fire-and-forget background task in this
codebase, e.g. orchestrator scan execution) that wakes up on an interval,
pulls findings from completed scans via ScanService (the same data access
path siorf/api/routers/findings.py already uses), feeds them through
MLTrainingPipeline.collect_data() + train_model(), and stops cleanly on
cancellation (server shutdown).
"""

import asyncio
from typing import Any, Dict, Optional

from siorf.api.services.scan_service import ScanService
from siorf.core.ml_training import MLTrainingPipeline
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)


class MLAutoTrainer:
    """Periodic background retraining loop for MLPatternRecognizer."""

    def __init__(self, scan_service: ScanService, config: Optional[Dict[str, Any]] = None):
        self.scan_service = scan_service
        self.config = config or {}
        self.logger = logger

        auto_train_cfg = self.config.get("auto_train", {}) or {}
        self.interval_seconds = float(self.config.get("retrain_interval", 86400))
        self.scan_lookback = int(auto_train_cfg.get("scan_lookback", 500))
        self.min_training_samples = int(auto_train_cfg.get("min_training_samples", 100))

        self.pipeline = MLTrainingPipeline(config={
            **self.config,
            "min_training_samples": self.min_training_samples,
        })
        self._task: Optional[asyncio.Task] = None

    def start(self) -> None:
        if self._task is not None:
            return
        self._task = asyncio.create_task(self._run_loop())
        self.logger.info(
            f"ML auto-trainer started (interval={self.interval_seconds}s, "
            f"min_training_samples={self.min_training_samples})"
        )

    async def stop(self) -> None:
        if self._task is None:
            return
        self._task.cancel()
        try:
            await self._task
        except asyncio.CancelledError:
            pass
        self._task = None

    async def _run_loop(self) -> None:
        while True:
            try:
                await self._retrain_once()
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                self.logger.error(f"ML auto-trainer cycle failed: {exc}", exc_info=True)
            try:
                await asyncio.sleep(self.interval_seconds)
            except asyncio.CancelledError:
                raise

    async def _retrain_once(self) -> None:
        scans, _ = await self.scan_service.list_scans(
            status="completed", limit=self.scan_lookback, offset=0,
        )
        if not scans:
            self.logger.debug("ML auto-trainer: no completed scans yet, skipping cycle")
            return

        all_findings = []
        for scan in scans:
            findings = await self.scan_service.get_findings(
                scan_id=scan.job_id, limit=10000, offset=0,
            )
            all_findings.extend(findings)

        # The anomaly model needs normal responses. Findings are positives, so
        # they never count towards the minimum; without a normal baseline in
        # the stored scans, no model is trained.
        normal_results = [
            {"response": scan.stats["response"]}
            for scan in scans
            if isinstance(getattr(scan, "stats", None), dict) and scan.stats.get("response")
        ]
        if len(normal_results) < self.min_training_samples:
            self.logger.info(
                f"ML auto-trainer: {len(normal_results)} normal-response samples < "
                f"{self.min_training_samples} minimum ({len(all_findings)} findings are positives only); "
                "no model trained"
            )
            return
        training_data = self.pipeline.collect_data(scan_results=normal_results, findings=all_findings)

        success, version = self.pipeline.train_model(training_data)
        if success:
            self.logger.info(f"ML auto-trainer: trained new model version {version}")
        else:
            self.logger.warning("ML auto-trainer: training run did not produce a model")


_auto_trainer: Optional[MLAutoTrainer] = None


def start_ml_auto_trainer(scan_service: ScanService, config: Optional[Dict[str, Any]] = None) -> MLAutoTrainer:
    global _auto_trainer
    if _auto_trainer is None:
        _auto_trainer = MLAutoTrainer(scan_service, config=config)
        _auto_trainer.start()
    return _auto_trainer


async def stop_ml_auto_trainer() -> None:
    global _auto_trainer
    if _auto_trainer is not None:
        await _auto_trainer.stop()
        _auto_trainer = None
