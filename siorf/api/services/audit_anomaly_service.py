"""
Audit Anomaly Service - persistence for AuditAnomalyDetector's findings,
plus a periodic background runner that feeds it.

Persistence follows SASTService's CRUD/DI-factory shape
(siorf/api/services/sast_service.py): raw parameterized SQL via
self.db.execute/.fetchone/.fetchall, module-level singleton + async
factory for FastAPI Depends.

The periodic runner (AuditAnomalyRunner) follows siorf/core/ml_auto_trainer.py's
exact background-asyncio-task pattern: started from the FastAPI lifespan,
wakes on an interval, stops cleanly on cancellation (server shutdown).
Runs on an interval rather than per-audit-write because burst-pattern
detection inherently needs a window of accumulated data to be meaningful.
"""

import asyncio
import json
import time
import uuid
from typing import Any, Dict, List, Optional

from siorf.storage.database import Database
from siorf.storage.postgres import PostgreSQLDatabase
from siorf.utils.logger import Logger


class AuditAnomalyService:
    """Service layer for audit-anomaly persistence and acknowledgement."""

    def __init__(self, db: "Database | PostgreSQLDatabase"):
        self.db = db
        self.logger = Logger.get_logger(__name__)

    async def _ensure_table_exists(self) -> None:
        if hasattr(self.db, "__await__"):
            self.db = await self.db
        if hasattr(self.db, "connect"):
            try:
                if hasattr(self.db, "_conn") and self.db._conn is None:
                    await self.db.connect()
                elif hasattr(self.db, "_pool") and self.db._pool is None:
                    await self.db.connect()
                elif not hasattr(self.db, "_conn") and not hasattr(self.db, "_pool"):
                    await self.db.connect()
            except Exception:
                pass

    async def save_anomaly(self, anomaly) -> str:
        """
        Args:
            anomaly: an AuditAnomaly (siorf/detection/audit_anomaly_detector.py).

        Returns:
            The anomaly_id it was saved under.
        """
        try:
            await self._ensure_table_exists()
            await self.db.execute(
                """
                INSERT INTO audit_anomalies (
                    anomaly_id, anomaly_type, severity, actor, entries_involved,
                    description, detected_at, acknowledged
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 0)
                """,
                (
                    anomaly.anomaly_id,
                    anomaly.anomaly_type,
                    anomaly.severity,
                    anomaly.actor,
                    json.dumps(anomaly.entries_involved),
                    anomaly.description,
                    anomaly.detected_at,
                ),
            )
            return anomaly.anomaly_id
        except Exception as e:
            self.logger.error(f"Failed to save audit anomaly {anomaly.anomaly_id}: {e}")
            raise

    async def list_anomalies(
        self, acknowledged: Optional[bool] = None, limit: int = 100, offset: int = 0
    ) -> List[Dict[str, Any]]:
        try:
            await self._ensure_table_exists()
            query = "SELECT * FROM audit_anomalies"
            params: List[Any] = []
            if acknowledged is not None:
                query += " WHERE acknowledged = ?"
                params.append(1 if acknowledged else 0)
            query += " ORDER BY detected_at DESC LIMIT ? OFFSET ?"
            params.extend([limit, offset])

            rows = await self.db.fetchall(query, tuple(params))
            return [self._decode(row) for row in rows]
        except Exception as e:
            self.logger.error(f"Failed to list audit anomalies: {e}")
            return []

    async def acknowledge_anomaly(self, anomaly_id: str) -> bool:
        try:
            await self._ensure_table_exists()
            existing = await self.db.fetchone(
                "SELECT anomaly_id FROM audit_anomalies WHERE anomaly_id = ?", (anomaly_id,)
            )
            if not existing:
                return False
            await self.db.execute(
                "UPDATE audit_anomalies SET acknowledged = 1 WHERE anomaly_id = ?", (anomaly_id,)
            )
            return True
        except Exception as e:
            self.logger.error(f"Failed to acknowledge audit anomaly {anomaly_id}: {e}")
            raise

    def _decode(self, row: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "anomaly_id": row["anomaly_id"],
            "anomaly_type": row["anomaly_type"],
            "severity": row["severity"],
            "actor": row["actor"],
            "entries_involved": json.loads(row["entries_involved"] or "[]"),
            "description": row["description"],
            "detected_at": row["detected_at"],
            "acknowledged": bool(row["acknowledged"]),
        }


_audit_anomaly_service: Optional[AuditAnomalyService] = None


async def get_audit_anomaly_service() -> AuditAnomalyService:
    """FastAPI DI provider, mirrors get_sast_service()."""
    global _audit_anomaly_service
    from siorf.api.dependencies import get_database

    if _audit_anomaly_service is None:
        db = await get_database()
        _audit_anomaly_service = AuditAnomalyService(db)
    return _audit_anomaly_service


class AuditAnomalyRunner:
    """
    Periodic background loop: every `interval_seconds`, pulls the last
    `window_hours` of audit entries, runs AuditAnomalyDetector.analyze_recent()
    (including hash-chain verification), and persists any anomalies found.
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        self.interval_seconds = float(self.config.get("interval_seconds", 900.0))  # 15 min default
        self.window_hours = int(self.config.get("window_hours", 24))
        self._task: Optional[asyncio.Task] = None

    def start(self) -> None:
        if self._task is not None:
            return
        self._task = asyncio.create_task(self._run_loop())
        self.logger.info(
            f"Audit anomaly runner started (interval={self.interval_seconds}s, "
            f"window={self.window_hours}h)"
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
                await self._detect_once()
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                self.logger.error(f"Audit anomaly detection cycle failed: {exc}", exc_info=True)
            try:
                await asyncio.sleep(self.interval_seconds)
            except asyncio.CancelledError:
                raise

    async def _detect_once(self) -> None:
        from siorf.api.dependencies import get_database
        from siorf.api.services.audit_service import AuditService
        from siorf.detection.audit_anomaly_detector import AuditAnomalyDetector

        audit_service = AuditService(await get_database())
        anomaly_service = await get_audit_anomaly_service()

        cutoff = time.time() - self.window_hours * 3600
        audit_list = await audit_service.list_audits(limit=5000)
        recent_entries = [
            e.model_dump() for e in audit_list.items if e.created_at >= cutoff
        ]

        chain_result = await audit_service.verify_chain_integrity()
        chain_verification = {
            "valid": chain_result.valid,
            "broken_entry_id": chain_result.broken_entry_id,
        }

        detector = AuditAnomalyDetector(config=self.config)
        anomalies = detector.analyze_recent(
            recent_entries, window_hours=self.window_hours, chain_verification=chain_verification,
        )

        for anomaly in anomalies:
            try:
                await anomaly_service.save_anomaly(anomaly)
            except Exception as exc:  # noqa: BLE001
                self.logger.error(f"Failed to persist audit anomaly {anomaly.anomaly_id}: {exc}")

        if anomalies:
            self.logger.warning(f"Audit anomaly detection found {len(anomalies)} anomaly(ies)")


_audit_anomaly_runner: Optional[AuditAnomalyRunner] = None


def start_audit_anomaly_runner(config: Optional[Dict[str, Any]] = None) -> AuditAnomalyRunner:
    global _audit_anomaly_runner
    if _audit_anomaly_runner is None:
        _audit_anomaly_runner = AuditAnomalyRunner(config=config)
        _audit_anomaly_runner.start()
    return _audit_anomaly_runner


async def stop_audit_anomaly_runner() -> None:
    global _audit_anomaly_runner
    if _audit_anomaly_runner is not None:
        await _audit_anomaly_runner.stop()
        _audit_anomaly_runner = None
