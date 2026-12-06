"""Persistence and execution helpers for scanner accuracy benchmark runs."""

from __future__ import annotations

import json
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

from siorf.benchmarks.accuracy import BenchmarkGate, evaluate_benchmark, load_benchmark
from siorf.storage.database import Database
from siorf.storage.postgres import PostgreSQLDatabase


ROOT = Path(__file__).resolve().parents[3]
FIXTURE_ROOT = ROOT / "tests" / "fixtures"

DATASETS = {
    "phase4-core": {
        "dataset_id": "phase4-core",
        "name": "Phase 4 Core Accuracy Gate",
        "path": FIXTURE_ROOT / "phase4_accuracy_benchmark.json",
        "kind": "fixture",
        "description": "Small deterministic precision/recall gate used by smoke checks.",
    },
    "external-target-suite": {
        "dataset_id": "external-target-suite",
        "name": "External Target Expanded Suite",
        "path": FIXTURE_ROOT / "benchmarks" / "external-target-suite.json",
        "kind": "fixture",
        "description": "OWASP Benchmark, Juice Shop, DVWA/WebGoat-style, and negative-control exports.",
    },
}


class BenchmarkService:
    """Persist benchmark evidence reports and run fixture-backed gates."""

    def __init__(self, db: "Database | PostgreSQLDatabase"):
        self.db = db

    async def _ensure_table_exists(self) -> None:
        if hasattr(self.db, "__await__"):
            self.db = await self.db
        if hasattr(self.db, "connect"):
            try:
                if hasattr(self.db, "_conn") and self.db._conn is None:
                    await self.db.connect()
                elif hasattr(self.db, "_pool") and self.db._pool is None:
                    await self.db.connect()
            except Exception:
                pass
        await self.db.execute(
            """
            CREATE TABLE IF NOT EXISTS benchmark_runs (
                run_id TEXT PRIMARY KEY,
                dataset_id TEXT NOT NULL,
                source_label TEXT NOT NULL,
                status TEXT NOT NULL,
                passed BOOLEAN NOT NULL,
                gate TEXT,
                counts TEXT,
                metrics TEXT,
                report TEXT,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            )
            """
        )
        await self.db.execute("CREATE INDEX IF NOT EXISTS ix_benchmark_runs_dataset_id ON benchmark_runs(dataset_id)")
        await self.db.execute("CREATE INDEX IF NOT EXISTS ix_benchmark_runs_status ON benchmark_runs(status)")
        await self.db.execute("CREATE INDEX IF NOT EXISTS ix_benchmark_runs_passed ON benchmark_runs(passed)")

    def list_datasets(self) -> List[Dict[str, Any]]:
        datasets = []
        for dataset in DATASETS.values():
            path = Path(dataset["path"])
            datasets.append(
                {
                    **{k: v for k, v in dataset.items() if k != "path"},
                    "path": str(path.relative_to(ROOT)) if path.exists() else str(path),
                    "available": path.exists(),
                }
            )
        return datasets

    async def run_dataset(
        self,
        dataset_id: str,
        *,
        gate: Optional[Dict[str, Any]] = None,
        source_label: Optional[str] = None,
    ) -> Dict[str, Any]:
        dataset = DATASETS.get(dataset_id)
        if not dataset:
            raise ValueError("unknown benchmark dataset")
        path = Path(dataset["path"])
        if not path.exists():
            raise FileNotFoundError(f"benchmark dataset not found: {path}")
        report = evaluate_benchmark(load_benchmark(path), gate=self._gate(gate))
        return await self.save_report(
            dataset_id=dataset_id,
            source_label=source_label or dataset["name"],
            report=report,
        )

    async def save_report(self, *, dataset_id: str, source_label: str, report: Dict[str, Any]) -> Dict[str, Any]:
        await self._ensure_table_exists()
        run_id = str(uuid.uuid4())
        now = time.time()
        counts = report.get("counts") if isinstance(report.get("counts"), dict) else {}
        metrics = report.get("metrics") if isinstance(report.get("metrics"), dict) else {}
        gate = report.get("gate") if isinstance(report.get("gate"), dict) else {}
        passed = bool(report.get("passed"))
        await self.db.execute(
            """
            INSERT INTO benchmark_runs (
                run_id, dataset_id, source_label, status, passed, gate, counts,
                metrics, report, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                run_id,
                dataset_id,
                source_label,
                "completed",
                passed,
                json.dumps(gate),
                json.dumps(counts),
                json.dumps(metrics),
                json.dumps(report),
                now,
                now,
            ),
        )
        saved = await self.get_run(run_id)
        return saved or {}

    async def list_runs(
        self,
        *,
        dataset_id: Optional[str] = None,
        passed: Optional[bool] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> List[Dict[str, Any]]:
        await self._ensure_table_exists()
        query = (
            "SELECT run_id, dataset_id, source_label, status, passed, gate, counts, metrics, "
            "created_at, updated_at FROM benchmark_runs"
        )
        where: List[str] = []
        params: List[Any] = []
        if dataset_id:
            where.append("dataset_id = ?")
            params.append(dataset_id)
        if passed is not None:
            where.append("passed = ?")
            params.append(passed)
        if where:
            query += " WHERE " + " AND ".join(where)
        query += " ORDER BY updated_at DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])
        rows = await self.db.fetchall(query, tuple(params))
        return [self._decode(row, include_report=False) for row in rows]

    async def get_run(self, run_id: str) -> Optional[Dict[str, Any]]:
        await self._ensure_table_exists()
        row = await self.db.fetchone("SELECT * FROM benchmark_runs WHERE run_id = ?", (run_id,))
        if not row:
            return None
        return self._decode(row, include_report=True)

    async def delete_run(self, run_id: str) -> None:
        await self._ensure_table_exists()
        await self.db.execute("DELETE FROM benchmark_runs WHERE run_id = ?", (run_id,))

    async def summary(self) -> Dict[str, Any]:
        runs = await self.list_runs(limit=500)
        latest = runs[0] if runs else None
        passed = sum(1 for run in runs if run.get("passed"))
        failed = len(runs) - passed
        best_f1 = max((float(run.get("metrics", {}).get("f1") or 0.0) for run in runs), default=0.0)
        best_precision = max((float(run.get("metrics", {}).get("precision") or 0.0) for run in runs), default=0.0)
        best_recall = max((float(run.get("metrics", {}).get("recall") or 0.0) for run in runs), default=0.0)
        return {
            "total_runs": len(runs),
            "passed_runs": passed,
            "failed_runs": failed,
            "latest_run": latest,
            "best_metrics": {
                "precision": best_precision,
                "recall": best_recall,
                "f1": best_f1,
            },
            "datasets": self.list_datasets(),
        }

    def _decode(self, row: Dict[str, Any], *, include_report: bool) -> Dict[str, Any]:
        payload = {
            "run_id": row["run_id"],
            "dataset_id": row["dataset_id"],
            "source_label": row["source_label"],
            "status": row["status"],
            "passed": bool(row["passed"]),
            "gate": json.loads(row.get("gate") or "{}"),
            "counts": json.loads(row.get("counts") or "{}"),
            "metrics": json.loads(row.get("metrics") or "{}"),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }
        if include_report:
            payload["report"] = json.loads(row.get("report") or "{}")
        return payload

    @staticmethod
    def _gate(data: Optional[Dict[str, Any]]) -> BenchmarkGate:
        if not data:
            return BenchmarkGate()
        allowed = {
            "min_precision",
            "min_recall",
            "min_f1",
            "max_false_positive_rate",
            "min_evidence_tier",
        }
        values = {key: value for key, value in data.items() if key in allowed and value is not None}
        return BenchmarkGate(**values)


_benchmark_service: Optional[BenchmarkService] = None


async def get_benchmark_service() -> BenchmarkService:
    global _benchmark_service
    from siorf.api.dependencies import get_database

    if _benchmark_service is None:
        db = await get_database()
        _benchmark_service = BenchmarkService(db)
    return _benchmark_service
