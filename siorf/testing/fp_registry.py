"""
False-positive tracking registry - records the expected vs actual result of
each regression-lab test run so drift/false-positive-rate can be tracked
over time (fp_tracking_registry table, migration 0005). Distinct from the
lab pytest files themselves (tests/attack_engine/test_*_lab.py), which
exercise a real engine against a real vulnerable-lab fixture and then call
into this registry to persist the outcome.
"""

from __future__ import annotations

import json
import time
from typing import Any, Dict, List, Optional


class FPTrackingRegistry:
    def __init__(self, db: Any):
        self.db = db

    async def record(
        self,
        *,
        test_id: str,
        vuln_class: str,
        expected_result: str,
        actual_result: str,
        proof_status: Optional[str] = None,
        run_metadata: Optional[Dict[str, Any]] = None,
    ) -> None:
        await self.db.execute(
            """
            INSERT INTO fp_tracking_registry (
                test_id, vuln_class, expected_result, last_run_at,
                last_actual_result, matches_expected, proof_status, run_metadata
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                test_id,
                vuln_class,
                expected_result,
                time.time(),
                actual_result,
                1 if actual_result == expected_result else 0,
                proof_status,
                json.dumps(run_metadata or {}),
            ),
        )

    async def history(
        self,
        test_id: Optional[str] = None,
        vuln_class: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        query = "SELECT * FROM fp_tracking_registry WHERE 1=1"
        params: List[Any] = []
        if test_id:
            query += " AND test_id = ?"
            params.append(test_id)
        if vuln_class:
            query += " AND vuln_class = ?"
            params.append(vuln_class)
        query += " ORDER BY last_run_at DESC LIMIT ?"
        params.append(limit)
        return await self.db.fetchall(query, tuple(params))

    async def fp_rate(self, vuln_class: Optional[str] = None) -> List[Dict[str, Any]]:
        """Accuracy breakdown per vuln_class.

        Each lab run carries an ``expected_result``: ``vulnerable`` for a
        deliberately-vulnerable case, anything else for a safe-control case.
        A mismatch on a control is a *false positive* (flagged when it should
        not be); a mismatch on a vulnerable case is a *false negative* (a
        miss). Reporting them separately is the honest signal - the old code
        lumped both into a single number it mislabelled ``fp_rate``.
        """
        if vuln_class:
            rows = await self.db.fetchall(
                "SELECT vuln_class, expected_result, matches_expected "
                "FROM fp_tracking_registry WHERE vuln_class = ?",
                (vuln_class,),
            )
        else:
            rows = await self.db.fetchall(
                "SELECT vuln_class, expected_result, matches_expected FROM fp_tracking_registry"
            )

        totals: Dict[str, Dict[str, int]] = {}
        for row in rows:
            bucket = totals.setdefault(
                row["vuln_class"],
                {"total": 0, "positive": 0, "control": 0, "fp": 0, "fn": 0},
            )
            bucket["total"] += 1
            is_positive = str(row["expected_result"]).strip().lower() == "vulnerable"
            if is_positive:
                bucket["positive"] += 1
                if not row["matches_expected"]:
                    bucket["fn"] += 1
            else:
                bucket["control"] += 1
                if not row["matches_expected"]:
                    bucket["fp"] += 1

        def _rate(numerator: int, denominator: int) -> float:
            return round(numerator / denominator, 4) if denominator else 0.0

        summary: List[Dict[str, Any]] = []
        for vc, c in totals.items():
            mismatches = c["fp"] + c["fn"]
            summary.append({
                "vuln_class": vc,
                "total_runs": c["total"],
                "control_runs": c["control"],
                "positive_runs": c["positive"],
                "false_positives": c["fp"],
                "false_negatives": c["fn"],
                "mismatches": mismatches,
                # True false-positive rate: controls wrongly flagged / all controls.
                "fp_rate": _rate(c["fp"], c["control"]),
                # True false-negative (miss) rate: vulnerable cases missed / all vulnerable cases.
                "fn_rate": _rate(c["fn"], c["positive"]),
                # Overall disagreement with ground truth.
                "mismatch_rate": _rate(mismatches, c["total"]),
                "accuracy": _rate(c["total"] - mismatches, c["total"]),
            })
        return summary
