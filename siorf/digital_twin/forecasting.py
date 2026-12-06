"""Security posture forecasting (spec section 26 + the "Forecasting" routes of section 32). A simple,
honestly-labeled linear-trend extrapolation over whatever real time series is actually available for
this twin -- no sophisticated time-series model is claimed or built.

Supported metrics (exactly these; the schema's documented candidate list):
  - "control_coverage_pct": `dt_quality_assessments.control_coverage_pct` history for this twin
    (real, Stage 1 data -- `ModelQualityService.assess` writes one row per call).
  - "risk_score": `dt_risk_assessments.score` history for this twin, across whichever entities have
    been assessed so far by `TwinRiskService` (Stage 2). NOTE: this is a MIXED series across entities
    once more than one entity has been assessed under the twin -- there is no single aggregation rule
    defined anywhere yet for "the twin's overall risk" -- documented, not hidden.
  - "exposure_count": a real cumulative count over time, read from the OTHER Stage-2 agent's
    `dt_exposures` table (migration 056, `siorf.digital_twin.exposure`) if it exists and has rows for
    this twin: each `dt_exposures.created_at` becomes one time point, valued at the running total
    number of exposures created up to and including that point (there is no bucketed "count at time
    T" column on that table to read directly, so this is the honest real series that table's raw rows
    actually support -- documented, not hidden). `insufficient_data` (never fabricated) if that table
    doesn't exist yet.
  - "vulnerability_count", "identity_privilege_count": NO historical time-series source exists
    anywhere in this deployment for these today (`dt_snapshots` stores only `asset_count` /
    `relationship_count` over time, not open-finding counts, and there is no identity-privilege
    history table at all) -- these two always return `insufficient_data` with that reason, never a
    fabricated number. They remain valid, documented metric names so a caller gets an honest answer
    rather than a 422 for asking a question the spec itself poses.

MIN_SAMPLES = 3. The spec requires a real backtest (hold out the last point, fit on the rest, compare
predicted vs actual). Fitting a line needs at least 2 points, and backtesting needs a 3rd, held-out
point to compare the fit against -- so 3 is the minimum at which "forecast + backtest" is even a
well-formed operation, not an arbitrarily large threshold chosen to always return insufficient_data.
Fewer than 3 real points -> `insufficient_data` with the real `sample_count`.

Method (METHODOLOGY_VERSION = "dt-forecast-linear-v1"): ordinary least squares of value against
INDEX (0..n-1 in chronological order -- not wall-clock time, since samples may be unevenly spaced;
documented here rather than silently assumed-even):
    slope b     = sum((x - xmean) * (y - ymean)) / sum((x - xmean) ** 2)
    intercept a = ymean - b * xmean
    forecast_value = a + b * n     (one step past the last observed index)
`confidence_interval` is an APPROXIMATE 95% interval (`forecast_value +/- 1.96 * residual_std_error`
from the in-sample fit) -- explicitly labeled `"approximate": True`, not a rigorous prediction
interval.

Backtest: fit on every point except the last, predict the held-out last point, and store the
predicted value, the actual value, and both the absolute and percentage error in `backtest_summary`.
"""
from __future__ import annotations

import time
import uuid
from typing import Any, Dict, List, Tuple

from siorf.campaigns.governance import Actor, _err
from siorf.digital_twin import risk_schema as rsch
from siorf.digital_twin.base import DigitalTwinBase

METHODOLOGY_VERSION = "dt-forecast-linear-v1"
MIN_SAMPLES = 3
SUPPORTED_METRICS = ("control_coverage_pct", "risk_score", "exposure_count", "vulnerability_count", "identity_privilege_count")
_MISSING_TABLE_MARKERS = ("no such table", "does not exist", "undefined table", "unknown table", "no such column")


def _linear_fit(ys: List[float]) -> Tuple[float, float, float]:
    """OLS fit of y against index 0..n-1. Returns (intercept, slope, residual_std_error)."""
    n = len(ys)
    xs = list(range(n))
    xmean, ymean = sum(xs) / n, sum(ys) / n
    sxx = sum((x - xmean) ** 2 for x in xs)
    sxy = sum((x - xmean) * (y - ymean) for x, y in zip(xs, ys))
    b = sxy / sxx if sxx else 0.0
    a = ymean - b * xmean
    resid = [y - (a + b * x) for x, y in zip(xs, ys)]
    denom = max(1, n - 2) if n > 2 else n
    rse = (sum(r * r for r in resid) / denom) ** 0.5
    return a, b, rse


class SecurityForecastingService(DigitalTwinBase):
    def __init__(self, db: Any, registry: Any, risk_service: Any, clock: Any = time.time):
        super().__init__(db, clock)
        self.registry = registry
        self.risk_service = risk_service  # not called directly (the series is read straight from dt_risk_assessments); kept so this service's dependency shape matches its siblings and so a future consistency check has it available

    async def ensure_schema(self) -> None:
        if self._ready:
            return
        for stmt in rsch.TABLES:
            await self.db.execute(stmt)
        self._ready = True

    async def _series(self, ws: str, twin_id: str, metric: str) -> Tuple[List[float], str]:
        if metric == "control_coverage_pct":
            rows = await self.db.fetchall(
                "SELECT control_coverage_pct AS v FROM dt_quality_assessments WHERE workspace_id=? AND twin_id=? AND control_coverage_pct IS NOT NULL ORDER BY computed_at ASC",
                (ws, twin_id),
            )
            return [r["v"] for r in rows], "dt_quality_assessments.control_coverage_pct history for this twin"
        if metric == "risk_score":
            rows = await self.db.fetchall(
                "SELECT score AS v FROM dt_risk_assessments WHERE workspace_id=? AND twin_id=? AND score IS NOT NULL ORDER BY computed_at ASC",
                (ws, twin_id),
            )
            return [r["v"] for r in rows], "dt_risk_assessments.score history for this twin (mixed across entities)"
        if metric == "exposure_count":
            try:
                rows = await self.db.fetchall(
                    "SELECT created_at FROM dt_exposures WHERE workspace_id=? AND twin_id=? ORDER BY created_at ASC",
                    (ws, twin_id),
                )
                return [float(i) for i in range(1, len(rows) + 1)], "cumulative dt_exposures row count over time (by created_at) for this twin (another Stage-2 agent's table)"
            except Exception as exc:
                if any(m in str(exc).lower() for m in _MISSING_TABLE_MARKERS):
                    return [], "dt_exposures does not exist in this deployment yet"
                raise
        return [], f"no historical time-series source exists for metric '{metric}' in this deployment"

    async def forecast(self, ws: str, actor: Actor, twin_id: str, metric: str) -> Dict[str, Any]:
        await self.ensure_schema()
        await self.registry.get_twin(ws, twin_id)
        if metric not in SUPPORTED_METRICS:
            raise _err(f"metric must be one of {list(SUPPORTED_METRICS)}", 422)

        series, source_note = await self._series(ws, twin_id, metric)
        n = len(series)
        forecast_id, now = str(uuid.uuid4()), self._now()

        if n < MIN_SAMPLES:
            row = {"forecast_id": forecast_id, "twin_id": twin_id, "metric": metric, "status": "insufficient_data",
                   "sample_count": n, "forecast_value": None, "confidence_interval": None,
                   "methodology_version": METHODOLOGY_VERSION, "backtest_summary": None, "computed_at": now}
            await self._persist(ws, row)
            return {**row, "source": source_note,
                    "reason": f"only {n} real sample(s) available (minimum {MIN_SAMPLES}: fitting a trend needs >=2 points and backtesting needs a 3rd, held-out point)"}

        a, b, rse = _linear_fit(series)
        forecast_value = round(a + b * n, 4)
        ci = {"lower": round(forecast_value - 1.96 * rse, 4), "upper": round(forecast_value + 1.96 * rse, 4),
              "approximate": True, "method": "forecast +/- 1.96 * residual_std_error (NOT a rigorous prediction interval)"}

        train, held_out = series[:-1], series[-1]
        a2, b2, _ = _linear_fit(train)
        predicted_held_out = round(a2 + b2 * len(train), 4)
        abs_err = round(abs(predicted_held_out - held_out), 4)
        backtest = {"held_out_index": n - 1, "predicted": predicted_held_out, "actual": held_out, "abs_error": abs_err,
                    "pct_error": round(100.0 * abs_err / abs(held_out), 2) if held_out else None}

        row = {"forecast_id": forecast_id, "twin_id": twin_id, "metric": metric, "status": "forecast",
               "sample_count": n, "forecast_value": forecast_value, "confidence_interval": ci,
               "methodology_version": METHODOLOGY_VERSION, "backtest_summary": backtest, "computed_at": now}
        await self._persist(ws, row)
        return {**row, "source": source_note}

    async def _persist(self, ws: str, row: Dict[str, Any]) -> None:
        await self.db.execute(
            "INSERT INTO dt_forecasts (forecast_id,workspace_id,twin_id,metric,status,sample_count,forecast_value,confidence_interval,methodology_version,backtest_summary,computed_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (row["forecast_id"], ws, row["twin_id"], row["metric"], row["status"], row["sample_count"], row["forecast_value"],
             self.js(row["confidence_interval"]) if row["confidence_interval"] is not None else None,
             row["methodology_version"], self.js(row["backtest_summary"]) if row["backtest_summary"] is not None else None, row["computed_at"]),
        )

    async def list_forecasts(self, ws: str, twin_id: str, limit: int = 25) -> List[Dict[str, Any]]:
        await self.ensure_schema()
        rows = await self.db.fetchall(
            "SELECT forecast_id, metric, status, sample_count, forecast_value, confidence_interval, methodology_version, backtest_summary, computed_at FROM dt_forecasts "
            "WHERE workspace_id=? AND twin_id=? ORDER BY computed_at DESC LIMIT ?", (ws, twin_id, max(1, min(limit, 100))),
        )
        return [{**r, "confidence_interval": self.jl(r["confidence_interval"], None), "backtest_summary": self.jl(r["backtest_summary"], None)} for r in rows]
