"""Digital Twin risk-intelligence tables (migration 058) -- Phase 7 Stage 2 (predictive risk,
propagation, remediation prioritization, posture forecasting). Additive, table prefix `dt_`, same
conventions as `siorf.digital_twin.schema`: this same DDL list is executed by
`DigitalTwinBase.ensure_schema()` (fresh/test databases) and by the Alembic migration (existing,
already-migrated databases).

Cross-module references are stored BY VALUE only, never as a real foreign key across modules:
`dt_risk_assessments.twin_id` / `dt_risk_propagation_runs.twin_id` / `dt_remediation_rankings.twin_id`
/ `dt_forecasts.twin_id` all point at `dt_models.twin_id` (Stage 1's twin registry), the same way
Stage 1's own `dt_sync_jobs.twin_id` does.
"""
from __future__ import annotations

from typing import List

TS = "DOUBLE PRECISION"

TABLE_NAMES = ("dt_risk_assessments", "dt_risk_propagation_runs", "dt_remediation_rankings", "dt_forecasts")

TABLES: List[str] = [
    f"""CREATE TABLE IF NOT EXISTS dt_risk_assessments (
        risk_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, twin_id TEXT NOT NULL REFERENCES dt_models(twin_id),
        entity_kind TEXT NOT NULL, entity_id TEXT NOT NULL, score REAL, level TEXT NOT NULL,
        factors TEXT NOT NULL, methodology_version TEXT NOT NULL, policy_digest TEXT NOT NULL, computed_at {TS} NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_dt_risk_twin ON dt_risk_assessments (workspace_id, twin_id, computed_at)",
    "CREATE INDEX IF NOT EXISTS ix_dt_risk_entity ON dt_risk_assessments (workspace_id, twin_id, entity_kind, entity_id, computed_at)",
    f"""CREATE TABLE IF NOT EXISTS dt_risk_propagation_runs (
        run_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, twin_id TEXT NOT NULL REFERENCES dt_models(twin_id),
        source_entity_kind TEXT NOT NULL, source_entity_id TEXT NOT NULL, attenuation_factor REAL NOT NULL, max_hops INTEGER NOT NULL,
        results TEXT NOT NULL, cycles_detected INTEGER NOT NULL DEFAULT 0, computed_at {TS} NOT NULL, created_by TEXT NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_dt_propagation_twin ON dt_risk_propagation_runs (workspace_id, twin_id, computed_at)",
    f"""CREATE TABLE IF NOT EXISTS dt_remediation_rankings (
        ranking_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, twin_id TEXT NOT NULL REFERENCES dt_models(twin_id),
        ranked_items TEXT NOT NULL, methodology_version TEXT NOT NULL, computed_at {TS} NOT NULL, created_by TEXT NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_dt_rankings_twin ON dt_remediation_rankings (workspace_id, twin_id, computed_at)",
    f"""CREATE TABLE IF NOT EXISTS dt_forecasts (
        forecast_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, twin_id TEXT NOT NULL REFERENCES dt_models(twin_id),
        metric TEXT NOT NULL, status TEXT NOT NULL, sample_count INTEGER NOT NULL DEFAULT 0, forecast_value REAL,
        confidence_interval TEXT, methodology_version TEXT NOT NULL, backtest_summary TEXT, computed_at {TS} NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_dt_forecasts_twin ON dt_forecasts (workspace_id, twin_id, metric, computed_at)",
]
