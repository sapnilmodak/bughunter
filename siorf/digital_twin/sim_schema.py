"""Digital Twin Stage-2 tables: blast radius / simulation / remediation-impact (migration 057).
Additive, table prefix `dt_`. Every row carries workspace_id. Mirrors the conventions of
`siorf.digital_twin.schema` (Stage 1) and `siorf.blast_radius.schema`: the same DDL list is executed
by `DigitalTwinBase.ensure_schema()` (fresh/test databases, via `DigitalTwinSimulationStage`) and by
the Alembic migration (existing, already-migrated databases).

Cross-module/cross-table references are stored BY VALUE only, same convention as Stage 1:
`dt_simulation_jobs.baseline_dt_snapshot_id` points at `dt_snapshots.dt_snapshot_id`,
`dt_simulation_jobs.baseline_rs_graph_id` and `dt_remediation_impacts`'s derived analyses point at
`rs_graphs.graph_id` / `rs_analyses.analysis_id` (Phase 3), and `dt_remediation_impacts.job_id` points
at `dt_simulation_jobs.job_id` (nullable: a remediation-impact evaluation does not require a
simulation job to already exist).
"""
from __future__ import annotations

from typing import List

TS = "DOUBLE PRECISION"

TABLE_NAMES = ("dt_blast_radius_assessments", "dt_simulation_jobs", "dt_remediation_impacts")

TABLES: List[str] = [
    f"""CREATE TABLE IF NOT EXISTS dt_blast_radius_assessments (
        assessment_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, twin_id TEXT NOT NULL REFERENCES dt_models(twin_id),
        entity_kind TEXT NOT NULL, entity_id TEXT NOT NULL, result TEXT NOT NULL, underlying_engine TEXT, confidence {TS},
        created_by TEXT NOT NULL, created_at {TS} NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_dt_blast_twin ON dt_blast_radius_assessments (workspace_id, twin_id, created_at)",
    f"""CREATE TABLE IF NOT EXISTS dt_simulation_jobs (
        job_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, twin_id TEXT NOT NULL REFERENCES dt_models(twin_id),
        scenario_type TEXT NOT NULL, baseline_dt_snapshot_id TEXT NOT NULL REFERENCES dt_snapshots(dt_snapshot_id),
        baseline_rs_graph_id TEXT NOT NULL, proposed_changes TEXT NOT NULL, status TEXT NOT NULL,
        result_rs_analysis_id TEXT, created_by TEXT NOT NULL, created_at {TS} NOT NULL, finished_at {TS}, error TEXT)""",
    "CREATE INDEX IF NOT EXISTS ix_dt_sim_jobs_twin ON dt_simulation_jobs (workspace_id, twin_id, created_at)",
    f"""CREATE TABLE IF NOT EXISTS dt_remediation_impacts (
        impact_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, twin_id TEXT NOT NULL REFERENCES dt_models(twin_id),
        job_id TEXT REFERENCES dt_simulation_jobs(job_id), candidate_description TEXT NOT NULL, affected_asset_ids TEXT,
        addressed_finding_ids TEXT, reduced_exposure_summary TEXT, confidence {TS}, created_by TEXT NOT NULL, created_at {TS} NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_dt_remediation_twin ON dt_remediation_impacts (workspace_id, twin_id, created_at)",
]
