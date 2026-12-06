"""Digital Twin core tables (migration 055). Additive, table prefix `dt_`. Every row carries workspace_id.

Mirrors the conventions of `siorf.purpleops.schema` / `siorf.blast_radius.schema`: the same DDL list is
executed by `PXBase.ensure_schema()` (fresh/test databases) and by the Alembic migration (existing,
already-migrated databases). `enum`-like fields (twin_type, status, resolution) are validated in Python
in the service layer, not with a DB CHECK constraint -- same convention already used throughout this
codebase (e.g. `siorf.purpleops.controls.CATEGORIES`).

Cross-module references are stored BY VALUE only, never as a real foreign key across modules:
`dt_snapshots.rs_graph_id` points at `rs_graphs.graph_id` (Phase 3's content-addressed graph snapshot
table) the same way `siorf.blast_radius.schema`'s `bz_correlations.analysis_id` points at
`rs_analyses.analysis_id`.
"""
from __future__ import annotations

from typing import List

TS = "DOUBLE PRECISION"

TABLE_NAMES = ("dt_models", "dt_sync_jobs", "dt_sync_conflicts", "dt_snapshots", "dt_quality_assessments")

TABLES: List[str] = [
    f"""CREATE TABLE IF NOT EXISTS dt_models (
        twin_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, name TEXT NOT NULL, description TEXT,
        twin_type TEXT NOT NULL, asset_scope TEXT NOT NULL, data_sources TEXT, model_version INTEGER NOT NULL DEFAULT 1,
        created_by TEXT NOT NULL, created_at {TS} NOT NULL, updated_by TEXT, updated_at {TS} NOT NULL, archived_at {TS})""",
    "CREATE UNIQUE INDEX IF NOT EXISTS uq_dt_model_name ON dt_models (workspace_id, name)",
    "CREATE INDEX IF NOT EXISTS ix_dt_models_ws ON dt_models (workspace_id, archived_at)",
    f"""CREATE TABLE IF NOT EXISTS dt_sync_jobs (
        sync_id TEXT PRIMARY KEY, twin_id TEXT NOT NULL REFERENCES dt_models(twin_id), workspace_id TEXT NOT NULL,
        status TEXT NOT NULL, started_at {TS} NOT NULL, finished_at {TS}, sources_synced TEXT NOT NULL,
        entities_seen INTEGER NOT NULL DEFAULT 0, relationships_seen INTEGER NOT NULL DEFAULT 0,
        conflicts_found INTEGER NOT NULL DEFAULT 0, error TEXT, created_by TEXT NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_dt_sync_twin ON dt_sync_jobs (workspace_id, twin_id, started_at)",
    f"""CREATE TABLE IF NOT EXISTS dt_sync_conflicts (
        conflict_id TEXT PRIMARY KEY, sync_id TEXT NOT NULL REFERENCES dt_sync_jobs(sync_id), workspace_id TEXT NOT NULL,
        entity_kind TEXT NOT NULL, entity_id TEXT NOT NULL, field TEXT NOT NULL, observed_value TEXT, existing_value TEXT,
        source_a TEXT NOT NULL, source_b TEXT NOT NULL, resolution TEXT NOT NULL DEFAULT 'unresolved', created_at {TS} NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_dt_conflicts_sync ON dt_sync_conflicts (workspace_id, sync_id)",
    f"""CREATE TABLE IF NOT EXISTS dt_snapshots (
        dt_snapshot_id TEXT PRIMARY KEY, twin_id TEXT NOT NULL REFERENCES dt_models(twin_id), workspace_id TEXT NOT NULL,
        rs_graph_id TEXT NOT NULL, label TEXT, asset_count INTEGER NOT NULL DEFAULT 0, relationship_count INTEGER NOT NULL DEFAULT 0,
        control_coverage_summary TEXT, created_by TEXT NOT NULL, created_at {TS} NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_dt_snapshots_twin ON dt_snapshots (workspace_id, twin_id, created_at)",
    f"""CREATE TABLE IF NOT EXISTS dt_quality_assessments (
        assessment_id TEXT PRIMARY KEY, twin_id TEXT NOT NULL REFERENCES dt_models(twin_id), workspace_id TEXT NOT NULL,
        asset_inventory_completeness {TS}, identity_completeness {TS}, network_topology_completeness {TS},
        control_coverage_pct {TS}, evidence_completeness {TS}, data_freshness_days {TS}, source_reliability TEXT,
        conflicting_observation_rate {TS}, methodology_version TEXT NOT NULL, computed_at {TS} NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_dt_quality_twin ON dt_quality_assessments (workspace_id, twin_id, computed_at)",
]
