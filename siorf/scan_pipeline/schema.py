"""Scan pipeline tables (migration 064). Additive. Every row carries tenant_workspace_id."""

from __future__ import annotations

from typing import List

TS = "DOUBLE PRECISION"
TABLES: List[str] = ["sp_pipelines", "sp_runs"]

DDL: List[str] = [
    f"""CREATE TABLE IF NOT EXISTS sp_pipelines (
        pipeline_id TEXT PRIMARY KEY, tenant_workspace_id TEXT NOT NULL, name TEXT NOT NULL, graph TEXT NOT NULL,
        created_by TEXT NOT NULL, created_at {TS} NOT NULL, updated_at {TS} NOT NULL)""",
    f"""CREATE TABLE IF NOT EXISTS sp_runs (
        run_id TEXT PRIMARY KEY, pipeline_id TEXT NOT NULL, tenant_workspace_id TEXT NOT NULL, name TEXT NOT NULL,
        status TEXT NOT NULL, verdict TEXT, error TEXT, graph TEXT NOT NULL, nodes TEXT NOT NULL,
        created_by TEXT NOT NULL, created_at {TS} NOT NULL, updated_at {TS} NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_sp_pipelines_ws ON sp_pipelines(tenant_workspace_id, updated_at)",
    "CREATE INDEX IF NOT EXISTS ix_sp_runs_ws ON sp_runs(tenant_workspace_id, pipeline_id, created_at)",
]
