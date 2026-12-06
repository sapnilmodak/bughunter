"""Malware Blast-Radius Correlation tables (migration 048). Additive. Every row carries workspace_id.

A correlation (bz_correlations) links one completed binary-analysis result + one target asset in
the existing Identity graph to the Phase-3 reasoning analysis (rs_analyses.analysis_id) it produced.
analysis_id is stored by value only -- no real foreign key across modules, matching the convention
already used for cross-module id references elsewhere in this codebase. Its extracted malware
behaviors (bz_behaviors) are append-only, one row per behavior."""
from __future__ import annotations

from typing import List

TS = "DOUBLE PRECISION"
TABLES: List[str] = ["bz_correlations", "bz_behaviors"]

DDL: List[str] = [
    f"""CREATE TABLE IF NOT EXISTS bz_correlations (
        correlation_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, binary_analysis_id TEXT NOT NULL, asset_id TEXT NOT NULL,
        entry_type TEXT NOT NULL, analysis_id TEXT, status TEXT NOT NULL, summary TEXT, created_by TEXT NOT NULL, created_at {TS} NOT NULL)""",
    f"""CREATE TABLE IF NOT EXISTS bz_behaviors (
        behavior_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, correlation_id TEXT NOT NULL, source TEXT NOT NULL, kind TEXT NOT NULL,
        mitre_technique TEXT, severity TEXT NOT NULL, detail TEXT, created_at {TS} NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_bz_behaviors_ws ON bz_behaviors(workspace_id, correlation_id)",
    "CREATE INDEX IF NOT EXISTS ix_bz_correlations_ws ON bz_correlations(workspace_id, created_at)",
]
