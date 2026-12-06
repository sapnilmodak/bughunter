"""Digital Twin Stage-3 tables: evidence links, AI assistant runs, reports (migration 059).
Additive, table prefix `dt_`. Every row carries workspace_id. Mirrors the conventions of
`siorf.digital_twin.schema` / `siorf.digital_twin.risk_schema`: this exact DDL list is executed by
`DigitalTwinBase.ensure_schema()` overrides (fresh/test databases, via `TwinEvidenceService`/
`TwinAIAssistant`/`TwinReportingService`) and by the Alembic migration (existing, already-migrated
databases).

Kept in ONE file (not three) per the brief: evidence links + AI runs are "both small/related", and
the reports table is small enough to ride along rather than invent a fourth schema file.

Cross-module references are stored BY VALUE only, never as a real foreign key across modules:
`dt_evidence_links.evidence_ref` points at a `siorf.evidence_intel` manifest/checkpoint id by value
(the exact convention `dt_dependencies.evidence_ref` already uses in `siorf.digital_twin.business_schema`
-- no cross-module FK, no re-validation against the evidence_intel store itself, same as every other
stage's by-value reference). `dt_evidence_links.artifact_id` points at a row in whichever dt_* table
`artifact_kind` names (validated in the service layer against the real table, same defensive style
`siorf.digital_twin.registry` already uses for `asset_scope`).
"""
from __future__ import annotations

from typing import List

TS = "DOUBLE PRECISION"

TABLE_NAMES = ("dt_evidence_links", "dt_ai_runs", "dt_reports")

TABLES: List[str] = [
    f"""CREATE TABLE IF NOT EXISTS dt_evidence_links (
        link_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, twin_id TEXT NOT NULL REFERENCES dt_models(twin_id),
        artifact_kind TEXT NOT NULL, artifact_id TEXT NOT NULL, evidence_ref TEXT NOT NULL,
        is_analytical_output INTEGER NOT NULL, label TEXT, created_by TEXT NOT NULL, created_at {TS} NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_dt_evidence_links_artifact ON dt_evidence_links (workspace_id, twin_id, artifact_kind, artifact_id)",
    "CREATE INDEX IF NOT EXISTS ix_dt_evidence_links_ref ON dt_evidence_links (workspace_id, evidence_ref)",
    f"""CREATE TABLE IF NOT EXISTS dt_ai_runs (
        run_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, twin_id TEXT NOT NULL REFERENCES dt_models(twin_id),
        question TEXT NOT NULL, provider TEXT, model TEXT, prompt_version TEXT NOT NULL, prompt_sha256 TEXT NOT NULL,
        outcome TEXT NOT NULL, detail TEXT, output TEXT, verified INTEGER NOT NULL DEFAULT 0, injection_flags TEXT NOT NULL,
        latency_ms INTEGER, created_by TEXT NOT NULL, created_at {TS} NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_dt_ai_runs_twin ON dt_ai_runs (workspace_id, twin_id, created_at)",
    f"""CREATE TABLE IF NOT EXISTS dt_reports (
        report_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, twin_id TEXT NOT NULL REFERENCES dt_models(twin_id),
        kind TEXT NOT NULL, title TEXT NOT NULL, data TEXT NOT NULL, data_sha256 TEXT NOT NULL,
        created_by TEXT NOT NULL, created_at {TS} NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_dt_reports_twin ON dt_reports (workspace_id, twin_id, created_at)",
]
