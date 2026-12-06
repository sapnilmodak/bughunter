"""Business service / dependency / critical-asset / exposure tables (migration 056). Additive, table
prefix `dt_`. Every row carries workspace_id. Kept in its OWN file (separate from Stage 1's
`siorf.digital_twin.schema`) specifically so the two can be built and migrated in parallel without a
merge collision -- migration 056 executes this file's DDL only, on top of 055's already-applied
`dt_models`/`dt_sync_jobs`/`dt_sync_conflicts`/`dt_snapshots`/`dt_quality_assessments`.

Mirrors the same conventions as `siorf.digital_twin.schema` / `siorf.purpleops.schema`: this exact DDL
list is executed by each service's own `ensure_schema()` override (fresh/test databases) and by the
Alembic migration (existing, already-migrated databases). `enum`-like fields (criticality, target_kind,
dependency_classification, source, designation_source, category, severity, confidence, status) are
validated in Python in the service layer, not with a DB CHECK constraint -- same convention already
used throughout this codebase.

Cross-module references are stored BY VALUE only, never as a real foreign key across modules:
`dt_dependencies.target_id` / `dt_critical_assets.target_id` / `dt_exposures.affected_entity_id` can
point at an `ic_assets.asset_id` (validated in the service layer when target_kind='asset', the same
defensive style `siorf.digital_twin.registry` already uses for `asset_scope`), but the column itself
carries no DB-level FK so a cross-workspace/cross-module asset_id can never be injected via a raw FK
constraint bypass.
"""
from __future__ import annotations

from typing import List

TS = "DOUBLE PRECISION"

TABLE_NAMES = ("dt_business_services", "dt_dependencies", "dt_critical_assets", "dt_exposures")

TABLES: List[str] = [
    f"""CREATE TABLE IF NOT EXISTS dt_business_services (
        service_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, twin_id TEXT NOT NULL REFERENCES dt_models(twin_id),
        name TEXT NOT NULL, description TEXT, business_owner TEXT, technical_owner TEXT, criticality TEXT NOT NULL,
        data_sensitivity TEXT, availability_requirement TEXT, rto_minutes INTEGER, rpo_minutes INTEGER,
        regulatory_requirements TEXT, created_by TEXT NOT NULL, created_at {TS} NOT NULL, updated_by TEXT, updated_at {TS} NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_dt_business_services_twin ON dt_business_services (workspace_id, twin_id, name)",
    f"""CREATE TABLE IF NOT EXISTS dt_dependencies (
        dependency_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, twin_id TEXT NOT NULL REFERENCES dt_models(twin_id),
        service_id TEXT NOT NULL REFERENCES dt_business_services(service_id), target_kind TEXT NOT NULL, target_id TEXT NOT NULL,
        dependency_classification TEXT NOT NULL DEFAULT 'supporting', source TEXT NOT NULL DEFAULT 'manual', evidence_ref TEXT,
        created_by TEXT NOT NULL, created_at {TS} NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_dt_dependencies_service ON dt_dependencies (workspace_id, service_id)",
    "CREATE INDEX IF NOT EXISTS ix_dt_dependencies_target ON dt_dependencies (workspace_id, twin_id, target_kind, target_id)",
    f"""CREATE TABLE IF NOT EXISTS dt_critical_assets (
        designation_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, twin_id TEXT NOT NULL REFERENCES dt_models(twin_id),
        target_kind TEXT NOT NULL, target_id TEXT NOT NULL, designation_source TEXT NOT NULL, rationale TEXT,
        created_by TEXT NOT NULL, created_at {TS} NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_dt_critical_assets_twin ON dt_critical_assets (workspace_id, twin_id, created_at)",
    "CREATE INDEX IF NOT EXISTS ix_dt_critical_assets_target ON dt_critical_assets (workspace_id, twin_id, target_kind, target_id)",
    f"""CREATE TABLE IF NOT EXISTS dt_exposures (
        exposure_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, twin_id TEXT NOT NULL REFERENCES dt_models(twin_id),
        category TEXT NOT NULL, affected_entity_kind TEXT NOT NULL, affected_entity_id TEXT NOT NULL, severity TEXT NOT NULL,
        confidence TEXT NOT NULL, evidence_refs TEXT NOT NULL, business_context TEXT, recommended_mitigation TEXT,
        status TEXT NOT NULL DEFAULT 'open', created_at {TS} NOT NULL, updated_at {TS} NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_dt_exposures_twin ON dt_exposures (workspace_id, twin_id, status)",
    "CREATE INDEX IF NOT EXISTS ix_dt_exposures_category ON dt_exposures (workspace_id, twin_id, category)",
    "CREATE INDEX IF NOT EXISTS ix_dt_exposures_entity ON dt_exposures (workspace_id, affected_entity_kind, affected_entity_id)",
]
