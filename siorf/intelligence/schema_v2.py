"""Additive schema v2 (migration 030): governance, correlation, risk, merge review, AI audit, scores.

Kept separate from v1 so migration 029 stays exactly as released. Same rules as v1: every row carries workspace_id,
every unique key is workspace-scoped, timestamps are DOUBLE PRECISION, typed columns for queryable facts.
"""
from __future__ import annotations

from typing import Dict, List

TS = "DOUBLE PRECISION"

TABLES_V2: List[str] = ["ic_source_assignments", "ic_checkpoints", "ic_dq_issues", "ic_saved_views", "ic_finding_scores",
                        "ic_correlation_groups", "ic_correlation_members", "ic_risk_policies", "ic_risk_assessments", "ic_risk_factors",
                        "ic_asset_merges", "ic_ai_audit", "ic_settings"]

DDL_V2: List[str] = [
    # Tenancy policy for sources that carry no workspace: an unscoped source table is OWNED by exactly one workspace.
    f"""CREATE TABLE IF NOT EXISTS ic_source_assignments (
        source_table TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, assigned_by TEXT NOT NULL, assigned_at {TS} NOT NULL, note TEXT)""",
    f"""CREATE TABLE IF NOT EXISTS ic_checkpoints (
        workspace_id TEXT NOT NULL, adapter_id TEXT NOT NULL, high_water {TS} NOT NULL, batch_id TEXT, updated_at {TS} NOT NULL,
        PRIMARY KEY (workspace_id, adapter_id))""",
    f"""CREATE TABLE IF NOT EXISTS ic_dq_issues (
        issue_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, check_id TEXT NOT NULL, entity_id TEXT NOT NULL, severity TEXT NOT NULL,
        description TEXT NOT NULL, recommended_action TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open', first_detected {TS} NOT NULL,
        last_detected {TS} NOT NULL, resolved_at {TS}, resolved_by TEXT, resolution_note TEXT,
        UNIQUE (workspace_id, check_id, entity_id))""",
    f"""CREATE TABLE IF NOT EXISTS ic_saved_views (
        view_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, owner TEXT NOT NULL, screen TEXT NOT NULL, name TEXT NOT NULL,
        definition TEXT NOT NULL, shared INTEGER NOT NULL DEFAULT 0, created_at {TS} NOT NULL, UNIQUE (workspace_id, owner, screen, name))""",
    f"""CREATE TABLE IF NOT EXISTS ic_finding_scores (
        score_id TEXT PRIMARY KEY, finding_id TEXT NOT NULL REFERENCES ic_findings(finding_id), workspace_id TEXT NOT NULL,
        score_type TEXT NOT NULL, score DOUBLE PRECISION, vector TEXT, source TEXT NOT NULL,
        UNIQUE (finding_id, score_type, source))""",
    f"""CREATE TABLE IF NOT EXISTS ic_correlation_groups (
        group_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, rule_id TEXT NOT NULL, rule_version INTEGER NOT NULL, group_key TEXT NOT NULL,
        title TEXT NOT NULL, confidence DOUBLE PRECISION NOT NULL, explanation TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'suggested',
        conflict INTEGER NOT NULL DEFAULT 0, conflict_detail TEXT, reviewed_by TEXT, reviewed_at {TS}, review_comment TEXT,
        created_at {TS} NOT NULL, updated_at {TS} NOT NULL, UNIQUE (workspace_id, rule_id, group_key))""",
    """CREATE TABLE IF NOT EXISTS ic_correlation_members (
        member_id TEXT PRIMARY KEY, group_id TEXT NOT NULL REFERENCES ic_correlation_groups(group_id), workspace_id TEXT NOT NULL,
        entity_kind TEXT NOT NULL, entity_id TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'member', UNIQUE (group_id, entity_kind, entity_id))""",
    f"""CREATE TABLE IF NOT EXISTS ic_risk_policies (
        policy_version INTEGER PRIMARY KEY, description TEXT NOT NULL, definition TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 0,
        created_by TEXT NOT NULL, created_at {TS} NOT NULL)""",
    f"""CREATE TABLE IF NOT EXISTS ic_risk_assessments (
        assessment_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, entity_kind TEXT NOT NULL, entity_id TEXT NOT NULL,
        policy_version INTEGER NOT NULL REFERENCES ic_risk_policies(policy_version), score DOUBLE PRECISION, level TEXT NOT NULL,
        completeness DOUBLE PRECISION NOT NULL, inputs_hash TEXT NOT NULL, is_current INTEGER NOT NULL DEFAULT 1, calculated_at {TS} NOT NULL,
        trigger TEXT NOT NULL, summary TEXT)""",
    """CREATE TABLE IF NOT EXISTS ic_risk_factors (
        factor_id TEXT PRIMARY KEY, assessment_id TEXT NOT NULL REFERENCES ic_risk_assessments(assessment_id), workspace_id TEXT NOT NULL,
        factor TEXT NOT NULL, raw_value TEXT, normalized DOUBLE PRECISION, weight DOUBLE PRECISION NOT NULL, contribution DOUBLE PRECISION,
        missing INTEGER NOT NULL DEFAULT 0, basis TEXT NOT NULL, UNIQUE (assessment_id, factor))""",
    f"""CREATE TABLE IF NOT EXISTS ic_asset_merges (
        merge_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, primary_id TEXT NOT NULL REFERENCES ic_assets(asset_id),
        secondary_id TEXT NOT NULL REFERENCES ic_assets(asset_id), rule_id TEXT NOT NULL, confidence DOUBLE PRECISION NOT NULL,
        explanation TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'suggested', decided_by TEXT, decided_at {TS}, decision_comment TEXT,
        created_at {TS} NOT NULL, UNIQUE (workspace_id, primary_id, secondary_id))""",
    f"""CREATE TABLE IF NOT EXISTS ic_ai_audit (
        audit_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, actor TEXT NOT NULL, purpose TEXT NOT NULL, entity_kind TEXT, entity_id TEXT,
        provider TEXT NOT NULL, model TEXT, prompt_hash TEXT NOT NULL, context_ids TEXT, outcome TEXT NOT NULL, error TEXT,
        latency_ms INTEGER, tokens_in INTEGER, tokens_out INTEGER, created_at {TS} NOT NULL)""",
    f"""CREATE TABLE IF NOT EXISTS ic_settings (
        workspace_id TEXT NOT NULL, key TEXT NOT NULL, value TEXT NOT NULL, updated_by TEXT NOT NULL, updated_at {TS} NOT NULL,
        PRIMARY KEY (workspace_id, key))""",
    "CREATE INDEX IF NOT EXISTS ix_ic_corr_ws_rule ON ic_correlation_groups(workspace_id, rule_id, status)",
    "CREATE INDEX IF NOT EXISTS ix_ic_corr_members_entity ON ic_correlation_members(workspace_id, entity_kind, entity_id)",
    "CREATE INDEX IF NOT EXISTS ix_ic_risk_entity ON ic_risk_assessments(workspace_id, entity_kind, entity_id, is_current)",
    "CREATE INDEX IF NOT EXISTS ix_ic_risk_score ON ic_risk_assessments(workspace_id, is_current, score)",
    "CREATE INDEX IF NOT EXISTS ix_ic_risk_factors_a ON ic_risk_factors(assessment_id)",
    "CREATE INDEX IF NOT EXISTS ix_ic_dq_ws_status ON ic_dq_issues(workspace_id, status)",
    "CREATE INDEX IF NOT EXISTS ix_ic_merges_ws ON ic_asset_merges(workspace_id, status)",
    "CREATE INDEX IF NOT EXISTS ix_ic_ai_ws ON ic_ai_audit(workspace_id, created_at)",
    "CREATE INDEX IF NOT EXISTS ix_ic_scores_finding ON ic_finding_scores(finding_id)",
]

ASSET_TYPES_V2 = ("hostname", "repository", "source_file", "software_package", "identity", "service_account", "secret_metadata")

# ---- identity vocabulary (Phase 1 foundation) ----------------------------------------------------------------
IDENTITY_KINDS = ("human_user", "service_account", "machine_identity", "application_identity", "group", "role", "cloud_principal", "workload_identity")
IDENTITY_STATES = ("active", "disabled", "locked", "expired", "unknown")

# ---- merge / correlation ----------------------------------------------------------------------------------------
MERGE_STATUSES = ("suggested", "approved", "rejected", "reversed")
CORR_STATUSES = ("suggested", "confirmed", "rejected")
DQ_STATUSES = ("open", "acknowledged", "resolved", "wont_fix")
