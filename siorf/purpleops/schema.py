"""DDL for the px_* tables, shared by `ensure_schema` and the Alembic migrations.

Increment 1 (migration 041): ATT&CK datasets (global, versioned, history preserved), technique mappings and threat profiles (tenant scoped)."""
from __future__ import annotations

from typing import List

TS = "DOUBLE PRECISION"

TABLE_NAMES_041 = ("px_attack_datasets", "px_attack_objects", "px_attack_relationships", "px_attack_sync_log", "px_technique_mappings", "px_threat_profiles")

TABLES_041: List[str] = [
    f"""CREATE TABLE IF NOT EXISTS px_attack_datasets (
        dataset_id TEXT PRIMARY KEY, domain TEXT NOT NULL, version TEXT NOT NULL, source_url TEXT NOT NULL, source_modified TEXT, sha256 TEXT NOT NULL, size_bytes BIGINT NOT NULL,
        status TEXT NOT NULL, stats TEXT NOT NULL, error TEXT, imported_by TEXT NOT NULL, fetched_at {TS} NOT NULL, activated_at {TS})""",
    "CREATE UNIQUE INDEX IF NOT EXISTS uq_px_attack_dataset ON px_attack_datasets (domain, version, sha256)",
    "CREATE UNIQUE INDEX IF NOT EXISTS uq_px_attack_active ON px_attack_datasets (domain) WHERE status='active'",
    """CREATE TABLE IF NOT EXISTS px_attack_objects (
        dataset_id TEXT NOT NULL, stix_id TEXT NOT NULL, obj_type TEXT NOT NULL, external_id TEXT, name TEXT, description TEXT, url TEXT, revoked INTEGER NOT NULL DEFAULT 0,
        deprecated INTEGER NOT NULL DEFAULT 0, is_subtechnique INTEGER NOT NULL DEFAULT 0, parent_external_id TEXT, tactics TEXT, platforms TEXT, data TEXT NOT NULL, created TEXT, modified TEXT,
        PRIMARY KEY (dataset_id, stix_id))""",
    "CREATE INDEX IF NOT EXISTS ix_px_obj_type ON px_attack_objects (dataset_id, obj_type, external_id)",
    "CREATE INDEX IF NOT EXISTS ix_px_obj_ext ON px_attack_objects (dataset_id, external_id)",
    """CREATE TABLE IF NOT EXISTS px_attack_relationships (
        dataset_id TEXT NOT NULL, stix_id TEXT NOT NULL, relationship_type TEXT NOT NULL, source_ref TEXT NOT NULL, target_ref TEXT NOT NULL, description TEXT, reference_data TEXT,
        revoked INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (dataset_id, stix_id))""",
    "CREATE INDEX IF NOT EXISTS ix_px_rel_src ON px_attack_relationships (dataset_id, source_ref, relationship_type)",
    "CREATE INDEX IF NOT EXISTS ix_px_rel_tgt ON px_attack_relationships (dataset_id, target_ref, relationship_type)",
    f"""CREATE TABLE IF NOT EXISTS px_attack_sync_log (
        log_id TEXT PRIMARY KEY, domain TEXT NOT NULL, requested_version TEXT, outcome TEXT NOT NULL, detail TEXT, dataset_id TEXT, actor TEXT NOT NULL, started_at {TS} NOT NULL, finished_at {TS} NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_px_synclog ON px_attack_sync_log (domain, started_at)",
    f"""CREATE TABLE IF NOT EXISTS px_technique_mappings (
        mapping_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, subject_kind TEXT NOT NULL, subject_id TEXT NOT NULL, domain TEXT NOT NULL, technique_id TEXT NOT NULL, dataset_version TEXT NOT NULL,
        source TEXT NOT NULL, methodology TEXT, confidence TEXT NOT NULL, evidence TEXT NOT NULL, status TEXT NOT NULL, status_reason TEXT, created_by TEXT NOT NULL, created_at {TS} NOT NULL,
        reviewed_by TEXT, reviewed_at {TS}, last_verified_at {TS}, row_version INTEGER NOT NULL DEFAULT 1)""",
    "CREATE UNIQUE INDEX IF NOT EXISTS uq_px_mapping ON px_technique_mappings (workspace_id, subject_kind, subject_id, domain, technique_id)",
    "CREATE INDEX IF NOT EXISTS ix_px_mapping_tech ON px_technique_mappings (workspace_id, domain, technique_id, status)",
    f"""CREATE TABLE IF NOT EXISTS px_threat_profiles (
        profile_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, name TEXT NOT NULL, description TEXT, domain TEXT NOT NULL, industry TEXT, technology_categories TEXT NOT NULL, group_ids TEXT NOT NULL,
        campaign_ids TEXT NOT NULL, manual_techniques TEXT NOT NULL, reference_data TEXT NOT NULL, created_by TEXT NOT NULL, created_at {TS} NOT NULL, updated_at {TS} NOT NULL, row_version INTEGER NOT NULL DEFAULT 1)""",
    "CREATE UNIQUE INDEX IF NOT EXISTS uq_px_profile ON px_threat_profiles (workspace_id, name)",
]

# Increment 2 (migration 042): security control registry and telemetry.
TABLE_NAMES_042 = ("px_controls", "px_control_assets", "px_control_health", "px_telemetry_sources", "px_events", "px_dead_letters")

TABLES_042: List[str] = [
    f"""CREATE TABLE IF NOT EXISTS px_controls (
        control_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, name TEXT NOT NULL, category TEXT NOT NULL, vendor TEXT NOT NULL, product TEXT NOT NULL, product_version TEXT, deployment_type TEXT NOT NULL,
        integration_status TEXT NOT NULL, telemetry_capabilities TEXT NOT NULL, detection_types TEXT NOT NULL, prevention_types TEXT NOT NULL, health_status TEXT NOT NULL, health_detail TEXT,
        health_checked_at {TS}, last_sync_at {TS}, last_validation_at {TS}, active INTEGER NOT NULL DEFAULT 1, created_by TEXT NOT NULL, created_at {TS} NOT NULL, updated_at {TS} NOT NULL,
        row_version INTEGER NOT NULL DEFAULT 1)""",
    "CREATE UNIQUE INDEX IF NOT EXISTS uq_px_control ON px_controls (workspace_id, name)",
    f"""CREATE TABLE IF NOT EXISTS px_control_assets (
        workspace_id TEXT NOT NULL, control_id TEXT NOT NULL REFERENCES px_controls(control_id), asset_id TEXT NOT NULL, added_by TEXT NOT NULL, added_at {TS} NOT NULL, PRIMARY KEY (control_id, asset_id))""",
    f"""CREATE TABLE IF NOT EXISTS px_control_health (
        obs_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, control_id TEXT NOT NULL REFERENCES px_controls(control_id), status TEXT NOT NULL, detail TEXT, source TEXT NOT NULL, observed_at {TS} NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_px_health ON px_control_health (workspace_id, control_id, observed_at)",
    f"""CREATE TABLE IF NOT EXISTS px_telemetry_sources (
        source_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, control_id TEXT REFERENCES px_controls(control_id), name TEXT NOT NULL, format TEXT NOT NULL, token_hash TEXT, enabled INTEGER NOT NULL DEFAULT 1,
        retention_days INTEGER NOT NULL, rate_per_min INTEGER NOT NULL, redact_fields TEXT NOT NULL, require_signature INTEGER NOT NULL DEFAULT 0, signing_secret_enc TEXT, window_start {TS}, window_count INTEGER NOT NULL DEFAULT 0, accepted BIGINT NOT NULL DEFAULT 0,
        rejected BIGINT NOT NULL DEFAULT 0, duplicates BIGINT NOT NULL DEFAULT 0, created_by TEXT NOT NULL, created_at {TS} NOT NULL, rotated_at {TS}, last_event_at {TS})""",
    "CREATE UNIQUE INDEX IF NOT EXISTS uq_px_source ON px_telemetry_sources (workspace_id, name)",
    f"""CREATE TABLE IF NOT EXISTS px_events (
        event_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, source_id TEXT NOT NULL REFERENCES px_telemetry_sources(source_id), control_id TEXT, source_event_id TEXT, dedup_key TEXT NOT NULL,
        category TEXT NOT NULL, event_type TEXT NOT NULL, event_time {TS} NOT NULL, ingested_at {TS} NOT NULL, asset_id TEXT, asset_ref TEXT, identity_ref TEXT, severity TEXT NOT NULL, outcome TEXT NOT NULL,
        rule_ref TEXT, src_ip TEXT, dst_ip TEXT, host TEXT, user_name TEXT, process_name TEXT, correlation_ref TEXT, techniques TEXT NOT NULL, campaign_id TEXT, validation_id TEXT, raw TEXT NOT NULL,
        raw_sha256 TEXT NOT NULL, notes TEXT NOT NULL, redactions INTEGER NOT NULL DEFAULT 0)""",
    "CREATE UNIQUE INDEX IF NOT EXISTS uq_px_event_dedup ON px_events (workspace_id, source_id, dedup_key)",
    "CREATE INDEX IF NOT EXISTS ix_px_event_time ON px_events (workspace_id, event_time)",
    "CREATE INDEX IF NOT EXISTS ix_px_event_cat ON px_events (workspace_id, category, event_time)",
    "CREATE INDEX IF NOT EXISTS ix_px_event_asset ON px_events (workspace_id, asset_id, event_time)",
    "CREATE INDEX IF NOT EXISTS ix_px_event_corr ON px_events (workspace_id, correlation_ref)",
    "CREATE INDEX IF NOT EXISTS ix_px_event_rule ON px_events (workspace_id, rule_ref, event_time)",
    "CREATE INDEX IF NOT EXISTS ix_px_event_retention ON px_events (source_id, ingested_at)",
    f"""CREATE TABLE IF NOT EXISTS px_dead_letters (
        dl_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, source_id TEXT NOT NULL, reason TEXT NOT NULL, payload TEXT NOT NULL, sha256 TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL,
        received_at {TS} NOT NULL, resolved_at {TS})""",
    "CREATE INDEX IF NOT EXISTS ix_px_dead ON px_dead_letters (workspace_id, status, received_at)",
]

# Increment 3 (migration 043): detection rule registry, test cases/runs, attested deployments.
TABLE_NAMES_043 = ("px_rules", "px_rule_versions", "px_rule_events", "px_rule_cases", "px_rule_test_runs", "px_rule_deployments")

TABLES_043: List[str] = [
    f"""CREATE TABLE IF NOT EXISTS px_rules (
        rule_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, name TEXT NOT NULL, description TEXT, format TEXT NOT NULL, current_version INTEGER NOT NULL, lifecycle TEXT NOT NULL, owner TEXT NOT NULL,
        severity TEXT NOT NULL, source TEXT NOT NULL, license TEXT, platforms TEXT NOT NULL, required_telemetry TEXT NOT NULL, techniques TEXT NOT NULL, ai_generated INTEGER NOT NULL DEFAULT 0,
        validation_status TEXT NOT NULL, review_status TEXT NOT NULL, deployment_status TEXT NOT NULL, approved_version INTEGER, deployed_version INTEGER, last_test_id TEXT, last_test_passed INTEGER,
        created_by TEXT NOT NULL, created_at {TS} NOT NULL, updated_at {TS} NOT NULL, row_version INTEGER NOT NULL DEFAULT 1)""",
    "CREATE UNIQUE INDEX IF NOT EXISTS uq_px_rule ON px_rules (workspace_id, name)",
    "CREATE INDEX IF NOT EXISTS ix_px_rule_state ON px_rules (workspace_id, lifecycle, format)",
    f"""CREATE TABLE IF NOT EXISTS px_rule_versions (
        version_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, rule_id TEXT NOT NULL REFERENCES px_rules(rule_id), version INTEGER NOT NULL, content TEXT NOT NULL, content_sha256 TEXT NOT NULL,
        change_note TEXT, created_by TEXT NOT NULL, created_at {TS} NOT NULL, validation TEXT, validated_at {TS}, reviewed_by TEXT, review_decision TEXT, review_note TEXT, reviewed_at {TS})""",
    "CREATE UNIQUE INDEX IF NOT EXISTS uq_px_rule_version ON px_rule_versions (rule_id, version)",
    f"""CREATE TABLE IF NOT EXISTS px_rule_events (
        event_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, rule_id TEXT NOT NULL, version INTEGER NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, detail TEXT, occurred_at {TS} NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_px_rule_events ON px_rule_events (workspace_id, rule_id, occurred_at)",
    f"""CREATE TABLE IF NOT EXISTS px_rule_cases (
        case_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, rule_id TEXT NOT NULL REFERENCES px_rules(rule_id), name TEXT NOT NULL, expect TEXT NOT NULL, kind TEXT NOT NULL, data TEXT NOT NULL,
        data_sha256 TEXT NOT NULL, created_by TEXT NOT NULL, created_at {TS} NOT NULL, removed_at {TS})""",
    "CREATE INDEX IF NOT EXISTS ix_px_rule_cases ON px_rule_cases (workspace_id, rule_id)",
    f"""CREATE TABLE IF NOT EXISTS px_rule_test_runs (
        run_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, rule_id TEXT NOT NULL REFERENCES px_rules(rule_id), version INTEGER NOT NULL, passed INTEGER NOT NULL, has_positive_and_negative INTEGER NOT NULL,
        results TEXT NOT NULL, engine TEXT NOT NULL, run_by TEXT NOT NULL, run_at {TS} NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_px_rule_runs ON px_rule_test_runs (workspace_id, rule_id, run_at)",
    f"""CREATE TABLE IF NOT EXISTS px_rule_deployments (
        deployment_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, rule_id TEXT NOT NULL REFERENCES px_rules(rule_id), version INTEGER NOT NULL, control_id TEXT NOT NULL, status TEXT NOT NULL,
        external_rule_id TEXT, note TEXT, verification TEXT, requested_by TEXT NOT NULL, requested_at {TS} NOT NULL, attested_by TEXT, attested_at {TS}, verified_at {TS})""",
    "CREATE INDEX IF NOT EXISTS ix_px_rule_deploy ON px_rule_deployments (workspace_id, rule_id)",
]

# Increment 4 (migration 044): connectors.
TABLE_NAMES_044 = ("px_connectors", "px_connector_log")

TABLES_044: List[str] = [
    f"""CREATE TABLE IF NOT EXISTS px_connectors (
        connector_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, control_id TEXT REFERENCES px_controls(control_id), source_id TEXT NOT NULL REFERENCES px_telemetry_sources(source_id), name TEXT NOT NULL,
        kind TEXT NOT NULL, config TEXT NOT NULL, secrets_enc TEXT, secret_names TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, capabilities TEXT, health_status TEXT NOT NULL, health_detail TEXT,
        health_checked_at {TS}, cursor TEXT, last_sync_at {TS}, secret_rotated_at {TS}, created_by TEXT NOT NULL, created_at {TS} NOT NULL, updated_at {TS} NOT NULL, row_version INTEGER NOT NULL DEFAULT 1)""",
    "CREATE UNIQUE INDEX IF NOT EXISTS uq_px_connector ON px_connectors (workspace_id, name)",
    f"""CREATE TABLE IF NOT EXISTS px_connector_log (
        log_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, connector_id TEXT NOT NULL, operation TEXT NOT NULL, outcome TEXT NOT NULL, detail TEXT, actor TEXT NOT NULL, occurred_at {TS} NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_px_connlog ON px_connector_log (workspace_id, connector_id, occurred_at)",
]

# Increment 5 (migration 045): scenarios, campaign profiles, validations, correlation.
TABLE_NAMES_045 = ("px_scenarios", "px_campaign_profiles", "px_validations", "px_correlations", "px_response_marks")

TABLES_045: List[str] = [
    f"""CREATE TABLE IF NOT EXISTS px_scenarios (
        scenario_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, scenario_key TEXT NOT NULL, version INTEGER NOT NULL, name TEXT NOT NULL, category TEXT NOT NULL, objective TEXT NOT NULL, definition TEXT NOT NULL,
        definition_sha256 TEXT NOT NULL, status TEXT NOT NULL, created_by TEXT NOT NULL, created_at {TS} NOT NULL, decided_by TEXT, decided_at {TS}, decision_note TEXT)""",
    "CREATE UNIQUE INDEX IF NOT EXISTS uq_px_scenario ON px_scenarios (workspace_id, scenario_key, version)",
    f"""CREATE TABLE IF NOT EXISTS px_campaign_profiles (
        campaign_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, campaign_type TEXT NOT NULL, config TEXT NOT NULL, created_by TEXT NOT NULL, created_at {TS} NOT NULL, updated_by TEXT NOT NULL, updated_at {TS} NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_px_campaign_ws ON px_campaign_profiles (workspace_id)",
    f"""CREATE TABLE IF NOT EXISTS px_validations (
        validation_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, campaign_id TEXT NOT NULL, scenario_id TEXT NOT NULL REFERENCES px_scenarios(scenario_id), scenario_key TEXT NOT NULL, scenario_version INTEGER NOT NULL,
        definition TEXT NOT NULL, definition_sha256 TEXT NOT NULL, control_ids TEXT NOT NULL, missing_control_categories TEXT, asset_id TEXT, target TEXT NOT NULL, context TEXT NOT NULL, marker TEXT NOT NULL,
        technique_ids TEXT NOT NULL, execution_status TEXT NOT NULL, status_reason TEXT, telemetry_status TEXT NOT NULL, detection_status TEXT NOT NULL, prevention_status TEXT NOT NULL, response_status TEXT NOT NULL,
        clock_uncertainty_s {TS} NOT NULL, started_at {TS}, window_end {TS}, ended_at {TS}, evaluated_at {TS}, executed_by TEXT, result TEXT, evidence_artifact_id TEXT, evidence_error TEXT, gap_id TEXT, schedule_id TEXT, module_result_id TEXT,
        execution_id TEXT, created_by TEXT NOT NULL, created_at {TS} NOT NULL, row_version INTEGER NOT NULL DEFAULT 1)""",
    "CREATE INDEX IF NOT EXISTS ix_px_val_ws ON px_validations (workspace_id, created_at)",
    "CREATE INDEX IF NOT EXISTS ix_px_val_campaign ON px_validations (workspace_id, campaign_id)",
    "CREATE INDEX IF NOT EXISTS ix_px_val_status ON px_validations (workspace_id, execution_status, ended_at)",
    "CREATE INDEX IF NOT EXISTS ix_px_val_gap ON px_validations (workspace_id, gap_id)",
    f"""CREATE TABLE IF NOT EXISTS px_correlations (
        correlation_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, validation_id TEXT NOT NULL REFERENCES px_validations(validation_id), expected_id TEXT NOT NULL, expected_kind TEXT NOT NULL, event_id TEXT NOT NULL,
        method TEXT NOT NULL, confidence TEXT NOT NULL, score {TS} NOT NULL, basis TEXT NOT NULL, review_status TEXT NOT NULL, review_reason TEXT, reviewed_by TEXT, reviewed_at {TS}, created_at {TS} NOT NULL)""",
    "CREATE UNIQUE INDEX IF NOT EXISTS uq_px_corr ON px_correlations (validation_id, expected_id, event_id)",
    "CREATE INDEX IF NOT EXISTS ix_px_corr_event ON px_correlations (event_id)",
    f"""CREATE TABLE IF NOT EXISTS px_response_marks (
        mark_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, validation_id TEXT NOT NULL REFERENCES px_validations(validation_id), kind TEXT NOT NULL, occurred_at {TS} NOT NULL, reference TEXT NOT NULL,
        recorded_by TEXT NOT NULL, recorded_at {TS} NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_px_marks ON px_response_marks (workspace_id, validation_id)",
]

# Increment 6 (migration 046): coverage snapshots, effectiveness history, gaps, schedules.
TABLE_NAMES_046 = ("px_coverage_snapshots", "px_effectiveness", "px_gaps", "px_gap_events", "px_schedules", "px_schedule_runs")

TABLES_046: List[str] = [
    f"""CREATE TABLE IF NOT EXISTS px_coverage_snapshots (
        snapshot_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, domain TEXT NOT NULL, dataset_version TEXT NOT NULL, data TEXT NOT NULL, taken_by TEXT NOT NULL, taken_at {TS} NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_px_covsnap ON px_coverage_snapshots (workspace_id, domain, taken_at)",
    f"""CREATE TABLE IF NOT EXISTS px_effectiveness (
        measurement_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, control_id TEXT NOT NULL, methodology_version TEXT NOT NULL, data TEXT NOT NULL, taken_at {TS} NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_px_eff ON px_effectiveness (workspace_id, control_id, taken_at)",
    f"""CREATE TABLE IF NOT EXISTS px_gaps (
        gap_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, dedup_key TEXT NOT NULL, category TEXT NOT NULL, campaign_id TEXT NOT NULL, asset_id TEXT, control_ids TEXT NOT NULL, technique_id TEXT, scenario_key TEXT NOT NULL,
        expected TEXT NOT NULL, observed TEXT NOT NULL, severity TEXT NOT NULL, confidence TEXT NOT NULL, status TEXT NOT NULL, owner TEXT, recommendation TEXT NOT NULL, rule_id TEXT, rule_version INTEGER,
        change_reference TEXT, first_validation_id TEXT NOT NULL, last_validation_id TEXT NOT NULL, occurrences INTEGER NOT NULL, regression INTEGER NOT NULL DEFAULT 0, closed_reason TEXT,
        exception_requested_by TEXT, exception_approved_by TEXT, exception_reason TEXT, exception_expires_at {TS}, created_at {TS} NOT NULL, updated_at {TS} NOT NULL, row_version INTEGER NOT NULL DEFAULT 1)""",
    "CREATE UNIQUE INDEX IF NOT EXISTS uq_px_gap ON px_gaps (workspace_id, dedup_key)",
    "CREATE INDEX IF NOT EXISTS ix_px_gap_status ON px_gaps (workspace_id, status, severity)",
    f"""CREATE TABLE IF NOT EXISTS px_gap_events (
        event_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, gap_id TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, note TEXT, artifact_id TEXT, occurred_at {TS} NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_px_gapev ON px_gap_events (workspace_id, gap_id, occurred_at)",
    f"""CREATE TABLE IF NOT EXISTS px_schedules (
        schedule_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, name TEXT NOT NULL, campaign_id TEXT NOT NULL, scenario_id TEXT NOT NULL, target TEXT NOT NULL, control_ids TEXT NOT NULL, asset_id TEXT, context TEXT NOT NULL,
        frequency TEXT NOT NULL, triggers TEXT NOT NULL, window_start_hour INTEGER NOT NULL, window_end_hour INTEGER NOT NULL, status TEXT NOT NULL, created_by TEXT NOT NULL, created_at {TS} NOT NULL,
        approved_by TEXT, approved_at {TS}, paused_by TEXT, next_run_at {TS}, last_run_at {TS})""",
    "CREATE INDEX IF NOT EXISTS ix_px_sched_due ON px_schedules (status, next_run_at)",
    f"""CREATE TABLE IF NOT EXISTS px_schedule_runs (
        run_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, schedule_id TEXT NOT NULL, outcome TEXT NOT NULL, detail TEXT, validation_id TEXT, ran_at {TS} NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_px_schedrun ON px_schedule_runs (workspace_id, schedule_id, ran_at)",
]

# Increment 7 (migration 047): reports and AI assistant runs.
TABLE_NAMES_047 = ("px_reports", "px_ai_runs")

TABLES_047: List[str] = [
    f"""CREATE TABLE IF NOT EXISTS px_reports (
        report_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, kind TEXT NOT NULL, title TEXT NOT NULL, campaign_id TEXT, body TEXT NOT NULL, body_sha256 TEXT NOT NULL, created_by TEXT NOT NULL, created_at {TS} NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_px_reports ON px_reports (workspace_id, created_at)",
    f"""CREATE TABLE IF NOT EXISTS px_ai_runs (
        run_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, task TEXT NOT NULL, entity_id TEXT NOT NULL, provider TEXT NOT NULL, model TEXT, prompt_version TEXT NOT NULL, prompt_sha256 TEXT NOT NULL,
        outcome TEXT NOT NULL, detail TEXT, output TEXT, injection_flags TEXT NOT NULL, latency_ms INTEGER NOT NULL, actor TEXT NOT NULL, created_at {TS} NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_px_airuns ON px_ai_runs (workspace_id, created_at)",
]

# Increment 8 (migration 050): 4D execution engine. Real, sandboxed execution of a Phase 4C validation module cited by a Purple Team scenario's `module_ref`.
TABLE_NAMES_050 = ("px_executions",)

TABLES_050: List[str] = [
    f"""CREATE TABLE IF NOT EXISTS px_executions (
        execution_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, campaign_id TEXT NOT NULL, validation_id TEXT, scenario_id TEXT, module_id TEXT NOT NULL, module_version TEXT NOT NULL,
        adapter_id TEXT NOT NULL, isolation TEXT NOT NULL, status TEXT NOT NULL, allowed_targets TEXT NOT NULL, started_at {TS} NOT NULL, finished_at {TS}, duration_ms INTEGER, exit_ok INTEGER,
        result TEXT, error TEXT, correlation_id TEXT, executed_by TEXT NOT NULL, created_at {TS} NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_px_exec_ws ON px_executions (workspace_id, created_at)",
    "CREATE INDEX IF NOT EXISTS ix_px_exec_val ON px_executions (workspace_id, validation_id)",
    "CREATE INDEX IF NOT EXISTS ix_px_exec_campaign ON px_executions (workspace_id, campaign_id, status)",
]

TABLES: List[str] = TABLES_041 + TABLES_042 + TABLES_043 + TABLES_044 + TABLES_045 + TABLES_046 + TABLES_047 + TABLES_050
TABLE_NAMES = TABLE_NAMES_041 + TABLE_NAMES_042 + TABLE_NAMES_043 + TABLE_NAMES_044 + TABLE_NAMES_045 + TABLE_NAMES_046 + TABLE_NAMES_047 + TABLE_NAMES_050
