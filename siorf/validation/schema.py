"""Phase 4C tables (migration 036): security validation module framework (vm_*). Additive; tenant column `workspace_id` on everything.

* vm_publishers      trusted publisher registry (Ed25519 public keys); a module version is only accepted if its manifest signature verifies against a TRUSTED, unrevoked publisher
* vm_modules         logical module (one row per module_id per workspace)
* vm_versions        immutable published versions: manifest + artifact digest + signature; only lifecycle columns change (DB triggers reject changes to the signed content)
* vm_reviews         approval history (append-only)
* vm_plans / vm_plan_items   validation plans (versioned)
* vm_results         canonical validation results (append-only: a module version change never rewrites history)
* vm_observations    observed facts behind a result (append-only)
* vm_edge_validations  links a validation result to an attack-path step (Phase 3)
* vm_events          hash-chained audit trail (append-only)"""
from __future__ import annotations

from typing import List

TS = "DOUBLE PRECISION"
TABLES: List[str] = ["vm_publishers", "vm_modules", "vm_versions", "vm_reviews", "vm_plans", "vm_plan_items", "vm_results", "vm_observations", "vm_edge_validations", "vm_events"]
APPEND_ONLY = ["vm_reviews", "vm_results", "vm_observations", "vm_events"]

DDL: List[str] = [
    f"""CREATE TABLE IF NOT EXISTS vm_publishers (
        publisher_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, name TEXT NOT NULL, public_key_pem TEXT NOT NULL, key_fingerprint TEXT NOT NULL, status TEXT NOT NULL,
        added_by TEXT NOT NULL, added_at {TS} NOT NULL, revoked_at {TS}, revoke_reason TEXT, UNIQUE (workspace_id, name), UNIQUE (workspace_id, key_fingerprint))""",
    f"""CREATE TABLE IF NOT EXISTS vm_modules (
        module_id TEXT NOT NULL, workspace_id TEXT NOT NULL, name TEXT NOT NULL, description TEXT, category TEXT NOT NULL, publisher_id TEXT NOT NULL, created_by TEXT NOT NULL,
        created_at {TS} NOT NULL, revoked_at {TS}, revoke_reason TEXT, PRIMARY KEY (workspace_id, module_id))""",
    f"""CREATE TABLE IF NOT EXISTS vm_versions (
        workspace_id TEXT NOT NULL, module_id TEXT NOT NULL, version TEXT NOT NULL, manifest TEXT NOT NULL, manifest_sha256 TEXT NOT NULL, artifact TEXT NOT NULL, artifact_sha256 TEXT NOT NULL,
        signature TEXT NOT NULL, publisher_id TEXT NOT NULL, signature_status TEXT NOT NULL, signature_checked_at {TS} NOT NULL, status TEXT NOT NULL, risk TEXT NOT NULL, category TEXT NOT NULL,
        adapter_id TEXT NOT NULL, registered_by TEXT NOT NULL, registered_at {TS} NOT NULL, updated_at {TS} NOT NULL, revoked_at {TS}, revoke_reason TEXT, integrity_status TEXT NOT NULL DEFAULT 'ok',
        integrity_checked_at {TS}, row_version INTEGER NOT NULL DEFAULT 1, PRIMARY KEY (workspace_id, module_id, version))""",
    f"""CREATE TABLE IF NOT EXISTS vm_reviews (
        review_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, module_id TEXT NOT NULL, version TEXT NOT NULL, action TEXT NOT NULL, from_status TEXT NOT NULL, to_status TEXT NOT NULL,
        actor TEXT NOT NULL, comment TEXT, created_at {TS} NOT NULL)""",
    f"""CREATE TABLE IF NOT EXISTS vm_plans (
        plan_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, campaign_id TEXT NOT NULL, assessment_id TEXT, name TEXT NOT NULL, status TEXT NOT NULL, plan_version INTEGER NOT NULL DEFAULT 1,
        risk TEXT NOT NULL, environment TEXT NOT NULL, created_by TEXT NOT NULL, created_at {TS} NOT NULL, updated_at {TS} NOT NULL, submitted_by TEXT, submitted_at {TS}, decided_by TEXT,
        decided_at {TS}, decision_comment TEXT, validation TEXT, row_version INTEGER NOT NULL DEFAULT 1)""",
    f"""CREATE TABLE IF NOT EXISTS vm_plan_items (
        item_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, plan_id TEXT NOT NULL REFERENCES vm_plans(plan_id), seq INTEGER NOT NULL, finding_id TEXT, asset_id TEXT NOT NULL, module_id TEXT NOT NULL,
        module_version TEXT NOT NULL, input TEXT NOT NULL, preconditions TEXT, expected_evidence TEXT, risk TEXT NOT NULL, status TEXT NOT NULL, result_id TEXT, UNIQUE (plan_id, seq))""",
    f"""CREATE TABLE IF NOT EXISTS vm_results (
        result_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, campaign_id TEXT NOT NULL, assessment_id TEXT, plan_id TEXT, item_id TEXT, asset_id TEXT NOT NULL, finding_id TEXT,
        module_id TEXT NOT NULL, module_version TEXT NOT NULL, manifest_sha256 TEXT NOT NULL, execution_environment TEXT NOT NULL, started_at {TS} NOT NULL, ended_at {TS} NOT NULL,
        status TEXT NOT NULL, verification_level TEXT NOT NULL, confidence TEXT NOT NULL, preconditions TEXT NOT NULL, cleanup_status TEXT NOT NULL, error TEXT, evidence_artifact_id TEXT,
        executed_by TEXT NOT NULL, correlation_id TEXT NOT NULL, summary TEXT)""",
    f"""CREATE TABLE IF NOT EXISTS vm_observations (
        observation_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, result_id TEXT NOT NULL, seq INTEGER NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL, value TEXT, expected TEXT,
        observed_at {TS} NOT NULL, UNIQUE (result_id, seq))""",
    f"""CREATE TABLE IF NOT EXISTS vm_edge_validations (
        link_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, analysis_id TEXT NOT NULL, path_id TEXT NOT NULL, step_index INTEGER NOT NULL, result_id TEXT NOT NULL, outcome TEXT NOT NULL,
        created_by TEXT NOT NULL, created_at {TS} NOT NULL, UNIQUE (analysis_id, path_id, step_index, result_id))""",
    f"""CREATE TABLE IF NOT EXISTS vm_events (
        workspace_id TEXT NOT NULL, seq INTEGER NOT NULL, event_id TEXT NOT NULL, campaign_id TEXT, event_type TEXT NOT NULL, actor TEXT NOT NULL, resource_kind TEXT, resource_id TEXT,
        result TEXT NOT NULL, occurred_at {TS} NOT NULL, correlation_id TEXT NOT NULL, payload TEXT NOT NULL, prev_hash TEXT, entry_hash TEXT NOT NULL, PRIMARY KEY (workspace_id, seq))""",
    "CREATE INDEX IF NOT EXISTS ix_vm_ver_ws ON vm_versions(workspace_id, status)",
    "CREATE INDEX IF NOT EXISTS ix_vm_plan_ws ON vm_plans(workspace_id, campaign_id, status)",
    "CREATE INDEX IF NOT EXISTS ix_vm_item_plan ON vm_plan_items(workspace_id, plan_id)",
    "CREATE INDEX IF NOT EXISTS ix_vm_res_ws ON vm_results(workspace_id, campaign_id, status)",
    "CREATE INDEX IF NOT EXISTS ix_vm_res_find ON vm_results(workspace_id, finding_id)",
    "CREATE INDEX IF NOT EXISTS ix_vm_ev_ws ON vm_events(workspace_id, occurred_at)",
]

# Columns of vm_versions that are part of the SIGNED/PUBLISHED content and may never change after registration.
IMMUTABLE_VERSION_COLS = ["manifest", "manifest_sha256", "artifact", "artifact_sha256", "signature", "publisher_id", "risk", "category", "adapter_id", "registered_by", "registered_at"]


def trigger_ddl(postgres: bool) -> List[str]:
    out: List[str] = []
    cols = " OR ".join(f"NEW.{c} IS DISTINCT FROM OLD.{c}" for c in IMMUTABLE_VERSION_COLS)
    cols_sqlite = " OR ".join(f"NEW.{c} IS NOT OLD.{c}" for c in IMMUTABLE_VERSION_COLS)
    if postgres:
        out.append("CREATE OR REPLACE FUNCTION vm_block_mutation() RETURNS trigger AS $$ BEGIN RAISE EXCEPTION 'vm: % on % is not allowed (append-only)', TG_OP, TG_TABLE_NAME; END; $$ LANGUAGE plpgsql")
        out.append("CREATE OR REPLACE FUNCTION vm_guard_version() RETURNS trigger AS $$ BEGIN IF TG_OP = 'DELETE' THEN RAISE EXCEPTION 'vm: published module versions cannot be deleted (immutable)'; END IF; "
                   f"IF {cols} THEN RAISE EXCEPTION 'vm: the signed content of a published module version is immutable'; END IF; RETURN NEW; END; $$ LANGUAGE plpgsql")
        for t in APPEND_ONLY:
            out.append(f"DROP TRIGGER IF EXISTS {t}_ro ON {t}")
            out.append(f"CREATE TRIGGER {t}_ro BEFORE UPDATE OR DELETE ON {t} FOR EACH ROW EXECUTE FUNCTION vm_block_mutation()")
        out.append("DROP TRIGGER IF EXISTS vm_versions_guard ON vm_versions")
        out.append("CREATE TRIGGER vm_versions_guard BEFORE UPDATE OR DELETE ON vm_versions FOR EACH ROW EXECUTE FUNCTION vm_guard_version()")
    else:
        for t in APPEND_ONLY:
            for op in ("UPDATE", "DELETE"):
                out.append(f"CREATE TRIGGER IF NOT EXISTS {t}_no_{op.lower()} BEFORE {op} ON {t} BEGIN SELECT RAISE(ABORT, 'vm: {t} is append-only'); END")
        out.append(f"CREATE TRIGGER IF NOT EXISTS vm_versions_no_edit BEFORE UPDATE ON vm_versions WHEN {cols_sqlite} BEGIN SELECT RAISE(ABORT, 'vm: the signed content of a published module version is immutable'); END")
        out.append("CREATE TRIGGER IF NOT EXISTS vm_versions_no_delete BEFORE DELETE ON vm_versions BEGIN SELECT RAISE(ABORT, 'vm: published module versions cannot be deleted (immutable)'); END")
    return out


def drop_trigger_ddl(postgres: bool) -> List[str]:
    return ["DROP FUNCTION IF EXISTS vm_block_mutation() CASCADE", "DROP FUNCTION IF EXISTS vm_guard_version() CASCADE"] if postgres else []
