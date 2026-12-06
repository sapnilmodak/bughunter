"""Phase 5 control-plane tables (af_*). Agent identity, certificates, sessions, enrollments and the hash-chained audit trail are NOT duplicated: they are the Phase 4B tables
(`ro_agents`, `cg_agent_certs`, `ro_sessions`, `ro_enrollments`, `ro_events`). Append-only (DB trigger on SQLite and PostgreSQL): af_policy_versions, af_task_results."""
from __future__ import annotations

from typing import List

TS = "DOUBLE PRECISION"
APPEND_ONLY = ("af_policy_versions", "af_task_results")
TABLE_NAMES = ("af_publishers", "af_capabilities", "af_policies", "af_policy_versions", "af_policy_assignments", "af_agent_state", "af_tasks", "af_task_results", "af_inventory",
               "af_releases", "af_deployments", "af_deployment_targets")

TABLES: List[str] = [
    f"""CREATE TABLE IF NOT EXISTS af_publishers (
        publisher_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, name TEXT NOT NULL, purpose TEXT NOT NULL, public_key_pem TEXT NOT NULL, key_fingerprint TEXT NOT NULL, status TEXT NOT NULL,
        created_by TEXT NOT NULL, created_at {TS} NOT NULL, revoked_at {TS}, revoke_reason TEXT, UNIQUE (workspace_id, name))""",
    f"""CREATE TABLE IF NOT EXISTS af_capabilities (
        row_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, capability_id TEXT NOT NULL, version TEXT NOT NULL, publisher_id TEXT NOT NULL REFERENCES af_publishers(publisher_id), category TEXT NOT NULL,
        manifest TEXT NOT NULL, manifest_sha256 TEXT NOT NULL, signature TEXT NOT NULL, status TEXT NOT NULL, registered_by TEXT NOT NULL, registered_at {TS} NOT NULL, revoked_at {TS}, revoke_reason TEXT,
        UNIQUE (workspace_id, capability_id, version))""",
    f"""CREATE TABLE IF NOT EXISTS af_policies (
        policy_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, campaign_id TEXT, name TEXT NOT NULL, status TEXT NOT NULL, current_version INTEGER NOT NULL, created_by TEXT NOT NULL, created_at {TS} NOT NULL,
        revoked_at {TS}, revoke_reason TEXT, row_version INTEGER NOT NULL DEFAULT 1, UNIQUE (workspace_id, name))""",
    f"""CREATE TABLE IF NOT EXISTS af_policy_versions (
        policy_id TEXT NOT NULL REFERENCES af_policies(policy_id), version INTEGER NOT NULL, workspace_id TEXT NOT NULL, body TEXT NOT NULL, body_sha256 TEXT NOT NULL, valid_from {TS} NOT NULL,
        valid_until {TS} NOT NULL, created_by TEXT NOT NULL, created_at {TS} NOT NULL, PRIMARY KEY (policy_id, version))""",
    f"""CREATE TABLE IF NOT EXISTS af_policy_assignments (
        assignment_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, policy_id TEXT NOT NULL REFERENCES af_policies(policy_id), version INTEGER NOT NULL, campaign_id TEXT NOT NULL, agent_id TEXT,
        status TEXT NOT NULL, assigned_by TEXT NOT NULL, assigned_at {TS} NOT NULL, revoked_at {TS})""",
    f"""CREATE TABLE IF NOT EXISTS af_agent_state (
        agent_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, policy_id TEXT, policy_version INTEGER, policy_valid_until {TS}, release_version TEXT, platform TEXT, agent_version TEXT, last_sync_at {TS},
        last_req_ts {TS}, inventory_at {TS}, update_status TEXT, update_detail TEXT, config_version INTEGER, row_version INTEGER NOT NULL DEFAULT 1)""",
    f"""CREATE TABLE IF NOT EXISTS af_tasks (
        task_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, campaign_id TEXT NOT NULL, agent_id TEXT NOT NULL, asset_id TEXT NOT NULL, capability_id TEXT NOT NULL, capability_version TEXT NOT NULL,
        capability_sha256 TEXT NOT NULL, params TEXT NOT NULL, status TEXT NOT NULL, requested_by TEXT NOT NULL, auth_context TEXT NOT NULL, policy_id TEXT, policy_version INTEGER, not_after {TS} NOT NULL,
        created_at {TS} NOT NULL, delivered_at {TS}, ended_at {TS}, cancel_requested_at {TS}, error TEXT, result_id TEXT, envelope_sha256 TEXT, correlation_id TEXT NOT NULL, row_version INTEGER NOT NULL DEFAULT 1)""",
    f"""CREATE TABLE IF NOT EXISTS af_task_results (
        result_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, task_id TEXT NOT NULL REFERENCES af_tasks(task_id), agent_id TEXT NOT NULL, status TEXT NOT NULL, output TEXT NOT NULL, output_sha256 TEXT NOT NULL,
        signature TEXT NOT NULL, evidence_artifact_id TEXT, received_at {TS} NOT NULL, correlation_id TEXT, UNIQUE (task_id))""",
    f"""CREATE TABLE IF NOT EXISTS af_inventory (
        snapshot_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, agent_id TEXT NOT NULL, kind TEXT NOT NULL, data TEXT NOT NULL, data_sha256 TEXT NOT NULL, collected_at {TS} NOT NULL, received_at {TS} NOT NULL)""",
    f"""CREATE TABLE IF NOT EXISTS af_releases (
        release_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, version TEXT NOT NULL, channel TEXT NOT NULL, platform TEXT NOT NULL, artifact_sha256 TEXT NOT NULL, artifact_size INTEGER NOT NULL, artifact_key TEXT NOT NULL,
        manifest TEXT NOT NULL, manifest_sha256 TEXT NOT NULL, signature TEXT NOT NULL, publisher_id TEXT NOT NULL REFERENCES af_publishers(publisher_id), min_agent_version TEXT, status TEXT NOT NULL,
        created_by TEXT NOT NULL, created_at {TS} NOT NULL, revoked_at {TS}, revoke_reason TEXT, UNIQUE (workspace_id, version, platform, channel))""",
    f"""CREATE TABLE IF NOT EXISTS af_deployments (
        deployment_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, release_id TEXT NOT NULL REFERENCES af_releases(release_id), campaign_id TEXT NOT NULL, name TEXT NOT NULL, strategy TEXT NOT NULL,
        status TEXT NOT NULL, stage INTEGER NOT NULL, created_by TEXT NOT NULL, created_at {TS} NOT NULL, updated_at {TS} NOT NULL, row_version INTEGER NOT NULL DEFAULT 1)""",
    f"""CREATE TABLE IF NOT EXISTS af_deployment_targets (
        deployment_id TEXT NOT NULL REFERENCES af_deployments(deployment_id), agent_id TEXT NOT NULL, workspace_id TEXT NOT NULL, stage INTEGER NOT NULL, status TEXT NOT NULL, detail TEXT,
        updated_at {TS} NOT NULL, PRIMARY KEY (deployment_id, agent_id))""",
    "CREATE INDEX IF NOT EXISTS ix_af_cap_ws ON af_capabilities(workspace_id, capability_id, status)",
    "CREATE INDEX IF NOT EXISTS ix_af_assign ON af_policy_assignments(workspace_id, campaign_id, agent_id, status)",
    "CREATE INDEX IF NOT EXISTS ix_af_tasks_agent ON af_tasks(workspace_id, agent_id, status)",
    "CREATE INDEX IF NOT EXISTS ix_af_tasks_ws ON af_tasks(workspace_id, created_at)",
    "CREATE INDEX IF NOT EXISTS ix_af_inv ON af_inventory(workspace_id, agent_id, kind, collected_at)",
    "CREATE INDEX IF NOT EXISTS ix_af_dep_t ON af_deployment_targets(workspace_id, agent_id, status)",
]


def trigger_ddl(postgres: bool) -> List[str]:
    out: List[str] = []
    if postgres:
        out.append("CREATE OR REPLACE FUNCTION af_block_mutation() RETURNS trigger AS $$ BEGIN RAISE EXCEPTION 'af: % on % is not allowed (append-only)', TG_OP, TG_TABLE_NAME; END; $$ LANGUAGE plpgsql")
        for t in APPEND_ONLY:
            out.append(f"DROP TRIGGER IF EXISTS {t}_ro ON {t}")
            out.append(f"CREATE TRIGGER {t}_ro BEFORE UPDATE OR DELETE ON {t} FOR EACH ROW EXECUTE FUNCTION af_block_mutation()")
    else:
        for t in APPEND_ONLY:
            for op in ("UPDATE", "DELETE"):
                out.append(f"CREATE TRIGGER IF NOT EXISTS {t}_no_{op.lower()} BEFORE {op} ON {t} BEGIN SELECT RAISE(ABORT, 'af: {t} is append-only'); END")
    return out


def drop_trigger_ddl(postgres: bool) -> List[str]:
    return ["DROP FUNCTION IF EXISTS af_block_mutation() CASCADE"] if postgres else []
