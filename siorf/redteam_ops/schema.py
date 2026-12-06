"""Phase 4B tables (migration 035): controller registry, communication endpoints, enrollment requests, agent inventory bindings, authenticated sessions, health observations,
revocations, certificate inventory / trust anchors and the operations audit trail (ro_*). Additive; identity and certificates themselves stay in the Phase 4A cg_agents /
cg_agent_certs tables (this layer binds them to campaign, asset, controller and endpoint). Every row carries workspace_id (tenant) and, where it makes sense, campaign_id.

Append-only (DB triggers reject UPDATE/DELETE): ro_events (also hash-chained per workspace), ro_controller_health, ro_endpoint_health, ro_agent_health. Mutable on purpose:
state tables (controllers, endpoints, enrollments, agents, sessions, revocations) - every state change is ALSO written to ro_events, so history is never only in a mutable row."""
from __future__ import annotations

from typing import List

TS = "DOUBLE PRECISION"
TABLES: List[str] = ["ro_controllers", "ro_controller_health", "ro_endpoints", "ro_endpoint_health", "ro_enrollments", "ro_agents", "ro_sessions", "ro_agent_health",
                     "ro_revocations", "ro_certificates", "ro_trust_anchors", "ro_events", "ro_tasks"]
APPEND_ONLY = ["ro_events", "ro_controller_health", "ro_endpoint_health", "ro_agent_health"]

DDL: List[str] = [
    f"""CREATE TABLE IF NOT EXISTS ro_controllers (
        controller_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, campaign_id TEXT NOT NULL, controller_name TEXT NOT NULL, controller_type TEXT NOT NULL,
        deployment_environment TEXT NOT NULL, version TEXT, endpoint_reference TEXT, certificate_reference TEXT, status TEXT NOT NULL, observed_state TEXT NOT NULL DEFAULT 'unknown',
        health_status TEXT NOT NULL DEFAULT 'unknown', last_health_check {TS}, last_healthy_at {TS}, config TEXT, revoked_at {TS}, revoke_reason TEXT, created_by TEXT NOT NULL,
        created_at {TS} NOT NULL, updated_at {TS} NOT NULL, row_version INTEGER NOT NULL DEFAULT 1, UNIQUE (workspace_id, controller_name))""",
    f"""CREATE TABLE IF NOT EXISTS ro_controller_health (
        obs_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, controller_id TEXT NOT NULL, checked_at {TS} NOT NULL, overall TEXT NOT NULL, checks TEXT NOT NULL, error TEXT,
        duration_ms {TS}, observed_state TEXT NOT NULL)""",
    f"""CREATE TABLE IF NOT EXISTS ro_endpoints (
        endpoint_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, controller_id TEXT NOT NULL REFERENCES ro_controllers(controller_id), campaign_id TEXT NOT NULL,
        endpoint_name TEXT NOT NULL, protocol TEXT NOT NULL, hostname TEXT NOT NULL, port INTEGER NOT NULL, certificate_reference TEXT, allowed_networks TEXT NOT NULL,
        enrollment_policy TEXT NOT NULL, connection_limit INTEGER NOT NULL, status TEXT NOT NULL, health_status TEXT NOT NULL DEFAULT 'unknown', last_health_check {TS},
        expires_at {TS}, deactivated_at {TS}, created_by TEXT NOT NULL, created_at {TS} NOT NULL, updated_at {TS} NOT NULL, row_version INTEGER NOT NULL DEFAULT 1,
        UNIQUE (workspace_id, endpoint_name))""",
    f"""CREATE TABLE IF NOT EXISTS ro_endpoint_health (
        obs_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, endpoint_id TEXT NOT NULL, checked_at {TS} NOT NULL, overall TEXT NOT NULL, checks TEXT NOT NULL, error TEXT,
        duration_ms {TS})""",
    f"""CREATE TABLE IF NOT EXISTS ro_enrollments (
        enrollment_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, campaign_id TEXT NOT NULL, controller_id TEXT NOT NULL, endpoint_id TEXT, asset_id TEXT NOT NULL,
        agent_id TEXT NOT NULL, agent_name TEXT NOT NULL, status TEXT NOT NULL, expires_at {TS} NOT NULL, requested_by TEXT NOT NULL, created_at {TS} NOT NULL, enrolled_at {TS},
        revoked_at {TS}, revoke_reason TEXT, scope_decision TEXT, remote_addr TEXT)""",
    f"""CREATE TABLE IF NOT EXISTS ro_agents (
        agent_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, campaign_id TEXT NOT NULL, asset_id TEXT NOT NULL, controller_id TEXT NOT NULL, endpoint_id TEXT,
        enrollment_id TEXT NOT NULL, operating_system TEXT, architecture TEXT, enrollment_status TEXT NOT NULL, registered_at {TS} NOT NULL, last_seen_at {TS},
        last_health_status TEXT, last_report TEXT, last_heartbeat_ts {TS}, revoked_at {TS}, expiration_time {TS}, row_version INTEGER NOT NULL DEFAULT 1)""",
    f"""CREATE TABLE IF NOT EXISTS ro_sessions (
        session_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, agent_id TEXT NOT NULL REFERENCES ro_agents(agent_id), controller_id TEXT NOT NULL, endpoint_id TEXT,
        campaign_id TEXT NOT NULL, authenticated_identity TEXT NOT NULL, cert_serial TEXT NOT NULL, connection_status TEXT NOT NULL, connected_at {TS}, last_seen_at {TS},
        disconnected_at {TS}, expiration_time {TS} NOT NULL, max_expiration_time {TS} NOT NULL, termination_reason TEXT, remote_addr TEXT, created_at {TS} NOT NULL,
        row_version INTEGER NOT NULL DEFAULT 1)""",
    f"""CREATE TABLE IF NOT EXISTS ro_agent_health (
        obs_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, agent_id TEXT NOT NULL, session_id TEXT, observed_at {TS} NOT NULL, status TEXT NOT NULL, agent_version TEXT,
        connection_status TEXT, resources TEXT)""",
    f"""CREATE TABLE IF NOT EXISTS ro_revocations (
        revocation_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, campaign_id TEXT, resource_kind TEXT NOT NULL, resource_id TEXT NOT NULL, state TEXT NOT NULL,
        reason TEXT NOT NULL, requested_by TEXT NOT NULL, requested_at {TS} NOT NULL, enforced_at {TS}, attempts INTEGER NOT NULL DEFAULT 0, enforcement TEXT,
        last_error TEXT, UNIQUE (workspace_id, resource_kind, resource_id))""",
    f"""CREATE TABLE IF NOT EXISTS ro_certificates (
        cert_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, purpose TEXT NOT NULL, subject TEXT NOT NULL, fingerprint TEXT NOT NULL, serial TEXT NOT NULL,
        not_before {TS} NOT NULL, not_after {TS} NOT NULL, pem TEXT NOT NULL, status TEXT NOT NULL, bound_to_kind TEXT, bound_to_id TEXT, key_reference TEXT,
        registered_by TEXT NOT NULL, registered_at {TS} NOT NULL, revoked_at {TS}, revoke_reason TEXT, UNIQUE (workspace_id, fingerprint))""",
    f"""CREATE TABLE IF NOT EXISTS ro_trust_anchors (
        anchor_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, name TEXT NOT NULL, fingerprint TEXT NOT NULL, subject TEXT NOT NULL, not_after {TS} NOT NULL, pem TEXT NOT NULL,
        status TEXT NOT NULL, added_by TEXT NOT NULL, added_at {TS} NOT NULL, removed_at {TS}, UNIQUE (workspace_id, fingerprint))""",
    f"""CREATE TABLE IF NOT EXISTS ro_events (
        workspace_id TEXT NOT NULL, seq INTEGER NOT NULL, event_id TEXT NOT NULL, campaign_id TEXT, event_type TEXT NOT NULL, actor TEXT NOT NULL, resource_kind TEXT,
        resource_id TEXT, result TEXT NOT NULL, occurred_at {TS} NOT NULL, correlation_id TEXT NOT NULL, payload TEXT NOT NULL, prev_hash TEXT, entry_hash TEXT NOT NULL,
        PRIMARY KEY (workspace_id, seq))""",
    f"""CREATE TABLE IF NOT EXISTS ro_tasks (
        task_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, campaign_id TEXT NOT NULL, agent_id TEXT NOT NULL REFERENCES ro_agents(agent_id), controller_id TEXT NOT NULL,
        command_type TEXT NOT NULL, command TEXT, parameters TEXT NOT NULL, status TEXT NOT NULL, issued_by TEXT NOT NULL, result TEXT, result_status TEXT, error TEXT,
        created_at {TS} NOT NULL, dispatched_at {TS}, completed_at {TS}, expires_at {TS} NOT NULL, updated_at {TS} NOT NULL, row_version INTEGER NOT NULL DEFAULT 1)""",
    "CREATE INDEX IF NOT EXISTS ix_ro_ctl_ws ON ro_controllers(workspace_id, campaign_id, status)",
    "CREATE INDEX IF NOT EXISTS ix_ro_ctlh ON ro_controller_health(workspace_id, controller_id, checked_at)",
    "CREATE INDEX IF NOT EXISTS ix_ro_ep_ws ON ro_endpoints(workspace_id, campaign_id, status)",
    "CREATE INDEX IF NOT EXISTS ix_ro_enr_ws ON ro_enrollments(workspace_id, campaign_id, status)",
    "CREATE INDEX IF NOT EXISTS ix_ro_ag_ws ON ro_agents(workspace_id, campaign_id, enrollment_status)",
    "CREATE INDEX IF NOT EXISTS ix_ro_ses_ag ON ro_sessions(workspace_id, agent_id, connection_status)",
    "CREATE INDEX IF NOT EXISTS ix_ro_agh ON ro_agent_health(workspace_id, agent_id, observed_at)",
    "CREATE INDEX IF NOT EXISTS ix_ro_ev_ws ON ro_events(workspace_id, occurred_at)",
    "CREATE INDEX IF NOT EXISTS ix_ro_tasks_ag ON ro_tasks(workspace_id, agent_id, status)",
    "CREATE INDEX IF NOT EXISTS ix_ro_tasks_camp ON ro_tasks(workspace_id, campaign_id, status)",
]


def trigger_ddl(postgres: bool) -> List[str]:
    out: List[str] = []
    if postgres:
        out.append("CREATE OR REPLACE FUNCTION ro_block_mutation() RETURNS trigger AS $$ BEGIN RAISE EXCEPTION 'ro: % on % is not allowed (append-only)', TG_OP, TG_TABLE_NAME; END; $$ LANGUAGE plpgsql")
        for t in APPEND_ONLY:
            out.append(f"DROP TRIGGER IF EXISTS {t}_ro ON {t}")
            out.append(f"CREATE TRIGGER {t}_ro BEFORE UPDATE OR DELETE ON {t} FOR EACH ROW EXECUTE FUNCTION ro_block_mutation()")
    else:
        for t in APPEND_ONLY:
            for op in ("UPDATE", "DELETE"):
                out.append(f"CREATE TRIGGER IF NOT EXISTS {t}_no_{op.lower()} BEFORE {op} ON {t} BEGIN SELECT RAISE(ABORT, 'ro: {t} is append-only'); END")
    return out


def drop_trigger_ddl(postgres: bool) -> List[str]:
    return ["DROP FUNCTION IF EXISTS ro_block_mutation() CASCADE"] if postgres else []
