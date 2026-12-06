"""Phase 4 tables (migration 034): evidence store, chain of custody, campaign governance/replay, identity policy, agent administration. Additive. Every tenant row carries
workspace_id. History tables (custody, campaign events, artifact versions, manifests, approval votes, agent events) are append-only: ensure_schema/migration also install
DB-level triggers that reject UPDATE and DELETE (SQLite + PostgreSQL). Triggers stop application bugs and ordinary SQL sessions; a DB superuser can still drop them - that
residual risk is covered by hash chaining + signed manifests (tamper-EVIDENT, not tamper-PROOF) and documented in docs/phase4."""
from __future__ import annotations

from typing import List

TS = "DOUBLE PRECISION"
TABLES: List[str] = [
    "cg_campaigns", "cg_scope", "cg_roe", "cg_members", "cg_approvals", "cg_approval_votes", "cg_events", "cg_campaign_findings",
    "cg_artifacts", "cg_artifact_versions", "cg_artifact_state", "cg_artifact_links", "cg_legal_holds", "cg_custody", "cg_manifests", "cg_integrity_runs",
    "cg_idp_policy", "cg_idp_group_map", "cg_user_revocations",
    "cg_agents", "cg_agent_tokens", "cg_agent_certs", "cg_agent_sessions", "cg_agent_events",
    "cg_reports",
]
APPEND_ONLY = ["cg_events", "cg_custody", "cg_artifact_versions", "cg_manifests", "cg_approval_votes", "cg_agent_events", "cg_reports"]

# Migration 049: persisted history of generated executive reports (cg_reports). Kept separate so the migration that
# adds it can run this list alone instead of replaying the whole of DDL below against an already-migrated database.
REPORTS_DDL: List[str] = [
    f"""CREATE TABLE IF NOT EXISTS cg_reports (
        report_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, campaign_id TEXT NOT NULL REFERENCES cg_campaigns(campaign_id), digest_sha256 TEXT NOT NULL, body TEXT NOT NULL,
        generated_by TEXT NOT NULL, generated_at {TS} NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_cg_reports_camp ON cg_reports(workspace_id, campaign_id, generated_at)",
]

DDL: List[str] = [
    f"""CREATE TABLE IF NOT EXISTS cg_campaigns (
        campaign_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, name TEXT NOT NULL, description TEXT, objectives TEXT NOT NULL, status TEXT NOT NULL,
        starts_at {TS}, expires_at {TS}, created_by TEXT NOT NULL, created_at {TS} NOT NULL, updated_at {TS} NOT NULL, suspended_by TEXT, suspended_reason TEXT,
        suspended_at {TS}, version INTEGER NOT NULL DEFAULT 1)""",
    f"""CREATE TABLE IF NOT EXISTS cg_scope (
        scope_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, campaign_id TEXT NOT NULL REFERENCES cg_campaigns(campaign_id), kind TEXT NOT NULL, target_type TEXT NOT NULL,
        value TEXT NOT NULL, added_by TEXT NOT NULL, added_at {TS} NOT NULL, removed_by TEXT, removed_at {TS})""",
    f"""CREATE TABLE IF NOT EXISTS cg_roe (
        roe_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, campaign_id TEXT NOT NULL REFERENCES cg_campaigns(campaign_id), version INTEGER NOT NULL, rules TEXT NOT NULL,
        digest TEXT NOT NULL, status TEXT NOT NULL, proposed_by TEXT NOT NULL, created_at {TS} NOT NULL, UNIQUE (campaign_id, version))""",
    f"""CREATE TABLE IF NOT EXISTS cg_members (
        workspace_id TEXT NOT NULL, campaign_id TEXT NOT NULL REFERENCES cg_campaigns(campaign_id), user_id TEXT NOT NULL, op_role TEXT NOT NULL, added_by TEXT NOT NULL,
        added_at {TS} NOT NULL, removed_at {TS}, PRIMARY KEY (campaign_id, user_id))""",
    f"""CREATE TABLE IF NOT EXISTS cg_approvals (
        approval_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, campaign_id TEXT NOT NULL REFERENCES cg_campaigns(campaign_id), kind TEXT NOT NULL, subject TEXT NOT NULL,
        requested_by TEXT NOT NULL, required_approvals INTEGER NOT NULL, status TEXT NOT NULL, created_at {TS} NOT NULL, decided_at {TS})""",
    f"""CREATE TABLE IF NOT EXISTS cg_approval_votes (
        vote_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, approval_id TEXT NOT NULL REFERENCES cg_approvals(approval_id), voter TEXT NOT NULL, decision TEXT NOT NULL,
        comment TEXT, created_at {TS} NOT NULL, UNIQUE (approval_id, voter))""",
    f"""CREATE TABLE IF NOT EXISTS cg_events (
        workspace_id TEXT NOT NULL, campaign_id TEXT NOT NULL, seq INTEGER NOT NULL, event_id TEXT NOT NULL, event_type TEXT NOT NULL, actor TEXT NOT NULL,
        occurred_at {TS} NOT NULL, payload TEXT NOT NULL, correlation_id TEXT NOT NULL, prev_hash TEXT, entry_hash TEXT NOT NULL, PRIMARY KEY (campaign_id, seq))""",
    f"""CREATE TABLE IF NOT EXISTS cg_campaign_findings (
        workspace_id TEXT NOT NULL, campaign_id TEXT NOT NULL REFERENCES cg_campaigns(campaign_id), finding_id TEXT NOT NULL, linked_by TEXT NOT NULL, linked_at {TS} NOT NULL,
        PRIMARY KEY (campaign_id, finding_id))""",
    f"""CREATE TABLE IF NOT EXISTS cg_artifacts (
        artifact_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, name TEXT NOT NULL, kind TEXT NOT NULL, campaign_id TEXT, created_by TEXT NOT NULL, created_at {TS} NOT NULL)""",
    f"""CREATE TABLE IF NOT EXISTS cg_artifact_versions (
        artifact_id TEXT NOT NULL REFERENCES cg_artifacts(artifact_id), version INTEGER NOT NULL, workspace_id TEXT NOT NULL, sha256 TEXT NOT NULL, size_bytes INTEGER NOT NULL,
        media_type TEXT NOT NULL, storage_backend TEXT NOT NULL, storage_key TEXT NOT NULL, lock_mode TEXT, created_by TEXT NOT NULL, created_at {TS} NOT NULL,
        PRIMARY KEY (artifact_id, version))""",
    f"""CREATE TABLE IF NOT EXISTS cg_artifact_state (
        artifact_id TEXT PRIMARY KEY REFERENCES cg_artifacts(artifact_id), workspace_id TEXT NOT NULL, status TEXT NOT NULL, retain_until {TS}, deletion_requested_at {TS},
        deletion_requested_by TEXT, deleted_at {TS}, updated_at {TS} NOT NULL)""",
    f"""CREATE TABLE IF NOT EXISTS cg_artifact_links (
        link_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, artifact_id TEXT NOT NULL REFERENCES cg_artifacts(artifact_id), entity_kind TEXT NOT NULL, entity_id TEXT NOT NULL,
        linked_by TEXT NOT NULL, created_at {TS} NOT NULL, UNIQUE (artifact_id, entity_kind, entity_id))""",
    f"""CREATE TABLE IF NOT EXISTS cg_legal_holds (
        hold_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, artifact_id TEXT, campaign_id TEXT, reason TEXT NOT NULL, placed_by TEXT NOT NULL, placed_at {TS} NOT NULL,
        released_by TEXT, released_at {TS})""",
    f"""CREATE TABLE IF NOT EXISTS cg_custody (
        workspace_id TEXT NOT NULL, seq INTEGER NOT NULL, event_id TEXT NOT NULL, artifact_id TEXT, version INTEGER, action TEXT NOT NULL, actor TEXT NOT NULL,
        occurred_at {TS} NOT NULL, correlation_id TEXT NOT NULL, sha256 TEXT, detail TEXT NOT NULL, prev_hash TEXT, entry_hash TEXT NOT NULL, PRIMARY KEY (workspace_id, seq))""",
    f"""CREATE TABLE IF NOT EXISTS cg_manifests (
        manifest_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, campaign_id TEXT, body TEXT NOT NULL, body_sha256 TEXT NOT NULL, signature TEXT NOT NULL, key_id TEXT NOT NULL,
        created_by TEXT NOT NULL, created_at {TS} NOT NULL)""",
    f"""CREATE TABLE IF NOT EXISTS cg_integrity_runs (
        run_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, status TEXT NOT NULL, checked INTEGER NOT NULL, failed INTEGER NOT NULL, detail TEXT, started_at {TS} NOT NULL,
        finished_at {TS}, created_by TEXT NOT NULL)""",
    f"""CREATE TABLE IF NOT EXISTS cg_idp_policy (
        policy_id TEXT PRIMARY KEY, require_mfa INTEGER NOT NULL DEFAULT 0, mfa_amr TEXT NOT NULL, mfa_acr TEXT NOT NULL, groups_claim TEXT NOT NULL,
        allow_admin_mapping INTEGER NOT NULL DEFAULT 0, updated_by TEXT NOT NULL, updated_at {TS} NOT NULL)""",
    f"""CREATE TABLE IF NOT EXISTS cg_idp_group_map (
        map_id TEXT PRIMARY KEY, idp_group TEXT NOT NULL UNIQUE, platform_role TEXT NOT NULL, workspace_id TEXT, workspace_role TEXT, updated_by TEXT NOT NULL, updated_at {TS} NOT NULL)""",
    f"""CREATE TABLE IF NOT EXISTS cg_user_revocations (
        user_id TEXT PRIMARY KEY, revoked_at {TS} NOT NULL, revoked_by TEXT NOT NULL, reason TEXT)""",
    f"""CREATE TABLE IF NOT EXISTS cg_agents (
        agent_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, name TEXT NOT NULL, status TEXT NOT NULL, hostname TEXT, platform TEXT, version TEXT, created_by TEXT NOT NULL,
        created_at {TS} NOT NULL, enrolled_at {TS}, revoked_at {TS}, revoked_by TEXT, revoke_reason TEXT, last_seen {TS}, health TEXT, UNIQUE (workspace_id, name))""",
    f"""CREATE TABLE IF NOT EXISTS cg_agent_tokens (
        token_hash TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, agent_id TEXT NOT NULL REFERENCES cg_agents(agent_id), created_by TEXT NOT NULL, expires_at {TS} NOT NULL,
        used_at {TS})""",
    f"""CREATE TABLE IF NOT EXISTS cg_agent_certs (
        serial TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, agent_id TEXT NOT NULL REFERENCES cg_agents(agent_id), fingerprint TEXT NOT NULL, not_before {TS} NOT NULL,
        not_after {TS} NOT NULL, pem TEXT NOT NULL, status TEXT NOT NULL, revoked_at {TS}, revoke_reason TEXT, issued_by TEXT NOT NULL)""",
    f"""CREATE TABLE IF NOT EXISTS cg_agent_sessions (
        session_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, agent_id TEXT NOT NULL REFERENCES cg_agents(agent_id), started_at {TS} NOT NULL, last_seen {TS} NOT NULL,
        remote_addr TEXT, agent_version TEXT, ended_at {TS}, end_reason TEXT)""",
    f"""CREATE TABLE IF NOT EXISTS cg_agent_events (
        event_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, agent_id TEXT NOT NULL, action TEXT NOT NULL, actor TEXT NOT NULL, detail TEXT, occurred_at {TS} NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_cg_campaigns_ws ON cg_campaigns(workspace_id, status)",
    "CREATE INDEX IF NOT EXISTS ix_cg_custody_art ON cg_custody(workspace_id, artifact_id)",
    "CREATE INDEX IF NOT EXISTS ix_cg_art_ws ON cg_artifacts(workspace_id, campaign_id)",
    "CREATE INDEX IF NOT EXISTS ix_cg_ver_sha ON cg_artifact_versions(workspace_id, sha256)",
    "CREATE INDEX IF NOT EXISTS ix_cg_links_ent ON cg_artifact_links(workspace_id, entity_kind, entity_id)",
    "CREATE INDEX IF NOT EXISTS ix_cg_agents_ws ON cg_agents(workspace_id, status)",
] + REPORTS_DDL


def trigger_ddl(postgres: bool) -> List[str]:
    """Statements that make the APPEND_ONLY tables reject UPDATE/DELETE."""
    out: List[str] = []
    if postgres:
        out.append("CREATE OR REPLACE FUNCTION cg_block_mutation() RETURNS trigger AS $$ BEGIN RAISE EXCEPTION 'cg: % on % is not allowed (append-only)', TG_OP, TG_TABLE_NAME; END; $$ LANGUAGE plpgsql")
        for t in APPEND_ONLY:
            out.append(f"DROP TRIGGER IF EXISTS {t}_ro ON {t}")
            out.append(f"CREATE TRIGGER {t}_ro BEFORE UPDATE OR DELETE ON {t} FOR EACH ROW EXECUTE FUNCTION cg_block_mutation()")
    else:
        for t in APPEND_ONLY:
            for op in ("UPDATE", "DELETE"):
                out.append(f"CREATE TRIGGER IF NOT EXISTS {t}_no_{op.lower()} BEFORE {op} ON {t} BEGIN SELECT RAISE(ABORT, 'cg: {t} is append-only'); END")
    return out


def drop_trigger_ddl(postgres: bool) -> List[str]:
    return ["DROP FUNCTION IF EXISTS cg_block_mutation() CASCADE"] if postgres else []
