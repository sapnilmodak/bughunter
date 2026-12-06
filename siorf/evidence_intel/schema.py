"""Phase 4E tables (ei_*). Append-only ones are protected by DB triggers (SQLite and PostgreSQL) in addition to the application hash chains.

Mutable by design (state machines): ei_keys (status), ei_exports (job status), ei_retention_policies, ei_replays (cursor). Everything that is evidence of something
(checkpoints, manifests, verifications, graph links, snapshots, reconciliation log) is append-only."""
from __future__ import annotations

from typing import List

TS = "DOUBLE PRECISION"

APPEND_ONLY = ("ei_checkpoints", "ei_manifests", "ei_verifications", "ei_graph_links", "ei_snapshots", "ei_reconcile_log")
TABLE_NAMES = ("ei_keys", "ei_checkpoints", "ei_manifests", "ei_verifications", "ei_graph_links", "ei_snapshots", "ei_replays", "ei_exports", "ei_retention_policies", "ei_reconcile_log")

TABLES: List[str] = [
    f"""CREATE TABLE IF NOT EXISTS ei_keys (
        key_id TEXT PRIMARY KEY, public_pem TEXT NOT NULL, status TEXT NOT NULL, added_at {TS} NOT NULL, retired_at {TS}, note TEXT)""",
    f"""CREATE TABLE IF NOT EXISTS ei_checkpoints (
        checkpoint_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, checkpoint_seq INTEGER NOT NULL, body TEXT NOT NULL, body_sha256 TEXT NOT NULL, signature TEXT NOT NULL,
        key_id TEXT NOT NULL, prev_checkpoint_sha256 TEXT, anchor_status TEXT NOT NULL, anchor_ref TEXT, anchor_detail TEXT, created_by TEXT NOT NULL, created_at {TS} NOT NULL,
        UNIQUE (workspace_id, checkpoint_seq))""",
    f"""CREATE TABLE IF NOT EXISTS ei_manifests (
        manifest_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, artifact_id TEXT NOT NULL, version INTEGER NOT NULL, body TEXT NOT NULL, body_sha256 TEXT NOT NULL,
        signature TEXT NOT NULL, key_id TEXT NOT NULL, at_ingestion INTEGER NOT NULL, created_by TEXT NOT NULL, created_at {TS} NOT NULL, UNIQUE (artifact_id, version))""",
    f"""CREATE TABLE IF NOT EXISTS ei_verifications (
        verification_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, artifact_id TEXT NOT NULL, status TEXT NOT NULL, checks TEXT NOT NULL, verified_by TEXT NOT NULL,
        correlation_id TEXT NOT NULL, created_at {TS} NOT NULL)""",
    f"""CREATE TABLE IF NOT EXISTS ei_graph_links (
        link_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, analysis_id TEXT NOT NULL, path_id TEXT NOT NULL, element_kind TEXT NOT NULL, element_id TEXT NOT NULL,
        step_index INTEGER, result_id TEXT, artifact_id TEXT, finding_id TEXT, asset_id TEXT, state TEXT NOT NULL, confidence TEXT, methodology TEXT, module_ref TEXT,
        observed_at {TS}, note TEXT, linked_by TEXT NOT NULL, created_at {TS} NOT NULL)""",
    f"""CREATE TABLE IF NOT EXISTS ei_snapshots (
        snapshot_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, campaign_id TEXT NOT NULL, schema_version INTEGER NOT NULL, position INTEGER NOT NULL, cursors TEXT NOT NULL,
        state TEXT NOT NULL, digest TEXT NOT NULL, created_by TEXT NOT NULL, created_at {TS} NOT NULL, UNIQUE (workspace_id, campaign_id, position))""",
    f"""CREATE TABLE IF NOT EXISTS ei_replays (
        replay_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, campaign_id TEXT NOT NULL, created_by TEXT NOT NULL, created_at {TS} NOT NULL, filters TEXT, position INTEGER NOT NULL DEFAULT 0,
        integrity TEXT, total_events INTEGER NOT NULL DEFAULT 0, row_version INTEGER NOT NULL DEFAULT 1)""",
    f"""CREATE TABLE IF NOT EXISTS ei_exports (
        export_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, campaign_id TEXT, artifact_ids TEXT, include_content INTEGER NOT NULL DEFAULT 1, status TEXT NOT NULL, requested_by TEXT NOT NULL,
        file_path TEXT, file_sha256 TEXT, size_bytes INTEGER, manifest_id TEXT, error TEXT, attempts INTEGER NOT NULL DEFAULT 0, verification TEXT, created_at {TS} NOT NULL, started_at {TS},
        completed_at {TS}, expires_at {TS} NOT NULL, row_version INTEGER NOT NULL DEFAULT 1, claim_token TEXT)""",
    f"""CREATE TABLE IF NOT EXISTS ei_retention_policies (
        policy_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, name TEXT NOT NULL, retain_days INTEGER NOT NULL, description TEXT, created_by TEXT NOT NULL, created_at {TS} NOT NULL,
        UNIQUE (workspace_id, name))""",
    f"""CREATE TABLE IF NOT EXISTS ei_reconcile_log (
        log_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, kind TEXT NOT NULL, artifact_id TEXT, outcome TEXT NOT NULL, detail TEXT, correlation_id TEXT, created_at {TS} NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_ei_cp_ws ON ei_checkpoints(workspace_id, checkpoint_seq)",
    "CREATE INDEX IF NOT EXISTS ix_ei_man_art ON ei_manifests(workspace_id, artifact_id)",
    "CREATE INDEX IF NOT EXISTS ix_ei_ver_art ON ei_verifications(workspace_id, artifact_id, created_at)",
    "CREATE INDEX IF NOT EXISTS ix_ei_gl_path ON ei_graph_links(workspace_id, analysis_id, path_id)",
    "CREATE INDEX IF NOT EXISTS ix_ei_gl_el ON ei_graph_links(workspace_id, element_kind, element_id)",
    "CREATE INDEX IF NOT EXISTS ix_ei_exp_ws ON ei_exports(workspace_id, status, created_at)",
]


def trigger_ddl(postgres: bool) -> List[str]:
    out: List[str] = []
    if postgres:
        out.append("CREATE OR REPLACE FUNCTION ei_block_mutation() RETURNS trigger AS $$ BEGIN RAISE EXCEPTION 'ei: % on % is not allowed (append-only)', TG_OP, TG_TABLE_NAME; END; $$ LANGUAGE plpgsql")
        for t in APPEND_ONLY:
            out.append(f"DROP TRIGGER IF EXISTS {t}_ro ON {t}")
            out.append(f"CREATE TRIGGER {t}_ro BEFORE UPDATE OR DELETE ON {t} FOR EACH ROW EXECUTE FUNCTION ei_block_mutation()")
    else:
        for t in APPEND_ONLY:
            for op in ("UPDATE", "DELETE"):
                out.append(f"CREATE TRIGGER IF NOT EXISTS {t}_no_{op.lower()} BEFORE {op} ON {t} BEGIN SELECT RAISE(ABORT, 'ei: {t} is append-only'); END")
    return out


def drop_trigger_ddl(postgres: bool) -> List[str]:
    return ["DROP FUNCTION IF EXISTS ei_block_mutation() CASCADE"] if postgres else []
