"""Phase 2 identity tables (migration 031). Additive; canonical principals/edges still live in the Phase 1 `ic_*` tables, these hold what
Phase 1 has no place for: policy documents, per-edge conditions/evidence, collector jobs, versioned graph snapshots and analysis results.
Rules: every row carries workspace_id; keys are workspace-scoped; no secrets are ever stored (connectors keep only a credential REFERENCE)."""
from __future__ import annotations

from typing import List

TS = "DOUBLE PRECISION"
TABLES: List[str] = ["id_connectors", "id_jobs", "id_nodes", "id_edges", "id_policies", "id_attachments", "id_snapshots", "id_paths",
                     "id_findings", "id_evaluations", "id_blast", "id_simulations", "id_tasks"]

DDL: List[str] = [
    f"""CREATE TABLE IF NOT EXISTS id_connectors (
        connector_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, provider TEXT NOT NULL, name TEXT NOT NULL, mode TEXT NOT NULL,
        scope TEXT, config TEXT, credential_ref TEXT, status TEXT NOT NULL DEFAULT 'configured', created_by TEXT NOT NULL, created_at {TS} NOT NULL,
        last_validated {TS}, last_success {TS}, last_error TEXT, UNIQUE (workspace_id, name))""",
    f"""CREATE TABLE IF NOT EXISTS id_jobs (
        job_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, connector_id TEXT NOT NULL REFERENCES id_connectors(connector_id), status TEXT NOT NULL,
        started_at {TS} NOT NULL, completed_at {TS}, progress TEXT, counts TEXT, warnings TEXT, caveats TEXT, error TEXT, created_by TEXT NOT NULL,
        idempotency_key TEXT, payload_hash TEXT, UNIQUE (workspace_id, connector_id, idempotency_key))""",
    f"""CREATE TABLE IF NOT EXISTS id_nodes (
        workspace_id TEXT NOT NULL, node_key TEXT NOT NULL, provider TEXT NOT NULL, scope TEXT NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL,
        asset_id TEXT, attrs TEXT, evidence TEXT, job_id TEXT NOT NULL, collected_at {TS} NOT NULL, PRIMARY KEY (workspace_id, node_key))""",
    f"""CREATE TABLE IF NOT EXISTS id_edges (
        workspace_id TEXT NOT NULL, edge_type TEXT NOT NULL, src TEXT NOT NULL, dst TEXT NOT NULL, provider TEXT NOT NULL, scope TEXT NOT NULL, status TEXT NOT NULL,
        method TEXT NOT NULL, conditions TEXT, detail TEXT, evidence TEXT, rel_id TEXT, job_id TEXT NOT NULL, collected_at {TS} NOT NULL,
        PRIMARY KEY (workspace_id, edge_type, src, dst))""",
    f"""CREATE TABLE IF NOT EXISTS id_policies (
        workspace_id TEXT NOT NULL, policy_key TEXT NOT NULL, provider TEXT NOT NULL, scope TEXT NOT NULL, name TEXT NOT NULL, kind TEXT NOT NULL,
        document TEXT NOT NULL, digest TEXT NOT NULL, evidence TEXT, job_id TEXT NOT NULL, collected_at {TS} NOT NULL, PRIMARY KEY (workspace_id, policy_key))""",
    f"""CREATE TABLE IF NOT EXISTS id_attachments (
        workspace_id TEXT NOT NULL, principal_key TEXT NOT NULL, policy_key TEXT NOT NULL, role TEXT NOT NULL, scope_ns TEXT NOT NULL DEFAULT '',
        provider TEXT NOT NULL, scope TEXT NOT NULL, evidence TEXT, job_id TEXT NOT NULL, condition TEXT, PRIMARY KEY (workspace_id, principal_key, policy_key, role, scope_ns))""",
    f"""CREATE TABLE IF NOT EXISTS id_snapshots (
        snapshot_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, label TEXT, digest TEXT NOT NULL, counts TEXT, data TEXT NOT NULL, created_by TEXT NOT NULL,
        created_at {TS} NOT NULL, UNIQUE (workspace_id, digest))""",
    f"""CREATE TABLE IF NOT EXISTS id_paths (
        workspace_id TEXT NOT NULL, snapshot_id TEXT NOT NULL REFERENCES id_snapshots(snapshot_id), path_id TEXT NOT NULL, start_key TEXT NOT NULL, target_key TEXT NOT NULL,
        capability TEXT NOT NULL, severity TEXT NOT NULL, classification TEXT NOT NULL, hops INTEGER NOT NULL, confidence DOUBLE PRECISION NOT NULL,
        data TEXT NOT NULL, created_by TEXT NOT NULL, created_at {TS} NOT NULL, PRIMARY KEY (workspace_id, snapshot_id, path_id))""",
    f"""CREATE TABLE IF NOT EXISTS id_findings (
        workspace_id TEXT NOT NULL, finding_key TEXT NOT NULL, snapshot_id TEXT NOT NULL, rule_id TEXT NOT NULL, severity TEXT NOT NULL, principal_key TEXT NOT NULL,
        data TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open', first_seen {TS} NOT NULL, last_seen {TS} NOT NULL, PRIMARY KEY (workspace_id, finding_key))""",
    f"""CREATE TABLE IF NOT EXISTS id_evaluations (
        evaluation_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, principal_key TEXT NOT NULL, action TEXT NOT NULL, resource TEXT NOT NULL, result TEXT NOT NULL,
        data TEXT NOT NULL, created_by TEXT NOT NULL, created_at {TS} NOT NULL)""",
    f"""CREATE TABLE IF NOT EXISTS id_blast (
        blast_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, snapshot_id TEXT NOT NULL REFERENCES id_snapshots(snapshot_id), start_key TEXT NOT NULL, data TEXT NOT NULL,
        created_by TEXT NOT NULL, created_at {TS} NOT NULL)""",
    f"""CREATE TABLE IF NOT EXISTS id_simulations (
        sim_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, snapshot_id TEXT NOT NULL REFERENCES id_snapshots(snapshot_id), changes TEXT NOT NULL, result TEXT NOT NULL,
        created_by TEXT NOT NULL, created_at {TS} NOT NULL)""",
    f"""CREATE TABLE IF NOT EXISTS id_tasks (
        task_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, kind TEXT NOT NULL, status TEXT NOT NULL, params TEXT, progress TEXT, result TEXT, error TEXT,
        attempts INTEGER NOT NULL DEFAULT 0, max_attempts INTEGER NOT NULL DEFAULT 3, cancel_requested INTEGER NOT NULL DEFAULT 0, idempotency_key TEXT,
        created_by TEXT NOT NULL, created_at {TS} NOT NULL, started_at {TS}, completed_at {TS}, UNIQUE (workspace_id, kind, idempotency_key))""",
    "CREATE INDEX IF NOT EXISTS ix_id_tasks_ws ON id_tasks(workspace_id, status, created_at)",
    "CREATE INDEX IF NOT EXISTS ix_id_nodes_ws_kind ON id_nodes(workspace_id, provider, kind)",
    "CREATE INDEX IF NOT EXISTS ix_id_edges_src ON id_edges(workspace_id, src)",
    "CREATE INDEX IF NOT EXISTS ix_id_edges_dst ON id_edges(workspace_id, dst)",
    "CREATE INDEX IF NOT EXISTS ix_id_jobs_conn ON id_jobs(workspace_id, connector_id, started_at)",
    "CREATE INDEX IF NOT EXISTS ix_id_paths_ws ON id_paths(workspace_id, snapshot_id, severity)",
    "CREATE INDEX IF NOT EXISTS ix_id_findings_ws ON id_findings(workspace_id, severity)",
]
