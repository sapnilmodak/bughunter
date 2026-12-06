"""Phase 3 reasoning tables (migration 033). Additive. Every row carries workspace_id. Analyses reference an immutable, content-addressed graph snapshot
(rs_graphs) and the digest of the rule set they used, so any analysis can be reproduced later. Path history is append-only."""
from __future__ import annotations

from typing import List

TS = "DOUBLE PRECISION"
TABLES: List[str] = ["rs_rules", "rs_graphs", "rs_analyses", "rs_paths", "rs_path_history", "rs_simulations", "rs_plans", "rs_tool_calls", "rs_ai_runs"]

DDL: List[str] = [
    f"""CREATE TABLE IF NOT EXISTS rs_rules (
        workspace_id TEXT NOT NULL, rule_id TEXT NOT NULL, version INTEGER NOT NULL, status TEXT NOT NULL, author_type TEXT NOT NULL, proposer TEXT NOT NULL,
        definition TEXT NOT NULL, digest TEXT NOT NULL, reviewer TEXT, review_comment TEXT, reviewed_at {TS}, created_at {TS} NOT NULL, PRIMARY KEY (workspace_id, rule_id, version))""",
    f"""CREATE TABLE IF NOT EXISTS rs_graphs (
        graph_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, digest TEXT NOT NULL, counts TEXT, truncated TEXT, data TEXT NOT NULL, created_by TEXT NOT NULL,
        created_at {TS} NOT NULL, UNIQUE (workspace_id, digest))""",
    f"""CREATE TABLE IF NOT EXISTS rs_analyses (
        analysis_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, graph_id TEXT NOT NULL REFERENCES rs_graphs(graph_id), entry TEXT NOT NULL, goals TEXT, limits TEXT,
        ruleset_digest TEXT NOT NULL, rule_ids TEXT, engine_version TEXT NOT NULL, summary TEXT, status TEXT NOT NULL, created_by TEXT NOT NULL, created_at {TS} NOT NULL)""",
    f"""CREATE TABLE IF NOT EXISTS rs_paths (
        workspace_id TEXT NOT NULL, analysis_id TEXT NOT NULL REFERENCES rs_analyses(analysis_id), path_id TEXT NOT NULL, status TEXT NOT NULL, level TEXT NOT NULL,
        score INTEGER NOT NULL, goal_kind TEXT NOT NULL, hops INTEGER NOT NULL, data TEXT NOT NULL, review_status TEXT NOT NULL DEFAULT 'new', created_at {TS} NOT NULL,
        PRIMARY KEY (workspace_id, analysis_id, path_id))""",
    f"""CREATE TABLE IF NOT EXISTS rs_path_history (
        history_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, analysis_id TEXT NOT NULL, path_id TEXT NOT NULL, event TEXT NOT NULL, detail TEXT, actor TEXT NOT NULL, created_at {TS} NOT NULL)""",
    f"""CREATE TABLE IF NOT EXISTS rs_simulations (
        sim_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, analysis_id TEXT NOT NULL REFERENCES rs_analyses(analysis_id), changes TEXT NOT NULL, result TEXT NOT NULL,
        created_by TEXT NOT NULL, created_at {TS} NOT NULL)""",
    f"""CREATE TABLE IF NOT EXISTS rs_plans (
        plan_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, analysis_id TEXT NOT NULL REFERENCES rs_analyses(analysis_id), result TEXT NOT NULL, created_by TEXT NOT NULL, created_at {TS} NOT NULL)""",
    f"""CREATE TABLE IF NOT EXISTS rs_tool_calls (
        call_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, run_id TEXT, tool TEXT NOT NULL, args TEXT, outcome TEXT NOT NULL, detail TEXT, actor TEXT NOT NULL, created_at {TS} NOT NULL)""",
    f"""CREATE TABLE IF NOT EXISTS rs_ai_runs (
        run_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, analysis_id TEXT, kind TEXT NOT NULL, status TEXT NOT NULL, model TEXT, prompt_digest TEXT, output TEXT, validation TEXT,
        created_by TEXT NOT NULL, created_at {TS} NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_rs_paths_ws ON rs_paths(workspace_id, analysis_id, score)",
    "CREATE INDEX IF NOT EXISTS ix_rs_analyses_ws ON rs_analyses(workspace_id, created_at)",
    "CREATE INDEX IF NOT EXISTS ix_rs_hist_path ON rs_path_history(workspace_id, analysis_id, path_id)",
]
