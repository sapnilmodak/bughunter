"""Runs the Intelligence Core against a REAL PostgreSQL. Skipped unless INTELLIGENCE_TEST_PG_URL points at a disposable database
(the test creates ic_* tables and rows in it; never point it at a database you care about):

    docker run -d --name icpg -e POSTGRES_PASSWORD=pw -e POSTGRES_DB=ic -p 55432:5432 postgres:16-alpine
    INTELLIGENCE_TEST_PG_URL=postgresql://postgres:pw@localhost:55432/ic pytest tests/intelligence/test_postgres.py
"""
import os
import time

import pytest
import pytest_asyncio

URL = os.getenv("INTELLIGENCE_TEST_PG_URL")
if not URL:
    pytest.skip("set INTELLIGENCE_TEST_PG_URL to a disposable PostgreSQL to run", allow_module_level=True)

from siorf.intelligence.records import AssetIn, EvidenceIn, FindingIn, RelationshipIn, asset_ref  # noqa: E402
from siorf.intelligence.service import IntelligenceService  # noqa: E402
from siorf.storage.postgres import PostgreSQLDatabase  # noqa: E402
from tests.intelligence.helpers import AuditSink, FakeAdapter, rec  # noqa: E402

pytestmark = pytest.mark.asyncio
WS = f"pg-{int(time.time())}"


@pytest_asyncio.fixture
async def svc():
    db = PostgreSQLDatabase(URL, min_pool_size=1, max_pool_size=3)
    await db.connect()
    await db.execute("INSERT INTO workspaces (workspace_id, name, description, created_by, created_at) VALUES (?,?,?,?,?) ON CONFLICT DO NOTHING", (WS, WS, "", "test", time.time()))
    s = IntelligenceService(db, AuditSink())
    await s.ensure_schema()
    yield s
    await db.close()


def asset(t, k):
    return AssetIn(t, k, k, 200.0, identifiers=[(t, k)])


async def own_workspace(svc, name):
    """A workspace of its own, so these tests do not change the counts asserted by the shared-workspace workflow test below."""
    ws = f"{WS}-{name}"
    await svc.db.execute("INSERT INTO workspaces (workspace_id, name, description, created_by, created_at) VALUES (?,?,?,?,?) ON CONFLICT DO NOTHING", (ws, ws, "", "test", time.time()))
    return ws


async def test_graph_neighbors_depth_one_on_postgres(svc):
    """Postgres rejects an un-aliased subquery in FROM ('subquery in FROM must have an alias'); SQLite accepts it, so only a real PG run catches this."""
    ws = await own_workspace(svc, "graph")
    ra = RelationshipIn("RESOLVES_TO", asset_ref("hostname", "n1.example.com"), asset_ref("ip_address", "10.9.9.9"), "observed", 200.0)
    b = await svc.ingest(FakeAdapter([rec("pg-n1", assets=[asset("hostname", "n1.example.com"), asset("ip_address", "10.9.9.9")], relationships=[ra])]), ws, "alice", {})
    assert b["status"] == "completed", b
    ids = {(n["type"], n["label"]): n["id"] for n in await svc.search_nodes(ws, "n1.example.com")}
    g = await svc.neighbors(ws, "asset", ids[("hostname", "n1.example.com")], depth=1)
    assert any(e["rel_type"] == "RESOLVES_TO" for e in g["edges"])


async def test_platform_audit_targets_and_ingestion_guide_on_postgres(svc, tmp_path):
    """Multi-target audit runs (new pa_runs columns added to an existing table, scoped triage JOIN) and the Platform Intelligence adapter on a real PG."""
    from siorf.intelligence.adapters import ADAPTERS
    from siorf.platform_audit.service import PlatformAuditService
    project = tmp_path / "proj"
    (project / "api").mkdir(parents=True)
    (project / "api" / "main.py").write_text('from fastapi import FastAPI\napp = FastAPI()\n@app.post("/items")\ndef create(): ...\n')
    (project / "Dockerfile").write_text("FROM python:3.12\nCOPY . .\n")
    await svc.db.execute("DROP TABLE IF EXISTS pa_reports, pa_events, pa_evidence, pa_findings, pa_relationships, pa_db_tables, pa_apis, pa_items, pa_stages, pa_runs")
    # simulate a database created BEFORE multi-target support: pa_runs without the target columns
    await svc.db.execute("CREATE TABLE pa_runs (run_id TEXT PRIMARY KEY, status TEXT NOT NULL, scope_root TEXT NOT NULL, workspace_id TEXT, created_by TEXT, "
                         "created_at DOUBLE PRECISION NOT NULL, updated_at DOUBLE PRECISION NOT NULL, started_at DOUBLE PRECISION, completed_at DOUBLE PRECISION, "
                         "cancel_requested INTEGER NOT NULL DEFAULT 0, summary TEXT, error TEXT)")
    audit = PlatformAuditService(svc.db, project)
    first = await audit.create_run("u1")                                   # ensure_schema adds the missing columns, then inserts
    cols = {r["column_name"] for r in await svc.db.fetchall("SELECT column_name FROM information_schema.columns WHERE table_name=?", ("pa_runs",))}
    assert {"target_type", "target_ref", "target_branch", "scope_key"} <= cols and first["target_type"] == "self"
    await audit.start_run(first["run_id"], "u1")
    await audit.wait(first["run_id"])
    done = await audit.get_run(first["run_id"])
    assert done["status"] == "completed", done
    items = (await audit.list_findings(first["run_id"], None, None, None, None, 50, 0, "severity_rank", False))["items"]
    root = next(i for i in items if i["fingerprint"].startswith("deploy:root:"))
    await audit.update_finding(root["finding_id"], "false_positive", "reviewed", "u1")
    second = await audit.create_run("u1")
    await audit.start_run(second["run_id"], "u1")
    await audit.wait(second["run_id"])
    again = (await audit.list_findings(second["run_id"], None, None, None, None, 50, 0, "severity_rank", False))["items"]
    assert next(i for i in again if i["fingerprint"].startswith("deploy:root:"))["status"] == "false_positive"      # scoped-inheritance JOIN works on PG
    ws = await own_workspace(svc, "pa")
    await svc.db.execute("UPDATE pa_runs SET workspace_id=?", (ws,))      # only the workspace's runs are read
    await svc.db.execute("DELETE FROM ic_source_assignments WHERE source_table=?", ("pa_runs",))      # unscoped source: owned by exactly one workspace
    ready = {i["adapter_id"]: i for i in (await svc.ingestion_readiness(ws, ADAPTERS))["items"]}
    assert ready["platform-audit"]["state"] == "ready" and ready["platform-audit"]["source_rows_available"] == 2
    b = await svc.ingest(ADAPTERS["platform-audit"], ws, "alice", {"assign_unscoped": True})
    assert b["status"] == "completed" and b["counts"]["records_ok"] == 2 and b["counts"]["findings_created"] >= 2, b
    ready = {i["adapter_id"]: i for i in (await svc.ingestion_readiness(ws, ADAPTERS))["items"]}
    assert ready["platform-audit"]["state"] == "synced" and ready["platform-audit"]["records_ingested"] == 2


async def test_full_workflow_on_postgres(svc):
    fa = FindingIn(asset_ref("url", "https://a.example.com/"), "vuln", "SQLi", "high", "high", "confirmed", f"fp-{WS}-1", "dast", 200.0, "d", [("CVE", "CVE-2024-1111")], evidence=[EvidenceIn("note", {"k": "v"})])
    fb = FindingIn(asset_ref("url", "https://b.example.com/"), "vuln", "SQLi", "high", "high", "unverified", f"fp-{WS}-2", "sast", 200.0, "d", [("CVE", "CVE-2024-1111")])
    rel = RelationshipIn("RESOLVES_TO", asset_ref("hostname", "a.example.com"), asset_ref("ip_address", "10.1.1.1"), "observed", 200.0)
    recs = [rec("1", assets=[asset("url", "https://a.example.com/"), asset("hostname", "a.example.com"), asset("ip_address", "10.1.1.1"), asset("subdomain", "a.example.com")], findings=[fa], relationships=[rel]),
            rec("2", assets=[asset("url", "https://b.example.com/")], findings=[fb])]
    b = await svc.ingest(FakeAdapter(recs), WS, "alice", {})
    assert b["status"] == "completed", b
    again = await svc.ingest(FakeAdapter(recs), WS, "alice", {})
    assert again["counts"]["findings_created"] == 0 and again["counts"]["assets_created"] == 0               # idempotent on PG too

    assert (await svc.list_assets(WS))["total"] == 4 + 1
    assert (await svc.overview(WS))["findings_total"] == 2
    ids = {(n["type"], n["label"]): n["id"] for n in await svc.search_nodes(WS, "a.example.com")}
    g = await svc.neighbors(WS, "asset", ids[("hostname", "a.example.com")], depth=2)                                     # the UNION ALL / subquery-alias query
    assert any(e["rel_type"] == "RESOLVES_TO" for e in g["edges"])
    assert (await svc.graph_query(WS, rel_types=["RESOLVES_TO"]))["edges"]

    await svc.run_correlation(WS)
    assert (await svc.list_correlations(WS, rule_id="shared-cve"))["total"] == 1
    assert (await svc.suggest_merges(WS))["created"] == 1
    m = (await svc.list_merges(WS))["items"][0]
    await svc.decide_merge(WS, m["merge_id"], "approve", "alice", "same host")
    assert (await svc.list_assets(WS))["total"] == 4                                                           # NOT IN (subquery) exclusion works on PG
    await svc.decide_merge(WS, m["merge_id"], "reverse", "alice", "undo")

    out = await svc.recalculate_workspace(WS)
    assert out["findings_scored"] == 2
    f = (await svc.list_findings(WS))["items"][0]
    await svc.transition_finding(WS, f["finding_id"], "triaged", "alice", None, None)
    h = (await svc.get_finding(WS, f["finding_id"]))["history"]
    assert [x["to_status"] for x in h] == ["new", "triaged"]                                                   # history order is stable on PG

    ev = (await svc.list_evidence(WS))["items"][0]
    assert (await svc.verify_evidence(WS, ev["evidence_id"]))["integrity_status"] == "verified"
    assert (await svc.sync_dq_issues(WS))["detected"] >= 0
    ops = await svc.operations(WS)
    assert ops["backend"] == "PostgreSQLDatabase"
    other = f"{WS}-other"
    assert (await svc.list_assets(other))["total"] == 0 and (await svc.list_risks(other))["total"] == 0       # tenant isolation on PG
