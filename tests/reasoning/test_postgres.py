"""Phase 3 service against a REAL PostgreSQL (skipped unless INTELLIGENCE_TEST_PG_URL points at a disposable database)."""
import os
import time

import pytest
import pytest_asyncio

URL = os.getenv("INTELLIGENCE_TEST_PG_URL")
if not URL:
    pytest.skip("set INTELLIGENCE_TEST_PG_URL to a disposable PostgreSQL to run", allow_module_level=True)

from siorf.reasoning.service import ReasoningService  # noqa: E402
from siorf.storage.postgres import PostgreSQLDatabase  # noqa: E402
from tests.intelligence.helpers import AuditSink  # noqa: E402
from tests.reasoning.conftest import seed  # noqa: E402

pytestmark = pytest.mark.asyncio
WS = f"rspg-{int(time.time())}"


@pytest_asyncio.fixture
async def svc():
    db = PostgreSQLDatabase(URL, min_pool_size=1, max_pool_size=3)
    await db.connect()
    await db.execute("INSERT INTO workspaces (workspace_id, name, description, created_by, created_at) VALUES (?,?,?,?,?) ON CONFLICT DO NOTHING", (WS, WS, "", "test", time.time()))
    s = ReasoningService(db, audit=AuditSink())
    await s.ensure_schema()
    yield s
    await db.close()


async def test_reasoning_workflow_on_postgres(svc):
    ids = await seed(svc, svc.db, WS)
    r = await svc.analyze_attack_paths(WS, {"type": "external"}, None, None, "alice")
    assert r["paths"] >= 1
    assert (await svc.reproduce(WS, r["analysis_id"], "alice"))["identical"]
    plan = await svc.remediation_plan(WS, r["analysis_id"], "alice")
    assert plan["actions"] and all(a["verified_effective"] for a in plan["actions"])
    again = await svc.analyze_attack_paths(WS, {"type": "external"}, None, None, "alice")
    assert again["graph_id"] == r["graph_id"]
    other = f"{WS}-other"
    assert await svc.list_analyses(other) == []
    t = await svc.submit_task(WS, "reason_analyze", {"entry": {"type": "external"}}, "alice")
    await svc.wait_idle(60)
    assert (await svc.get_task(WS, t["task_id"]))["status"] == "completed"
    assert ids["finding"]
