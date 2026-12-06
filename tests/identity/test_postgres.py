"""Phase 2 service against a REAL PostgreSQL (skipped unless INTELLIGENCE_TEST_PG_URL points at a disposable database; see tests/intelligence/test_postgres.py)."""
import os
import time

import pytest
import pytest_asyncio

URL = os.getenv("INTELLIGENCE_TEST_PG_URL")
if not URL:
    pytest.skip("set INTELLIGENCE_TEST_PG_URL to a disposable PostgreSQL to run", allow_module_level=True)

from siorf.identity.service import IdentityService  # noqa: E402
from siorf.storage.postgres import PostgreSQLDatabase  # noqa: E402
from tests.identity.fixtures import LINUX, arn, aws_doc, k8s_doc  # noqa: E402
from tests.intelligence.helpers import AuditSink  # noqa: E402

pytestmark = pytest.mark.asyncio
WS = f"idpg-{int(time.time())}"


@pytest_asyncio.fixture
async def svc():
    db = PostgreSQLDatabase(URL, min_pool_size=1, max_pool_size=3)
    await db.connect()
    await db.execute("INSERT INTO workspaces (workspace_id, name, description, created_by, created_at) VALUES (?,?,?,?,?) ON CONFLICT DO NOTHING", (WS, WS, "", "test", time.time()))
    s = IdentityService(db, audit=AuditSink())
    await s.ensure_schema()
    yield s
    await db.close()


async def test_identity_workflow_on_postgres(svc):
    for prov, name, payload, cfg in (("aws", "a", aws_doc(), {}), ("kubernetes", "k", k8s_doc(), {"cluster": "prod"}), ("linux", "l", LINUX, {})):
        c = await svc.create_connector(WS, prov, name, "import", None, cfg, None, "alice")
        j = await svc.collect(WS, c["connector_id"], payload, "alice")
        assert j["status"] == "completed", j
    r = await svc.analyze(WS, None, None, "alice")
    assert r["paths"] > 0 and r["privilege_findings"] > 0
    again = await svc.analyze(WS, None, None, "alice")
    assert again["snapshot_id"] == r["snapshot_id"]                                      # snapshot digest reuse works on PG
    ev = await svc.evaluate(WS, arn("user", "eve"), "iam:DeleteUser", "*", {}, "alice")
    assert ev["result"] == "DENIED"
    sim = await svc.simulate(WS, None, [{"op": "remove_membership", "member": arn("user", "alice"), "group": arn("group", "Developers")}], "alice")
    assert sim["eliminated"]
    assert (await svc.principals(WS, privileged=True))["total"] >= 3
    ov = await svc.overview(WS)
    assert ov["analysed"] and ov["attack_paths"] == r["paths"]
    other = f"{WS}-other"
    assert (await svc.principals(other))["total"] == 0 and (await svc.list_paths(other))["total"] == 0
