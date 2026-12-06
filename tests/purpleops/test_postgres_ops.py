"""Concurrency of the Phase 6 services on a REAL PostgreSQL: duplicate delivery, rate budget, schedule claiming and re-evaluation. Skipped unless INTELLIGENCE_TEST_PG_URL points at a disposable database."""
import asyncio
import os
import time
import uuid

import pytest
import pytest_asyncio

URL = os.getenv("INTELLIGENCE_TEST_PG_URL")
if not URL:
    pytest.skip("set INTELLIGENCE_TEST_PG_URL to a disposable PostgreSQL to run", allow_module_level=True)

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from siorf.campaigns.agents import AgentCA  # noqa: E402
from siorf.campaigns.governance import Actor  # noqa: E402
from siorf.campaigns.service import CampaignService  # noqa: E402
from siorf.campaigns.store import LocalStore, Signer  # noqa: E402
from siorf.purpleops.platform import PurplePlatform  # noqa: E402
from siorf.reasoning.service import ReasoningService  # noqa: E402
from siorf.storage.postgres import PostgreSQLDatabase  # noqa: E402
from tests.intelligence.helpers import AuditSink  # noqa: E402

pytestmark = pytest.mark.asyncio
LEAD, APPR = Actor("px_lead", True, frozenset({"system:admin"})), Actor("px_appr", True, frozenset({"system:admin"}))


@pytest_asyncio.fixture
async def env(tmp_path):
    ws = f"pxops-{uuid.uuid4().hex[:8]}"
    db = PostgreSQLDatabase(URL, min_pool_size=2, max_pool_size=10)
    await db.connect()
    await db.execute("INSERT INTO workspaces (workspace_id, name, description, created_by, created_at) VALUES (?,?,?,?,?) ON CONFLICT DO NOTHING", (ws, ws, "", "test", time.time()))
    for u in ("px_lead", "px_appr"):
        await db.execute("INSERT INTO users (user_id, username, password_hash, role, active, metadata, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING", (u, u, "x", "admin", 1, "{}", 1.0, 1.0))
        await db.execute("INSERT INTO workspace_members (workspace_id, user_id, role, joined_at) VALUES (?,?,?,?) ON CONFLICT DO NOTHING", (ws, u, "analyst", 1.0))
    await ReasoningService(db, audit=AuditSink()).ensure_schema()
    cg = CampaignService(db, store=LocalStore(str(tmp_path / "b")), signer=Signer(Ed25519PrivateKey.generate()), ca=AgentCA.load(str(tmp_path / "ca")), audit=AuditSink())
    p = PurplePlatform(db, campaigns=cg)
    await p.ensure_schema()
    c = await cg.create_campaign(ws, LEAD, "pg purple", ["o"], None, None, time.time() + 86400)
    cid = c["campaign_id"]
    await cg.add_member(ws, LEAD, cid, "px_appr", "approver")
    await cg.change_scope(ws, LEAD, cid, [{"kind": "include", "target_type": "domain", "value": "example.com"}], [], None)
    await cg.propose_roe(ws, LEAD, cid, {"allowed_actions": ["web_scan", "recon", "network_discovery", "scanner_module", "purple_team", "validation", "agent_diagnostics"], "required_approvals": 1})
    req = await cg.request_activation(ws, LEAD, cid)
    await cg.vote(ws, APPR, req["approval_id"], "approve", None)
    await cg.activate(ws, LEAD, cid)
    yield ws, cid, p
    await db.execute("UPDATE px_schedules SET status='paused' WHERE workspace_id=?", (ws,))
    await db.close()


async def test_concurrency(env):
    ws, cid, p = env
    src = await p.telemetry.create_source(ws, LEAD, "s", "generic", rate_per_min=100)
    row = await p.telemetry.source_row(ws, src["source_id"])
    batch = [{"timestamp": time.time(), "category": "authentication", "source_event_id": str(i), "outcome": "failure"} for i in range(10)]
    results = await asyncio.gather(*[p.telemetry.ingest(row, batch) for _ in range(6)], return_exceptions=True)
    assert not [r for r in results if isinstance(r, Exception)], results
    assert (await p.telemetry.search(ws, {}))["total"] == 10, "concurrent redelivery stores each event once"
    over = await asyncio.gather(*[p.telemetry.ingest(row, batch) for _ in range(8)], return_exceptions=True)
    assert sum(isinstance(r, dict) for r in over) == 4, "the per-minute budget holds under concurrency (100 records, 60 already used)"

    definition = {"attack_techniques": ["T1110"], "non_destructive": True, "timeout_s": 60, "method": {"kind": "passive_observation", "instructions": "wait"},
                  "expected": {"events": [{"id": "e", "category": "authentication", "match": {}}]}}
    s = await p.validations.create_scenario(ws, LEAD, "pg", "n", "control_health", "o", definition)
    await p.validations.decide_scenario(ws, APPR, s["scenario_id"], "approve")
    sch = await p.schedules.create(ws, LEAD, "d", cid, s["scenario_id"], "example.com", "daily")
    await p.schedules.approve(ws, APPR, sch["schedule_id"])
    runs = await asyncio.gather(*[p.schedules.run_due() for _ in range(5)])
    mine = [r for batch_ in runs for r in batch_ if r["schedule_id"] == sch["schedule_id"]]
    assert [r["outcome"] for r in mine] == ["started"], mine
    assert (await p.validations.list(ws))["total"] == 1

    vid = mine[0]["validation_id"]
    ev = await asyncio.gather(*[p.validations.evaluate(ws, LEAD, vid, close_window=True) for _ in range(4)], return_exceptions=True)
    assert any(isinstance(r, dict) for r in ev), ev
    n = await p.db.fetchone("SELECT COUNT(*) AS n, COUNT(DISTINCT (expected_id || event_id)) AS d FROM px_correlations WHERE workspace_id=?", (ws,))
    assert n["n"] == n["d"], "no duplicate correlations"
    dup = await p.db.fetchone("SELECT COUNT(*) AS n, COUNT(DISTINCT dedup_key) AS d FROM px_gaps WHERE workspace_id=?", (ws,))
    assert dup["n"] == dup["d"]
