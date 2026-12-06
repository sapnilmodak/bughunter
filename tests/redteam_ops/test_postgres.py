"""Phase 4B against a REAL PostgreSQL (skipped unless INTELLIGENCE_TEST_PG_URL points at a disposable, migrated database). Covers what SQLite cannot: the PL/pgSQL append-only
triggers on the ro_* tables, concurrent writers on the audit chain, optimistic-lock races and an end-to-end enrollment/session/revocation flow."""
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

from siorf.campaigns import chain  # noqa: E402
from siorf.campaigns.agents import AgentCA  # noqa: E402
from siorf.campaigns.governance import Actor  # noqa: E402
from siorf.campaigns.service import CampaignService  # noqa: E402
from siorf.campaigns.store import LocalStore, Signer  # noqa: E402
from siorf.intelligence.errors import IntelligenceError  # noqa: E402
from siorf.reasoning.service import ReasoningService  # noqa: E402
from siorf.redteam_ops.base import EVENT_HASHED  # noqa: E402
from siorf.redteam_ops.service import OpsService  # noqa: E402
from siorf.redteam_ops.workers import run_once  # noqa: E402
from siorf.storage.postgres import PostgreSQLDatabase  # noqa: E402
from tests.intelligence.helpers import AuditSink  # noqa: E402
from tests.redteam_ops.conftest import FakeProber, make_agent_key, sign_hb  # noqa: E402
from tests.reasoning.conftest import put_asset  # noqa: E402

pytestmark = pytest.mark.asyncio
WS = f"ropg-{uuid.uuid4().hex[:8]}"
LEAD, APPR = Actor("ro_lead", True, frozenset({"system:admin"})), Actor("ro_appr")
ROE = {"allowed_actions": ["web_scan", "recon", "network_discovery", "scanner_module", "purple_team", "validation", "agent_diagnostics"], "required_approvals": 1}


@pytest_asyncio.fixture
async def ops(tmp_path):
    db = PostgreSQLDatabase(URL, min_pool_size=2, max_pool_size=10)
    await db.connect()
    await db.execute("INSERT INTO workspaces (workspace_id, name, description, created_by, created_at) VALUES (?,?,?,?,?) ON CONFLICT DO NOTHING", (WS, WS, "", "test", time.time()))
    for u in ("ro_lead", "ro_appr"):
        await db.execute("INSERT INTO users (user_id, username, password_hash, role, active, metadata, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING", (u, u, "x", "operator", 1, "{}", 1.0, 1.0))
        await db.execute("INSERT INTO workspace_members (workspace_id, user_id, role, joined_at) VALUES (?,?,?,?) ON CONFLICT DO NOTHING", (WS, u, "analyst", 1.0))
    await ReasoningService(db, audit=AuditSink()).ensure_schema()
    cg = CampaignService(db, store=LocalStore(str(tmp_path / "b")), signer=Signer(Ed25519PrivateKey.generate()), ca=AgentCA.load(str(tmp_path / "ca")), audit=AuditSink())
    o = OpsService(cg, FakeProber())
    await o.ensure_schema()
    yield o
    await db.close()


async def world(ops):
    cg = ops.cg
    c = await cg.create_campaign(WS, LEAD, "pg ops", ["o"], None, None, time.time() + 86400)
    cid = c["campaign_id"]
    await cg.add_member(WS, LEAD, cid, "ro_appr", "approver")
    await cg.change_scope(WS, LEAD, cid, [{"kind": "include", "target_type": "domain", "value": "example.com"}], [], None)
    await cg.propose_roe(WS, LEAD, cid, ROE)
    req = await cg.request_activation(WS, LEAD, cid)
    await cg.vote(WS, APPR, req["approval_id"], "approve", None)
    await cg.activate(WS, LEAD, cid)
    aid = "asset-" + uuid.uuid4().hex[:6]
    await put_asset(ops.db, WS, aid, "host", f"{aid}.example.com", f"{aid}.example.com")
    ctl = await ops.register_controller(WS, LEAD, cid, "ctl-" + uuid.uuid4().hex[:6], "internal", "lab")
    ctl = await ops.start_controller(WS, LEAD, ctl["controller_id"])
    ep = await ops.register_endpoint(WS, LEAD, ctl["controller_id"], "ep-" + uuid.uuid4().hex[:6], "https", "gw.example.com", 443, None, [], None, 50)
    ep = await ops.activate_endpoint(WS, LEAD, ep["endpoint_id"])
    return cid, ctl, ep, aid


async def test_flow_triggers_and_concurrency_on_postgres(ops):
    cid, ctl, ep, asset = await world(ops)
    assert ctl["status"] == "READY"
    e = await ops.create_enrollment(WS, LEAD, cid, ctl["controller_id"], asset, "pg-agent-" + uuid.uuid4().hex[:4], ep["endpoint_id"], 600)
    key, csr = make_agent_key()
    res = await ops.enroll_agent(e["enrollment_token"], csr, "h", "linux", "1", "x86_64", "10.0.0.1")
    t = time.time()
    rep = {"health_status": "healthy", "agent_version": "1"}
    hb = await ops.heartbeat(e["agent_id"], t, rep, sign_hb(key, e["agent_id"], t, rep), "10.0.0.1")
    assert hb["ok"] and (await ops.get_session(WS, LEAD, hb["session_id"]))["connection_status"] == "CONNECTED"
    assert (await run_once(ops.db, ops, health=True))["errors"] == []
    # append-only triggers (PL/pgSQL)
    for sql in ("UPDATE ro_events SET actor='x' WHERE workspace_id=?", "DELETE FROM ro_events WHERE workspace_id=?", "UPDATE ro_agent_health SET status='healthy' WHERE workspace_id=?",
                "DELETE FROM ro_controller_health WHERE workspace_id=?"):
        with pytest.raises(Exception, match="append-only"):
            await ops.db.execute(sql, (WS,))
    # revocation
    rev = await ops.revoke(WS, LEAD, "agent", e["agent_id"], "pg test")
    assert rev["state"] == "REVOCATION_ENFORCED"
    with pytest.raises(IntelligenceError):
        t2 = time.time() + 20
        await ops.heartbeat(e["agent_id"], t2, rep, sign_hb(key, e["agent_id"], t2, rep), "10.0.0.1")
    # the hash chain is intact after all of that
    rows = await ops.db.fetchall("SELECT * FROM ro_events WHERE workspace_id=? ORDER BY seq", (WS,))
    assert chain.verify(rows, "workspace_id", WS, EVENT_HASHED)["ok"]


async def test_concurrent_audit_writers_do_not_fork_the_chain(ops):
    cid, ctl, ep, asset = await world(ops)
    await asyncio.gather(*[ops._event(WS, cid, f"worker-{i}", "load.test", "controller", ctl["controller_id"], "success", {"i": i}) for i in range(12)])
    rows = await ops.db.fetchall("SELECT * FROM ro_events WHERE workspace_id=? ORDER BY seq", (WS,))
    assert chain.verify(rows, "workspace_id", WS, EVENT_HASHED)["ok"]
    assert sum(1 for r in rows if r["event_type"] == "load.test") == 12


async def test_optimistic_lock_race_has_exactly_one_winner(ops):
    cid, ctl, ep, asset = await world(ops)
    v = (await ops.get_controller(WS, LEAD, ctl["controller_id"]))["row_version"]
    results = await asyncio.gather(*[ops.update_controller(WS, LEAD, ctl["controller_id"], {"version": f"v{i}"}, v) for i in range(5)], return_exceptions=True)
    wins = [r for r in results if not isinstance(r, Exception)]
    losers = [r for r in results if isinstance(r, IntelligenceError) and r.status_code == 409]
    assert len(wins) == 1 and len(losers) == 4
