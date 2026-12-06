"""Phase 5 against a REAL PostgreSQL (skipped unless INTELLIGENCE_TEST_PG_URL points at a disposable database): af_* DDL, PL/pgSQL append-only triggers, the real agent flow, concurrent task
creation and result submission."""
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

from siorf.agentfleet.service import FleetService  # noqa: E402
from siorf.campaigns.agents import AgentCA  # noqa: E402
from siorf.campaigns.governance import Actor  # noqa: E402
from siorf.campaigns.service import CampaignService  # noqa: E402
from siorf.campaigns.store import LocalStore, Signer  # noqa: E402
from siorf.intelligence.errors import IntelligenceError  # noqa: E402
from siorf.reasoning.service import ReasoningService  # noqa: E402
from siorf.redteam_ops.service import OpsService  # noqa: E402
from siorf.storage.postgres import PostgreSQLDatabase  # noqa: E402
from tests.agentfleet.conftest import Harness, Keys, policy_body, register_catalog  # noqa: E402
from tests.campaigns.conftest import Clock  # noqa: E402
from tests.intelligence.helpers import AuditSink  # noqa: E402
from tests.reasoning.conftest import put_asset  # noqa: E402

pytestmark = pytest.mark.asyncio
ADMIN = Actor("pg_admin", True, frozenset({"system:admin"}))
APPR = Actor("pg_appr", True, frozenset({"system:admin"}))


class World:
    pass


@pytest_asyncio.fixture
async def pg(tmp_path):
    ws = f"afpg-{uuid.uuid4().hex[:8]}"
    db = PostgreSQLDatabase(URL, min_pool_size=2, max_pool_size=10)
    await db.connect()
    await db.execute("INSERT INTO workspaces (workspace_id, name, description, created_by, created_at) VALUES (?,?,?,?,?) ON CONFLICT DO NOTHING", (ws, ws, "", "test", time.time()))
    for u in ("pg_admin", "pg_appr"):
        await db.execute("INSERT INTO users (user_id, username, password_hash, role, active, metadata, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING", (u, u, "x", "operator", 1, "{}", 1.0, 1.0))
        await db.execute("INSERT INTO workspace_members (workspace_id, user_id, role, joined_at) VALUES (?,?,?,?) ON CONFLICT DO NOTHING", (ws, u, "analyst", 1.0))
    await ReasoningService(db, audit=AuditSink()).ensure_schema()
    clock = Clock()
    cg = CampaignService(db, store=LocalStore(str(tmp_path / "b")), signer=Signer(Ed25519PrivateKey.generate()), ca=AgentCA.load(str(tmp_path / "ca")), audit=AuditSink(), clock=clock)
    ops = OpsService(cg)
    await ops.ensure_schema()
    fl = FleetService(ops, Signer.load(str(tmp_path / "fleet.pem")))
    await fl.ensure_schema()
    w = World()
    w.ws, w.db, w.fl, w.ops, w.clock, w.tmp = ws, db, fl, ops, clock, tmp_path
    c = await cg.create_campaign(ws, ADMIN, "pg fleet", ["o"], None, None, clock() + 86400 * 30)
    w.cid = c["campaign_id"]
    await cg.add_member(ws, ADMIN, w.cid, "pg_appr", "approver")
    await cg.change_scope(ws, ADMIN, w.cid, [{"kind": "include", "target_type": "domain", "value": "example.com"}], [], None)
    await cg.propose_roe(ws, ADMIN, w.cid, {"allowed_actions": ["web_scan", "recon", "network_discovery", "scanner_module", "purple_team", "validation", "agent_diagnostics"], "required_approvals": 1})
    req = await cg.request_activation(ws, ADMIN, w.cid)
    await cg.vote(ws, APPR, req["approval_id"], "approve", None)
    await cg.activate(ws, ADMIN, w.cid)
    w.asset = "a" + uuid.uuid4().hex[:10]
    await put_asset(db, ws, w.asset, "host", f"{w.asset}.example.com", f"{w.asset}.example.com")
    ctl = await ops.register_controller(ws, ADMIN, w.cid, "ctl-1", "internal", "lab", "1.0")
    w.ctl = await ops.start_controller(ws, ADMIN, ctl["controller_id"])
    ep = await ops.register_endpoint(ws, ADMIN, w.ctl["controller_id"], "ep-1", "https", "gw.example.com", 8443, None, ["10.0.0.0/24"], {"max_token_ttl_seconds": 3600}, 5)
    w.ep = await ops.activate_endpoint(ws, ADMIN, ep["endpoint_id"])
    yield w
    await db.close()


async def test_schema_triggers_flow_and_concurrency_on_postgres(pg):
    import json
    fl, ws = pg.fl, pg.ws
    keys = Keys()
    await register_catalog(fl, ws, keys, actor=ADMIN)
    pol = await fl.create_policy(ws, ADMIN, pg.cid, "baseline", policy_body(), 30)
    await fl.assign_policy(ws, ADMIN, pol["policy_id"])
    harness = Harness(pg.tmp, asyncio.get_running_loop(), fl, pg.ops, pg.clock)
    e = await pg.ops.create_enrollment(ws, ADMIN, pg.cid, pg.ctl["controller_id"], pg.asset, "agent-1", pg.ep["endpoint_id"], 600)
    ag = harness.make_agent()
    res = await asyncio.to_thread(ag.enroll, e["enrollment_token"])
    await harness.cycle(ag)
    assert ag.policy.current() is not None

    # real flow on PG
    t = await fl.create_task(ws, ADMIN, res["agent_id"], "agent.self_test", {})
    await harness.cycle(ag)
    done = await fl.get_task(ws, ADMIN, t["task_id"])
    assert done["status"] == "succeeded" and done["result"]["evidence_artifact_id"]

    # PL/pgSQL append-only triggers: published policy versions and results cannot be altered or removed
    for sql in ("UPDATE af_policy_versions SET body='{}' WHERE policy_id=?", "DELETE FROM af_policy_versions WHERE policy_id=?"):
        with pytest.raises(Exception, match="(?i)append-only|immutable|not allowed|cannot"):
            await pg.db.execute(sql, (pol["policy_id"],))
    for sql in ("UPDATE af_task_results SET status='failed' WHERE task_id=?", "DELETE FROM af_task_results WHERE task_id=?"):
        with pytest.raises(Exception, match="(?i)append-only|immutable|not allowed|cannot"):
            await pg.db.execute(sql, (t["task_id"],))

    # concurrent task creation never exceeds the per-agent open-task bound and never double-delivers
    results = await asyncio.gather(*[fl.create_task(ws, ADMIN, res["agent_id"], "agent.self_test", {}) for _ in range(8)], return_exceptions=True)
    ok = [r for r in results if not isinstance(r, Exception)]
    assert len(ok) == 8 and len({r["task_id"] for r in ok}) == 8
    a = await pg.db.fetchone("SELECT * FROM ro_agents WHERE agent_id=?", (res["agent_id"],))
    st = {"policy_digest": ag.policy.current()["digest"]}
    cert = await pg.db.fetchone("SELECT * FROM cg_agent_certs WHERE agent_id=? AND status='active'", (res["agent_id"],))
    deliveries = await asyncio.gather(*[fl.tasks_for_delivery(ws, a, st, st["policy_digest"], 10) for _ in range(3)])
    delivered = [env["payload"]["task_id"] for envs, _ in deliveries for env in envs]
    assert len(delivered) == len(set(delivered)), "a queued task is delivered by exactly one concurrent sync"
    await harness.cycle(ag)
    await harness.cycle(ag)
    listed = await fl.list_tasks(ws, ADMIN, limit=50)
    assert listed["total"] == 9
    assert {x["status"] for x in listed["items"]} <= {"succeeded", "delivered", "queued", "cancelled", "rejected"}
    v = await pg.ops.verify_audit(ws, ADMIN)
    assert v.get("ok", v.get("valid")) is True, v
