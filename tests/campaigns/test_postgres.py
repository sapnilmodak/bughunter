"""Phase 4 against a REAL PostgreSQL (skipped unless INTELLIGENCE_TEST_PG_URL points at a disposable database). Covers what SQLite cannot: the PL/pgSQL append-only
triggers, true concurrent writers on the custody/event chains, and the compare-and-swap on campaign state."""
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
from siorf.storage.postgres import PostgreSQLDatabase  # noqa: E402
from tests.intelligence.helpers import AuditSink  # noqa: E402

pytestmark = pytest.mark.asyncio
WS = f"cgpg-{uuid.uuid4().hex[:8]}"
LEAD, APPR, OP = Actor("pg_lead"), Actor("pg_appr"), Actor("pg_op")
ROE = {"allowed_actions": ["web_scan", "recon", "network_discovery", "scanner_module", "purple_team", "validation", "agent_diagnostics"], "required_approvals": 1}


@pytest_asyncio.fixture
async def svc(tmp_path):
    db = PostgreSQLDatabase(URL, min_pool_size=2, max_pool_size=8)
    await db.connect()
    await db.execute("INSERT INTO workspaces (workspace_id, name, description, created_by, created_at) VALUES (?,?,?,?,?) ON CONFLICT DO NOTHING", (WS, WS, "", "test", time.time()))
    for u in ("pg_lead", "pg_appr", "pg_op"):
        await db.execute("INSERT INTO users (user_id, username, password_hash, role, active, metadata, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING", (u, u, "x", "operator", 1, "{}", 1.0, 1.0))
        await db.execute("INSERT INTO workspace_members (workspace_id, user_id, role, joined_at) VALUES (?,?,?,?) ON CONFLICT DO NOTHING", (WS, u, "analyst", 1.0))
    await ReasoningService(db, audit=AuditSink()).ensure_schema()
    s = CampaignService(db, store=LocalStore(str(tmp_path / "b")), signer=Signer(Ed25519PrivateKey.generate()), ca=AgentCA.load(str(tmp_path / "ca")), audit=AuditSink())
    await s.ensure_schema()
    yield s
    await db.close()


async def active(svc):
    c = await svc.create_campaign(WS, LEAD, "pg", ["o"], None, None, time.time() + 86400)
    cid = c["campaign_id"]
    await svc.add_member(WS, LEAD, cid, "pg_appr", "approver")
    await svc.add_member(WS, LEAD, cid, "pg_op", "operator")
    await svc.change_scope(WS, LEAD, cid, [{"kind": "include", "target_type": "domain", "value": "example.com"}], [], None)
    await svc.propose_roe(WS, LEAD, cid, ROE)
    req = await svc.request_activation(WS, LEAD, cid)
    await svc.vote(WS, APPR, req["approval_id"], "approve", None)
    return await svc.activate(WS, LEAD, cid)


async def test_lifecycle_evidence_and_replay_on_postgres(svc):
    cid = (await active(svc))["campaign_id"]
    a = await svc.store_artifact(WS, OP, "e", "log", b"pg evidence", campaign_id=cid)
    assert (await svc.read_artifact(WS, OP, a["artifact_id"]))["data"] == b"pg evidence"
    r = await svc.replay(WS, cid)
    assert r["valid"] and r["state"]["status"] == "active" and r["consistent_with_live"]
    assert (await svc.run_integrity_job(WS, LEAD))["status"] == "passed"
    exp = await svc.export_bundle(WS, LEAD, campaign_id=cid)
    from siorf.campaigns.evidence import verify_bundle
    assert verify_bundle(exp["zip"], exp["public_key_pem"])["valid"]


async def test_append_only_triggers_block_rewrites_on_postgres(svc):
    cid = (await active(svc))["campaign_id"]
    a = await svc.store_artifact(WS, OP, "e", "log", b"x", campaign_id=cid)
    await svc.export_bundle(WS, LEAD, campaign_id=cid, include_content=False)                    # row-level triggers only fire when rows exist, so make sure every table has some
    await svc.create_agent(WS, Actor("root", True), f"agent-{uuid.uuid4().hex[:6]}")
    for table in ("cg_custody", "cg_events", "cg_artifact_versions", "cg_manifests", "cg_approval_votes", "cg_agent_events"):
        assert (await svc.db.fetchone(f"SELECT COUNT(*) AS c FROM {table} WHERE workspace_id=?", (WS,)))["c"] > 0, table
    for sql, params in (("UPDATE cg_custody SET actor='evil' WHERE workspace_id=?", (WS,)), ("DELETE FROM cg_custody WHERE workspace_id=?", (WS,)),
                        ("UPDATE cg_events SET actor='evil' WHERE campaign_id=?", (cid,)), ("DELETE FROM cg_events WHERE campaign_id=?", (cid,)),
                        ("UPDATE cg_artifact_versions SET sha256='00' WHERE artifact_id=?", (a["artifact_id"],)), ("DELETE FROM cg_manifests WHERE workspace_id=?", (WS,)),
                        ("UPDATE cg_approval_votes SET decision='reject' WHERE workspace_id=?", (WS,)), ("DELETE FROM cg_agent_events WHERE workspace_id=?", (WS,))):
        with pytest.raises(Exception, match="append-only"):
            await svc.db.execute(sql, params)
    # a DBA drops the trigger and rewrites history: the hash chain still exposes it
    original = (await svc.db.fetchone("SELECT actor FROM cg_custody WHERE workspace_id=? AND seq=1", (WS,)))["actor"]
    await svc.db.execute("DROP TRIGGER cg_custody_ro ON cg_custody")
    try:
        await svc.db.execute("UPDATE cg_custody SET actor='evil' WHERE workspace_id=? AND seq=1", (WS,))
        assert not (await svc.custody_trail(WS))["integrity"]["ok"]
    finally:
        await svc.db.execute("UPDATE cg_custody SET actor=? WHERE workspace_id=? AND seq=1", (original, WS))       # undo, then restore the guard
        await svc.db.execute("CREATE TRIGGER cg_custody_ro BEFORE UPDATE OR DELETE ON cg_custody FOR EACH ROW EXECUTE FUNCTION cg_block_mutation()")


async def test_real_concurrency_never_forks_chains_and_only_one_activation_wins(svc):
    cid = (await active(svc))["campaign_id"]
    a = await svc.store_artifact(WS, OP, "e", "log", b"c", campaign_id=cid)
    await asyncio.gather(*[svc.read_artifact(WS, OP, a["artifact_id"]) for _ in range(16)])
    t = await svc.custody_trail(WS)
    assert t["integrity"]["ok"] and [e["seq"] for e in t["events"]] == list(range(1, len(t["events"]) + 1))
    await asyncio.gather(*[svc.record_event(WS, OP, cid, "op.note", {"i": i}) for i in range(10)])
    assert (await svc.audit_trail(WS, cid))["integrity"]["ok"]
    c2 = await svc.create_campaign(WS, LEAD, "race", ["o"], None, None, time.time() + 999)
    k = c2["campaign_id"]
    await svc.add_member(WS, LEAD, k, "pg_appr", "approver")
    await svc.change_scope(WS, LEAD, k, [{"kind": "include", "target_type": "ip", "value": "10.0.0.1"}], [], None)
    await svc.propose_roe(WS, LEAD, k, ROE)
    req = await svc.request_activation(WS, LEAD, k)
    await svc.vote(WS, APPR, req["approval_id"], "approve", None)
    res = await asyncio.gather(*[svc.activate(WS, LEAD, k) for _ in range(4)], return_exceptions=True)
    assert sum(1 for r in res if isinstance(r, dict)) == 1 and all(isinstance(r, IntelligenceError) for r in res if not isinstance(r, dict))
    assert (await svc.replay(WS, k))["valid"]
