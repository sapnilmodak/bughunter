"""Phase 4C against a REAL PostgreSQL (skipped unless INTELLIGENCE_TEST_PG_URL points at a disposable, migrated database): PL/pgSQL immutability + append-only triggers on vm_*,
concurrent audit writers, and a full register -> approve -> execute flow."""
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
from siorf.reasoning.service import ReasoningService  # noqa: E402
from siorf.redteam_ops.service import OpsService  # noqa: E402
from siorf.storage.postgres import PostgreSQLDatabase  # noqa: E402
from siorf.validation import manifest as mf  # noqa: E402
from siorf.validation.base import EVENT_HASHED  # noqa: E402
from siorf.validation.service import ValidationService  # noqa: E402
from tests.intelligence.helpers import AuditSink  # noqa: E402
from tests.reasoning.conftest import put_asset  # noqa: E402
from tests.validation.conftest import build_manifest, sign, version_module  # noqa: E402

pytestmark = pytest.mark.asyncio
WS = f"vmpg-{uuid.uuid4().hex[:8]}"
LEAD, APPR, OPR = Actor("vm_lead", True, frozenset({"system:admin"})), Actor("vm_appr", True, frozenset({"system:admin"})), Actor("vm_op")
REG, REV, APR = Actor("vm_reg", True, frozenset({"system:admin"})), Actor("vm_rev", True, frozenset({"system:admin"})), Actor("vm_apr", True, frozenset({"system:admin"}))
KEY = Ed25519PrivateKey.generate()


@pytest_asyncio.fixture
async def vs(tmp_path):
    db = PostgreSQLDatabase(URL, min_pool_size=2, max_pool_size=10)
    await db.connect()
    await db.execute("INSERT INTO workspaces (workspace_id, name, description, created_by, created_at) VALUES (?,?,?,?,?) ON CONFLICT DO NOTHING", (WS, WS, "", "test", time.time()))
    for u in ("vm_lead", "vm_appr", "vm_op", "vm_reg", "vm_rev", "vm_apr"):
        await db.execute("INSERT INTO users (user_id, username, password_hash, role, active, metadata, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING", (u, u, "x", "operator", 1, "{}", 1.0, 1.0))
        await db.execute("INSERT INTO workspace_members (workspace_id, user_id, role, joined_at) VALUES (?,?,?,?) ON CONFLICT DO NOTHING", (WS, u, "analyst", 1.0))
    await ReasoningService(db, audit=AuditSink()).ensure_schema()
    cg = CampaignService(db, store=LocalStore(str(tmp_path / "b")), signer=Signer(Ed25519PrivateKey.generate()), ca=AgentCA.load(str(tmp_path / "ca")), audit=AuditSink())
    await OpsService(cg).ensure_schema()
    v = ValidationService(cg)
    await v.ensure_schema()
    yield v
    await db.close()


async def campaign(vs):
    cg = vs.cg
    c = await cg.create_campaign(WS, LEAD, "pg validation", ["o"], None, None, time.time() + 86400)
    cid = c["campaign_id"]
    await cg.add_member(WS, LEAD, cid, "vm_op", "operator")
    await cg.add_member(WS, LEAD, cid, "vm_appr", "approver")
    await cg.change_scope(WS, LEAD, cid, [{"kind": "include", "target_type": "domain", "value": "example.com"}], [], None)
    await cg.propose_roe(WS, LEAD, cid, {"allowed_actions": ["web_scan", "recon", "network_discovery", "scanner_module", "purple_team", "validation", "agent_diagnostics"], "required_approvals": 1})
    req = await cg.request_activation(WS, LEAD, cid)
    await cg.vote(WS, Actor("vm_appr", True, frozenset({"system:admin"})), req["approval_id"], "approve", None)
    await cg.activate(WS, LEAD, cid)
    return cid


async def test_triggers_flow_and_chain_on_postgres(vs):
    await vs.add_publisher(WS, LEAD, "Acme-" + uuid.uuid4().hex[:4], mf.public_pem(KEY))
    pub = (await vs.list_publishers(WS))[0]
    m = version_module(module_id="pg-" + uuid.uuid4().hex[:6])
    m["publisher"] = pub["name"]
    from siorf.validation import manifest as mm
    m["artifact_sha256"] = mm.sha256_hex(mm.artifact_of(m).encode())
    sig, art = sign(m, KEY)
    await vs.register_module(WS, REG, m, sig, art)
    await vs.review(WS, REV, m["module_id"], "1.0.0", "approve", "ok")
    await vs.approve(WS, APR, m["module_id"], "1.0.0", "ok")
    await vs.activate(WS, APR, m["module_id"], "1.0.0")
    aid = "pg-" + uuid.uuid4().hex[:6]
    await put_asset(vs.db, WS, aid, "host", f"{aid}.example.com", f"{aid}.example.com", None, '{"software": {"nginx": "1.18.0"}}')
    cid = await campaign(vs)
    p = await vs.create_plan(WS, LEAD, cid, "pg plan", [{"asset_id": aid, "module_id": m["module_id"], "input": {"asset_id": aid}}], "lab")
    assert (await vs.validate_plan(WS, LEAD, p["plan_id"]))["ok"]
    await vs.submit_plan(WS, LEAD, p["plan_id"])
    await vs.decide_plan(WS, APPR, p["plan_id"], True, "ok")
    r = (await vs.execute_plan(WS, OPR, p["plan_id"]))["results"][0]
    assert r["status"] == "INCONCLUSIVE" and r["verification_level"] == "potentially_vulnerable"
    # PL/pgSQL triggers
    for sql in ("UPDATE vm_events SET actor='x' WHERE workspace_id=?", "DELETE FROM vm_events WHERE workspace_id=?", "UPDATE vm_results SET status='VALIDATED' WHERE workspace_id=?",
                "DELETE FROM vm_results WHERE workspace_id=?", "UPDATE vm_reviews SET comment='x' WHERE workspace_id=?", "DELETE FROM vm_observations WHERE workspace_id=?"):
        with pytest.raises(Exception, match="append-only|immutable|cannot"):
            await vs.db.execute(sql, (WS,))
    for col, val in (("risk", "high"), ("manifest", "{}"), ("artifact", "x"), ("signature", "x")):
        with pytest.raises(Exception, match="immutable|cannot|published"):
            await vs.db.execute(f"UPDATE vm_versions SET {col}=? WHERE workspace_id=? AND module_id=?", (val, WS, m["module_id"]))
    with pytest.raises(Exception):
        await vs.db.execute("DELETE FROM vm_versions WHERE workspace_id=?", (WS,))
    assert (await vs.verify_audit(WS, LEAD))["ok"]


async def test_concurrent_audit_writers_do_not_fork_the_chain(vs):
    await asyncio.gather(*[vs._event(WS, None, f"worker-{i}", "load.test", "module", "m", "success", {"i": i}) for i in range(12)])
    rows = await vs.db.fetchall("SELECT * FROM vm_events WHERE workspace_id=? ORDER BY seq", (WS,))
    assert chain.verify(rows, "workspace_id", WS, EVENT_HASHED)["ok"]
    assert sum(1 for r in rows if r["event_type"] == "load.test") == 12

