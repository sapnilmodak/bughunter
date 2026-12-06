"""Phase 4E against a REAL PostgreSQL (skipped unless INTELLIGENCE_TEST_PG_URL points at a disposable, migrated database): PL/pgSQL append-only triggers on ei_*, concurrent
checkpoint writers, the optimistic export claim, and the whole ingest -> checkpoint -> verify -> journal -> export flow."""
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
from siorf.evidence_intel.anchor import DirAnchor  # noqa: E402
from siorf.evidence_intel.exports import verify_package  # noqa: E402
from siorf.evidence_intel.service import EvidenceIntelService  # noqa: E402
from siorf.reasoning.service import ReasoningService  # noqa: E402
from siorf.redteam_ops.service import OpsService  # noqa: E402
from siorf.storage.postgres import PostgreSQLDatabase  # noqa: E402
from siorf.validation.service import ValidationService  # noqa: E402
from tests.intelligence.helpers import AuditSink  # noqa: E402

pytestmark = pytest.mark.asyncio
WS = f"eipg-{uuid.uuid4().hex[:8]}"
LEAD, APPR = Actor("ei_lead", True, frozenset({"system:admin"})), Actor("ei_appr", True, frozenset({"system:admin"}))


@pytest_asyncio.fixture
async def ei(tmp_path, monkeypatch):
    global WS
    WS = f"eipg-{uuid.uuid4().hex[:8]}"                                             # one workspace per test: each test has its own anchor directory
    monkeypatch.setenv("EVIDENCE_EXPORT_DIR", str(tmp_path / "exports"))
    db = PostgreSQLDatabase(URL, min_pool_size=2, max_pool_size=10)
    await db.connect()
    await db.execute("INSERT INTO workspaces (workspace_id, name, description, created_by, created_at) VALUES (?,?,?,?,?) ON CONFLICT DO NOTHING", (WS, WS, "", "test", time.time()))
    for u in ("ei_lead", "ei_appr"):
        await db.execute("INSERT INTO users (user_id, username, password_hash, role, active, metadata, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING", (u, u, "x", "operator", 1, "{}", 1.0, 1.0))
        await db.execute("INSERT INTO workspace_members (workspace_id, user_id, role, joined_at) VALUES (?,?,?,?) ON CONFLICT DO NOTHING", (WS, u, "analyst", 1.0))
    await ReasoningService(db, audit=AuditSink()).ensure_schema()
    cg = CampaignService(db, store=LocalStore(str(tmp_path / "b")), signer=Signer(Ed25519PrivateKey.generate()), ca=AgentCA.load(str(tmp_path / "ca")), audit=AuditSink())
    await OpsService(cg).ensure_schema()
    await ValidationService(cg).ensure_schema()
    e = EvidenceIntelService(cg, DirAnchor(str(tmp_path / "anchor")))
    await e.ensure_schema()
    yield e
    await db.close()


async def campaign(ei):
    cg = ei.cg
    c = await cg.create_campaign(WS, LEAD, "pg evidence", ["o"], None, None, time.time() + 86400)
    cid = c["campaign_id"]
    await cg.add_member(WS, LEAD, cid, "ei_appr", "approver")
    await cg.change_scope(WS, LEAD, cid, [{"kind": "include", "target_type": "domain", "value": "example.com"}], [], None)
    await cg.propose_roe(WS, LEAD, cid, {"allowed_actions": ["web_scan", "recon", "network_discovery", "scanner_module", "purple_team", "validation", "agent_diagnostics"], "required_approvals": 1})
    req = await cg.request_activation(WS, LEAD, cid)
    await cg.vote(WS, APPR, req["approval_id"], "approve", None)
    await cg.activate(WS, LEAD, cid)
    return cid


async def test_flow_triggers_and_concurrency_on_postgres(ei):
    cid = await campaign(ei)
    ids = []
    for i in range(3):
        a = await ei.ingest(WS, LEAD, f"pg evidence {i}", "log", f"postgres evidence {i} {uuid.uuid4()}".encode(), campaign_id=cid, retain_days=30)
        ids.append(a["artifact_id"])
    cp = await ei.create_checkpoint(WS, LEAD)
    assert cp["created"] and cp["checkpoint"]["anchor_status"] == "anchored"
    r = await ei.verify_integrity(WS, LEAD, ids[0])
    assert r["status"] == "STORAGE_POLICY_UNVERIFIED" and r["checks"]["digest"]["ok"] and r["checks"]["manifest_signature"]["ok"] and r["checks"]["custody_chain"]["ok"] and r["checks"]["checkpoint"]["ok"]
    j = await ei.journal(WS, LEAD, cid)
    assert j["trusted"] and len(j["entries"]) >= 5
    snap = await ei.create_snapshot(WS, LEAD, cid, len(j["entries"]) // 2)
    st = await ei.state_at(WS, LEAD, cid, len(j["entries"]))
    assert st["deterministic"] and st["state"]["campaign"]["status"] == "active"
    e = await ei.request_export(WS, LEAD, campaign_id=cid)
    done = await ei.run_export(WS, e["export_id"])
    assert done["status"] == "done" and done["verification"]["ok"]
    dl = await ei.export_download(WS, LEAD, e["export_id"])
    assert verify_package(dl["path"], ei.cg.signer.public_pem)["ok"]
    # PL/pgSQL append-only triggers
    for sql in ("UPDATE ei_checkpoints SET anchor_status='x' WHERE workspace_id=?", "DELETE FROM ei_checkpoints WHERE workspace_id=?", "UPDATE ei_manifests SET body='{}' WHERE workspace_id=?",
                "DELETE FROM ei_manifests WHERE workspace_id=?", "UPDATE ei_verifications SET status='VERIFIED' WHERE workspace_id=?", "DELETE FROM ei_verifications WHERE workspace_id=?",
                "UPDATE ei_snapshots SET digest='x' WHERE workspace_id=?", "DELETE FROM ei_snapshots WHERE workspace_id=?"):
        with pytest.raises(Exception, match="append-only"):
            await ei.db.execute(sql, (WS,))
    # the custody chain, checkpoints and journal are all still consistent
    assert (await ei.verify_checkpoints(WS))["status"] == "VERIFIED"
    assert (await ei.journal_consistency(WS, LEAD, cid))["ok"]


async def test_concurrent_forced_checkpoints_get_distinct_consecutive_sequences(ei):
    await ei.ingest(WS, LEAD, "seed", "log", f"seed {uuid.uuid4()}".encode(), retain_days=30)
    before = (await ei.list_checkpoints(WS))["total"]
    outs = await asyncio.gather(*[ei.create_checkpoint(WS, LEAD, force=True) for _ in range(6)], return_exceptions=True)
    made = [o for o in outs if not isinstance(o, Exception) and o["created"]]
    assert len(made) == 6                                                             # writers are serialised per workspace (advisory lock), so each takes the next seq
    seqs = sorted(r["checkpoint_seq"] for r in (await ei.db.fetchall("SELECT checkpoint_seq FROM ei_checkpoints WHERE workspace_id=?", (WS,))))
    assert seqs == list(range(1, len(seqs) + 1)) and len(seqs) >= before + len(made)
    assert (await ei.verify_checkpoints(WS))["status"] == "VERIFIED"


async def test_writers_in_separate_processes_are_serialised_by_the_database(ei):
    """A second service on its own pool and its own in-process lock stands in for another API/worker process: only the advisory lock coordinates them."""
    from siorf.evidence_intel import checkpoints
    await ei.ingest(WS, LEAD, "seed", "log", f"seed {uuid.uuid4()}".encode(), retain_days=30)
    other = PostgreSQLDatabase(URL, min_pool_size=1, max_pool_size=3)
    await other.connect()
    try:
        async with ei._writer_lock(WS):
            checkpoints._WRITERS.clear()                                              # forget the in-process lock, as a different process would
            e2 = EvidenceIntelService(ei.cg, ei.anchor)
            e2.db = other
            task = asyncio.ensure_future(e2.create_checkpoint(WS, LEAD, force=True))
            await asyncio.sleep(1.0)
            assert not task.done(), "the second process must wait for the advisory lock"
        assert (await asyncio.wait_for(task, 20))["created"]
        assert (await ei.verify_checkpoints(WS))["status"] == "VERIFIED"
    finally:
        await other.close()


async def test_export_claim_is_exclusive_on_postgres(ei):
    cid = await campaign(ei)
    await ei.ingest(WS, LEAD, "claim me", "log", f"claim {uuid.uuid4()}".encode(), campaign_id=cid, retain_days=30)
    e = await ei.request_export(WS, LEAD, campaign_id=cid)
    outs = await asyncio.gather(*[ei.run_export(WS, e["export_id"]) for _ in range(5)])
    assert (await ei.get_export(WS, LEAD, e["export_id"]))["attempts"] == 1
    assert (await ei.get_export(WS, LEAD, e["export_id"]))["status"] == "done"
