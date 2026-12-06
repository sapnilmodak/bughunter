"""Regressions: an enrollment that ends without enrolling must free its asset, and a rotated certificate is not shown as valid."""
import pytest

from siorf.redteam_ops.workers import run_once
from tests.redteam_ops.conftest import ADMIN, LEAD, build_world, enroll, make_agent_key

pytestmark = pytest.mark.asyncio


async def request(ops, w, name, asset="a1", ttl=600):
    return await ops.create_enrollment(w.ws, LEAD, w.cid, w.ctl["controller_id"], asset, name, w.ep["endpoint_id"], ttl)


async def status_of(ops, w, aid):
    return (await ops.get_agent(w.ws, ADMIN, aid))["enrollment_status"]


async def test_campaign_suspension_frees_the_asset_after_resume(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    e = await request(ops, w, "agent-1")
    await svc.suspend(w.ws, LEAD, w.cid, "emergency")
    assert (await run_once(svc.db, ops, health=False))["errors"] == []
    assert await status_of(ops, w, e["agent_id"]) == "revoked"
    await svc.db.execute("UPDATE cg_campaigns SET status='active' WHERE campaign_id=?", (w.cid,))
    await request(ops, w, "agent-2")


@pytest.mark.parametrize("kind", ["endpoint", "controller"])
async def test_revoking_the_endpoint_or_controller_revokes_its_pending_agents(svc, ops, clock, kind):
    w = await build_world(svc, ops, clock)
    e = await request(ops, w, "agent-1")
    rid = w.ep["endpoint_id"] if kind == "endpoint" else w.ctl["controller_id"]
    assert (await ops.revoke(w.ws, ADMIN, kind, rid, "gone"))["state"] == "REVOCATION_ENFORCED"
    assert await status_of(ops, w, e["agent_id"]) == "revoked"
    identity = await svc.db.fetchone("SELECT status FROM cg_agents WHERE agent_id=?", (e["agent_id"],))
    assert identity["status"] == "revoked"


async def test_late_enroll_attempt_does_not_strand_the_pending_agent(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    e = await request(ops, w, "agent-1", ttl=600)
    # the enrollment lapses while its token row is still usable, so the gateway (not the worker) is what marks it expired
    await svc.db.execute("UPDATE ro_enrollments SET expires_at=? WHERE enrollment_id=?", (clock() - 1, e["enrollment_id"]))
    with pytest.raises(Exception):
        await ops.enroll_agent(e["enrollment_token"], make_agent_key()[1], None, "linux", None, None, "10.0.0.7")
    assert await status_of(ops, w, e["agent_id"]) == "revoked"
    await request(ops, w, "agent-2")


async def test_worker_heals_agents_left_pending_by_an_ended_enrollment(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    e = await request(ops, w, "agent-1")
    await svc.db.execute("UPDATE ro_enrollments SET status='revoked' WHERE enrollment_id=?", (e["enrollment_id"],))      # the state older code left behind
    assert (await run_once(svc.db, ops, health=False))["errors"] == []
    assert await status_of(ops, w, e["agent_id"]) == "revoked"
    await request(ops, w, "agent-2")


async def test_rotated_certificate_is_superseded_in_the_inventory(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    e, _, first = await enroll(ops, w)
    tok = await ops.rotate_agent_certificate(w.ws, LEAD, e["agent_id"])
    second = await ops.enroll_agent(tok["enrollment_token"], make_agent_key()[1], None, "linux", None, None, "10.0.0.5")
    inv = await ops.list_certificates(w.ws, ADMIN, purpose="agent_client")
    states = {c["serial"]: c["state"] for c in inv["items"]}
    assert states[first["serial"]] == "superseded" and states[second["serial"]] in ("valid", "expiring")
    assert inv["summary"]["superseded"] == 1 and sum(inv["summary"].values()) == 2
