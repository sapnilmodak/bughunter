"""Governance state is re-checked on every agent call: campaign suspended or expired, asset out of scope, sessions revoked; enrollment credentials unauthorized or expired."""
import asyncio

import pytest

from anaveshak_agent.agent import SYNC
from anaveshak_agent.transport import TransportError
from siorf.intelligence.errors import IntelligenceError
from tests.agentfleet.conftest import LEAD, OP, register_catalog
from tests.campaigns.test_identity_agents_report import make_agent_key

pytestmark = pytest.mark.asyncio


async def sync_rejected(harness, ag):
    """Both channels must refuse: the Phase 4B heartbeat (run_once stops there) and a signed Phase 5 sync sent directly to the fleet gateway."""
    out = await harness.cycle(ag)
    hb = out.get("error", {}).get("kind") == "auth"
    try:
        await asyncio.to_thread(ag.transport.request, "POST", SYNC, {"state": {}}, agent_id=ag.enrollment["agent_id"])
        gw = False
    except TransportError as exc:
        gw = exc.kind == "auth"
    return hb and gw


async def audit_reasons(fleet, ws):
    ev = await fleet.fleet_audit(ws, LEAD, event_type="fleet.sync.rejected", limit=50)
    return [e["payload"].get("reason", "") for e in ev["items"]]


async def test_unauthorized_enrollment_credentials_are_refused(world, fleet, ops, harness, keys):
    await register_catalog(fleet, world.ws, keys)
    _, csr = make_agent_key()
    for token in ("", "garbage", "0" * 64):
        with pytest.raises(IntelligenceError) as e:
            await ops.enroll_agent(token, csr, "h", "linux", "1.0.0", "x86_64", "10.0.0.5")
        assert e.value.status_code == 401
    ag = harness.make_agent()
    with pytest.raises(Exception):
        await asyncio.to_thread(ag.enroll, "garbage")
    assert ag.store.read("enrollment") is None, "a failed enrollment leaves no trusted state behind"


async def test_expired_enrollment_credentials_are_refused(world, fleet, ops, harness, keys, clock):
    await register_catalog(fleet, world.ws, keys)
    e = await ops.create_enrollment(world.ws, LEAD, world.cid, world.ctl["controller_id"], "a1", "agent-x", world.ep["endpoint_id"], 60)
    clock.advance(3600)
    ag = harness.make_agent()
    with pytest.raises(Exception):
        await asyncio.to_thread(ag.enroll, e["enrollment_token"])
    assert ag.store.read("enrollment") is None


async def test_suspended_campaign_stops_the_agent_and_new_work(ready, fleet, ops, harness):
    await fleet.create_task(ready.ws, OP, ready.agent_id, "agent.self_test", {})
    await ops.cg.suspend(ready.ws, LEAD, ready.cid, "pause for review")
    assert await sync_rejected(harness, ready.agent)
    assert any("campaign is suspended" in r for r in await audit_reasons(fleet, ready.ws))
    with pytest.raises(IntelligenceError) as e:
        await fleet.create_task(ready.ws, OP, ready.agent_id, "agent.self_test", {})
    assert e.value.status_code in (403, 409)
    t = await fleet.list_tasks(ready.ws, LEAD)
    assert not any(x["status"] in ("delivered", "succeeded") for x in t["items"]), "nothing was delivered or executed while suspended"


async def test_expired_campaign_stops_the_agent_and_new_work(ready, fleet, ops, harness):
    await fleet.db.execute("UPDATE cg_campaigns SET expires_at=? WHERE campaign_id=?", (harness.clock() + 5, ready.cid))
    harness.clock.advance(30)
    assert await ops.cg.sweep_expired(ready.ws) >= 1
    assert await sync_rejected(harness, ready.agent)
    assert any("campaign is expired" in r for r in await audit_reasons(fleet, ready.ws))
    with pytest.raises(IntelligenceError):
        await fleet.create_task(ready.ws, OP, ready.agent_id, "agent.self_test", {})


async def test_out_of_scope_asset_stops_the_agent_and_new_work(ready, fleet, ops, harness):
    """The agent's asset leaves the campaign scope: its calls are refused and no diagnostic can be requested for it."""
    now = harness.clock()
    await fleet.db.execute("UPDATE cg_scope SET removed_at=? WHERE campaign_id=? AND removed_at IS NULL", (now, ready.cid))
    assert await sync_rejected(harness, ready.agent)
    assert any("asset" in r for r in await audit_reasons(fleet, ready.ws))
    with pytest.raises(IntelligenceError):
        await fleet.create_task(ready.ws, OP, ready.agent_id, "agent.self_test", {})


async def test_session_revocation_ends_live_sessions(ready, fleet, ops, harness):
    await harness.cycle(ready.agent)
    live = await fleet.db.fetchall("SELECT connection_status FROM ro_sessions WHERE agent_id=?", (ready.agent_id,))
    assert live and any(s["connection_status"] in ("CONNECTED", "IDLE", "INITIALIZING") for s in live), "the heartbeat opened a session"
    await fleet.revoke_agent(ready.ws, LEAD, ready.agent_id, "compromised")
    after = await fleet.db.fetchall("SELECT connection_status FROM ro_sessions WHERE agent_id=?", (ready.agent_id,))
    assert after and all(s["connection_status"] in ("REVOKED", "DISCONNECTED", "EXPIRED") for s in after), after
