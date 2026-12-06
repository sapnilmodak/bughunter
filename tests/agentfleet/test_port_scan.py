"""net.port_scan: a bounded, TCP-connect-only capability, gated by the same policy network-allowlist + scope enforcement as net.reachability (both server-side, at
task creation and delivery, and agent-side, in the local policy engine)."""
import socket
import time
import uuid

import pytest

from siorf.intelligence.errors import IntelligenceError
from tests.agentfleet.conftest import ADMIN, LEAD, OP, policy_body, register_catalog

pytestmark = pytest.mark.asyncio


def _listening_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    s.listen(1)
    return s, s.getsockname()[1]


async def test_port_scan_runs_end_to_end_within_the_allowlist(world, fleet, keys, harness, svc):
    await register_catalog(fleet, world.ws, keys)
    await svc.db.execute("INSERT INTO cg_scope (scope_id,workspace_id,campaign_id,kind,target_type,value,added_by,added_at) VALUES (?,?,?,?,?,?,?,?)",
                         (str(uuid.uuid4()), world.ws, world.cid, "include", "ip", "127.0.0.1", LEAD.user_id, time.time()))
    pol = await fleet.create_policy(world.ws, LEAD, world.cid, "scan-policy", policy_body(fl_caps=("agent.self_test", "net.port_scan"), allow=["127.0.0.1"]), 30)
    await fleet.assign_policy(world.ws, LEAD, pol["policy_id"])
    harness.release_keys = [keys.rel_pem]
    ag, aid = await harness.enrolled_agent(world)
    await harness.cycle(ag)
    listener, open_port = _listening_port()
    try:
        closed_port = open_port + 1 if open_port < 65535 else open_port - 1
        t = await fleet.create_task(world.ws, OP, aid, "net.port_scan", {"host": "127.0.0.1", "ports": [open_port, closed_port]})
        assert t["status"] == "queued"
        await harness.cycle(ag)
        done = await fleet.get_task(world.ws, OP, t["task_id"])
        assert done["status"] == "succeeded", (done["error"], done.get("result"))
        results = {r["port"]: r["open"] for r in done["result"]["output"]["results"]}
        assert results[open_port] is True
        assert done["result"]["output"]["open_count"] == 1
    finally:
        listener.close()


async def test_port_scan_target_outside_campaign_scope_is_recorded_not_blocked(world, fleet, keys, harness):
    """Product decision: campaign scope for a net.* TARGET is advisory (Cobalt-Strike/BloodHound trust model) -- recorded, never blocking. The policy
    network allowlist (set by an administrator, not the operator) still hard-blocks."""
    await register_catalog(fleet, world.ws, keys)
    pol = await fleet.create_policy(world.ws, LEAD, world.cid, "scan-policy", policy_body(fl_caps=("net.port_scan",), allow=["127.0.0.1"]), 30)
    await fleet.assign_policy(world.ws, LEAD, pol["policy_id"])
    harness.release_keys = [keys.rel_pem]
    ag, aid = await harness.enrolled_agent(world)
    await harness.cycle(ag)
    # 127.0.0.1 is on the policy allowlist but matches no campaign scope rule (world's scope is *.example.com)
    t = await fleet.create_task(world.ws, OP, aid, "net.port_scan", {"host": "127.0.0.1", "ports": [80]})
    assert t["status"] == "queued"
    events = (await fleet.fleet_audit(world.ws, LEAD))["items"]
    warned = [e for e in events if (e.get("event_type") or e.get("event")) == "fleet.task.scope_checked"]
    assert warned and warned[-1]["result"] == "warning" and "default deny" in warned[-1]["payload"]["reason"]


async def test_port_scan_is_refused_outside_the_allowlist(world, fleet, keys, harness):
    await register_catalog(fleet, world.ws, keys)
    pol = await fleet.create_policy(world.ws, LEAD, world.cid, "scan-policy", policy_body(fl_caps=("agent.self_test", "net.port_scan"), allow=["127.0.0.1"]), 30)
    await fleet.assign_policy(world.ws, LEAD, pol["policy_id"])
    harness.release_keys = [keys.rel_pem]
    ag, aid = await harness.enrolled_agent(world)
    await harness.cycle(ag)
    with pytest.raises(IntelligenceError) as e:
        await fleet.create_task(world.ws, OP, aid, "net.port_scan", {"host": "203.0.113.9", "ports": [80]})      # not on the allowlist
    assert e.value.status_code == 403


async def test_port_scan_schema_rejects_too_many_ports_and_arbitrary_properties(world, fleet, keys, harness):
    await register_catalog(fleet, world.ws, keys)
    pol = await fleet.create_policy(world.ws, LEAD, world.cid, "scan-policy", policy_body(fl_caps=("net.port_scan",), allow=["127.0.0.1"]), 30)
    await fleet.assign_policy(world.ws, LEAD, pol["policy_id"])
    harness.release_keys = [keys.rel_pem]
    ag, aid = await harness.enrolled_agent(world)
    await harness.cycle(ag)
    with pytest.raises(IntelligenceError) as e:
        await fleet.create_task(world.ws, OP, aid, "net.port_scan", {"host": "127.0.0.1", "ports": list(range(1, 25))})    # over maxItems (20)
    assert e.value.status_code == 422
    with pytest.raises(IntelligenceError) as e:
        await fleet.create_task(world.ws, OP, aid, "net.port_scan", {"host": "127.0.0.1", "ports": [80], "command": "id"})  # no command-like parameter
    assert e.value.status_code == 422
