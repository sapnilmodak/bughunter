"""Task dispatch channel: queueing, heartbeat-pull dispatch, signed result reporting and the governance checks that gate all of it."""
import base64
import hashlib
import json

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from siorf.intelligence.errors import IntelligenceError
from tests.redteam_ops.conftest import ADMIN, LEAD, OBS, OUT, beat, build_world, enroll, make_agent_key

pytestmark = pytest.mark.asyncio


async def err(coro, code=None, match=None):
    with pytest.raises(IntelligenceError, match=match) as e:
        await coro
    if code:
        assert e.value.status_code == code, (e.value.status_code, str(e.value))
    return e.value


def sign_result(key, task_id, status, result):
    from siorf.redteam_ops.tasks import task_result_message
    digest = hashlib.sha256(json.dumps(result, sort_keys=True, default=str).encode()).hexdigest()
    return base64.b64encode(key.sign(task_result_message(task_id, status, digest), ec.ECDSA(hashes.SHA256()))).decode()


async def test_queue_dispatch_and_report_result_round_trip(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    e, key, res = await enroll(ops, w)
    aid = e["agent_id"]
    t = await ops.queue_task(w.ws, LEAD, aid, "sysinfo")
    assert t["status"] == "QUEUED" and t["command_type"] == "sysinfo"
    r = await beat(ops, key, aid)
    assert r["tasks"] == [{"task_id": t["task_id"], "command_type": "sysinfo", "command": None, "parameters": {}}]
    got = await ops.get_task(w.ws, ADMIN, t["task_id"])
    assert got["status"] == "DISPATCHED" and got["dispatched_at"] is not None
    sig = sign_result(key, t["task_id"], "COMPLETED", {"hostname": "box-1"})
    out = await ops.report_task_result(aid, t["task_id"], "COMPLETED", {"hostname": "box-1"}, sig)
    assert out == {"ok": True}
    done = await ops.get_task(w.ws, ADMIN, t["task_id"])
    assert done["status"] == "COMPLETED" and done["result"] == {"hostname": "box-1"} and done["result_status"] == "COMPLETED"
    events = [x["event_type"] for x in (await ops.audit(w.ws, ADMIN, limit=200))["items"]]
    assert "task.queued" in events and "task.dispatched" in events and "task.result_reported" in events


async def test_privileged_commands_need_agents_admin_not_just_a_campaign_role(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    e, key, res = await enroll(ops, w)
    await err(ops.queue_task(w.ws, LEAD, e["agent_id"], "shell_exec", "whoami"), 403, "agents:admin")
    t = await ops.queue_task(w.ws, ADMIN, e["agent_id"], "shell_exec", "whoami")
    assert t["command"] == "whoami"


async def test_queue_task_requires_campaign_role_and_active_campaign(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    e, key, res = await enroll(ops, w)
    await err(ops.queue_task(w.ws, OBS, e["agent_id"], "sysinfo"), 403)
    await err(ops.queue_task(w.ws, OUT, e["agent_id"], "sysinfo"), 404)         # not a workspace member: visibility hides it (404, not 403)
    await svc.suspend(w.ws, LEAD, w.cid, "incident")
    await err(ops.queue_task(w.ws, ADMIN, e["agent_id"], "sysinfo"), 409)


async def test_queue_task_requires_an_enrolled_agent(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    pending = await ops.create_enrollment(w.ws, LEAD, w.cid, w.ctl["controller_id"], "a4", "agent-pending", w.ep["endpoint_id"], 600)
    await err(ops.queue_task(w.ws, LEAD, pending["agent_id"], "sysinfo"), 409, "only enrolled agents")
    await err(ops.queue_task(w.ws, LEAD, "ghost-agent", "sysinfo"), 404)


async def test_agent_asset_leaving_scope_is_recorded_not_blocked(svc, ops, clock):
    """Product decision: whether the agent's own asset is still in the campaign's declared scope is advisory (Cobalt-Strike/BloodHound trust model) --
    recorded, never blocking."""
    w = await build_world(svc, ops, clock)
    e, key, res = await enroll(ops, w)
    await svc.db.execute("UPDATE cg_scope SET removed_at=1.0 WHERE campaign_id=? AND kind='include'", (w.cid,))
    t = await ops.queue_task(w.ws, LEAD, e["agent_id"], "sysinfo")
    assert t["status"] == "QUEUED"
    warned = (await ops.audit(w.ws, ADMIN, event_type="task.scope_warning"))["items"]
    assert len(warned) == 1 and warned[0]["result"] == "warning" and "outside the campaign scope" in warned[0]["payload"]["reason"]


async def test_outstanding_task_limit(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    e, key, res = await enroll(ops, w)
    for _ in range(20):
        await ops.queue_task(w.ws, LEAD, e["agent_id"], "sysinfo")
    await err(ops.queue_task(w.ws, LEAD, e["agent_id"], "sysinfo"), 409, "outstanding tasks")


async def test_task_result_rejects_unsigned_or_mismatched_reports(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    e, key, res = await enroll(ops, w)
    aid = e["agent_id"]
    t = await ops.queue_task(w.ws, LEAD, aid, "sysinfo")
    await beat(ops, key, aid)
    other_key, _ = make_agent_key()
    bad_sig = sign_result(other_key, t["task_id"], "COMPLETED", {"x": 1})
    await err(ops.report_task_result(aid, t["task_id"], "COMPLETED", {"x": 1}, bad_sig), 401)
    good_sig = sign_result(key, t["task_id"], "COMPLETED", {"x": 1})
    await err(ops.report_task_result(aid, t["task_id"], "COMPLETED", {"x": 2}, good_sig), 401)          # result tampered after signing
    await err(ops.report_task_result(aid, "no-such-task", "COMPLETED", {"x": 1}, good_sig), 401)
    assert (await ops.report_task_result(aid, t["task_id"], "COMPLETED", {"x": 1}, good_sig)) == {"ok": True}
    await err(ops.report_task_result(aid, t["task_id"], "COMPLETED", {"x": 1}, good_sig), 401)          # not DISPATCHED any more


async def test_task_expires_if_never_picked_up_and_can_be_cancelled(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    e, key, res = await enroll(ops, w)
    aid = e["agent_id"]
    t = await ops.queue_task(w.ws, LEAD, aid, "sysinfo", ttl_seconds=60)
    clock.advance(120)
    r = await beat(ops, key, aid, advance=0)
    assert r["tasks"] == []
    assert (await ops.get_task(w.ws, ADMIN, t["task_id"]))["status"] == "EXPIRED"
    t2 = await ops.queue_task(w.ws, LEAD, aid, "sysinfo")
    cancelled = await ops.cancel_task(w.ws, LEAD, t2["task_id"], "not needed")
    assert cancelled["status"] == "CANCELLED"
    await err(ops.cancel_task(w.ws, LEAD, t2["task_id"], "again"), 409)


async def test_list_tasks_is_tenant_and_visibility_scoped(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    e, key, res = await enroll(ops, w)
    await ops.queue_task(w.ws, LEAD, e["agent_id"], "sysinfo")
    assert (await ops.list_tasks(w.ws, ADMIN))["total"] == 1
    assert (await ops.list_tasks(w.ws, OUT))["total"] == 0
