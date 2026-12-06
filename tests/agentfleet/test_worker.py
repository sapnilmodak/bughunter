"""Fleet upkeep: unreported tasks expire, queued work that can no longer be authorized is closed, a failing step is reported and does not stop the others."""
import pytest

from siorf.agentfleet import workers
from tests.agentfleet.conftest import LEAD, OP

pytestmark = pytest.mark.asyncio


async def run(fleet):
    from siorf.agentfleet import service as fsvc
    fsvc._cache[id(fleet.db)] = fleet
    return await workers.run_once(fleet.db)


async def test_queue_is_settled_when_policy_is_revoked_or_agent_revoked(ready, fleet, harness):
    t1 = await fleet.create_task(ready.ws, OP, ready.agent_id, "agent.self_test", {})
    await fleet.revoke_policy(ready.ws, LEAD, ready.policy["policy_id"], "retired")
    out = await run(fleet)
    assert out["settle_queue"] == 1 and not out["errors"]
    done = await fleet.get_task(ready.ws, OP, t1["task_id"])
    assert done["status"] == "rejected" and "policy" in done["error"]
    assert (await run(fleet))["settle_queue"] == 0, "idempotent"


async def test_queue_of_an_agent_revoked_through_the_4b_api_is_cancelled_by_the_worker(ready, fleet, ops, harness):
    """The fleet facade cancels queued work when it revokes; revocation through the Phase 4B route bypasses the facade, so the worker closes the queue."""
    t = await fleet.create_task(ready.ws, OP, ready.agent_id, "agent.self_test", {})
    await ops.revoke(ready.ws, LEAD, "agent", ready.agent_id, "stolen")
    assert (await fleet.get_task(ready.ws, OP, t["task_id"]))["status"] == "queued"
    assert (await run(fleet))["settle_queue"] == 1
    assert (await fleet.get_task(ready.ws, OP, t["task_id"]))["status"] == "cancelled"


async def test_fleet_revocation_cancels_the_queue_immediately(ready, fleet, harness):
    t = await fleet.create_task(ready.ws, OP, ready.agent_id, "agent.self_test", {})
    res = await fleet.revoke_agent(ready.ws, LEAD, ready.agent_id, "stolen")
    assert res["open_tasks_cancelled"] == 1
    assert (await fleet.get_task(ready.ws, OP, t["task_id"]))["status"] == "cancelled"
    assert (await run(fleet))["settle_queue"] == 0


async def test_delivered_but_never_reported_task_expires_and_is_never_recorded_as_success(ready, fleet, harness):
    t = await fleet.create_task(ready.ws, OP, ready.agent_id, "agent.self_test", {})
    ready.agent.transport.down = False
    # deliver but drop the agent before it reports: simulate by delivering through the server only
    a = await fleet.db.fetchone("SELECT * FROM ro_agents WHERE agent_id=?", (ready.agent_id,))
    envs, _ = await fleet.tasks_for_delivery(ready.ws, a, {}, ready.agent.policy.current()["digest"], 5)
    assert len(envs) == 1
    harness.clock.advance(3600)
    out = await run(fleet)
    assert out["expire_tasks"] == 1
    done = await fleet.get_task(ready.ws, OP, t["task_id"])
    assert done["status"] == "expired" and not done.get("result")


async def test_a_failing_step_is_reported_and_the_other_step_still_runs(ready, fleet, monkeypatch):
    async def boom():
        raise RuntimeError("db down")
    monkeypatch.setattr(fleet, "expire_tasks", boom)
    out = await run(fleet)
    assert out["errors"] == ["expire_tasks: RuntimeError"] and out["settle_queue"] == 0
