"""Background identity tasks: progress, idempotency, quota, retries, dead-letter, timeout, cancellation, recovery, tenant isolation."""
import asyncio
import time

import pytest

from siorf.identity import tasks as tk
from siorf.intelligence.errors import IntelligenceError
from tests.identity.fixtures import aws_doc

pytestmark = pytest.mark.asyncio


async def connector(svc, ws="w1", name="aws-t"):
    return (await svc.create_connector(ws, "aws", name, "import", None, {}, None, "alice"))["connector_id"]


async def test_collect_then_analyze_tasks_complete_in_the_background(svc):
    cid = await connector(svc)
    t = await svc.submit_task("w1", "collect", {"connector_id": cid, "payload": aws_doc()}, "alice")
    assert t["status"] in ("queued", "running", "completed") and "payload" not in t["params"]                  # the (large) document is never echoed back
    await svc.wait_idle()
    done = await svc.get_task("w1", t["task_id"])
    assert done["status"] == "completed" and done["result"]["counts"]["nodes"] > 10 and done["attempts"] == 1 and done["completed_at"]
    a = await svc.submit_task("w1", "analyze", {}, "alice")
    await svc.wait_idle()
    res = await svc.get_task("w1", a["task_id"])
    assert res["status"] == "completed" and res["result"]["paths"] > 0
    b = await svc.submit_task("w1", "blast", {"start": "arn:aws:iam::111122223333:user/alice"}, "alice")
    s = await svc.submit_task("w1", "simulate", {"changes": [{"op": "remove_membership", "member": "arn:aws:iam::111122223333:user/alice", "group": "arn:aws:iam::111122223333:group/Developers"}]}, "alice")
    await svc.wait_idle()
    assert (await svc.get_task("w1", b["task_id"]))["status"] == "completed" and (await svc.get_task("w1", s["task_id"]))["result"]["live_systems_modified"] is False
    assert len(await svc.list_tasks("w1")) == 4 and len(await svc.list_tasks("w1", status="completed")) == 4


async def test_permanent_errors_fail_without_retry_and_unknown_kinds_are_rejected(svc):
    cid = await connector(svc)
    t = await svc.submit_task("w1", "collect", {"connector_id": cid, "payload": {"hello": "world"}}, "alice")
    await svc.wait_idle()
    r = await svc.get_task("w1", t["task_id"])
    assert r["status"] == "failed" and r["attempts"] == 1 and "not an IAM authorization-details export" in r["error"]      # bad data is not retried
    with pytest.raises(IntelligenceError):
        await svc.submit_task("w1", "format_disk", {}, "alice")
    with pytest.raises(IntelligenceError) as e:
        await svc.submit_task("w1", "collect", {"connector_id": "nope"}, "alice")
    assert e.value.status_code == 404


async def test_idempotency_key_replays_and_quota_limits_active_tasks(svc, monkeypatch):
    monkeypatch.setattr(type(svc), "_spawn", lambda self, tid: None)                                           # keep tasks queued so they count as active
    a = await svc.submit_task("w1", "analyze", {}, "alice", "k1")
    again = await svc.submit_task("w1", "analyze", {}, "alice", "k1")
    assert again["task_id"] == a["task_id"] and again["replayed"] is True
    await svc.submit_task("w1", "analyze", {}, "alice", "k2")
    await svc.submit_task("w1", "analyze", {}, "alice", "k3")
    with pytest.raises(IntelligenceError) as e:
        await svc.submit_task("w1", "analyze", {}, "alice", "k4")
    assert e.value.status_code == 429 and "limit 3" in str(e.value)
    await svc.submit_task("w2", "analyze", {}, "bob", "k1")                                                    # quota is per workspace


async def test_queued_task_cancels_immediately_and_terminal_tasks_cannot_be_cancelled(svc, monkeypatch):
    monkeypatch.setattr(type(svc), "_spawn", lambda self, tid: None)
    t = await svc.submit_task("w1", "analyze", {}, "alice")
    c = await svc.cancel_task("w1", t["task_id"], "alice")
    assert c["status"] == "cancelled" and c["cancel_requested"]
    with pytest.raises(IntelligenceError) as e:
        await svc.cancel_task("w1", t["task_id"], "alice")
    assert e.value.status_code == 409
    await svc._run_task(t["task_id"])                                                                          # a cancelled task never starts
    assert (await svc.get_task("w1", t["task_id"]))["attempts"] == 0


async def test_running_task_is_cancelled_at_the_next_stage_boundary(svc, monkeypatch):
    started = asyncio.Event()

    async def slow(self, kind, ws, params, actor, cancel):
        started.set()
        while not await cancel():
            await asyncio.sleep(0.01)
        raise tk.TaskCancelled()
    monkeypatch.setattr(type(svc), "_execute", slow)
    t = await svc.submit_task("w1", "analyze", {}, "alice")
    await asyncio.wait_for(started.wait(), 5)
    assert (await svc.cancel_task("w1", t["task_id"], "alice"))["cancel_requested"]
    await svc.wait_idle()
    r = await svc.get_task("w1", t["task_id"])
    assert r["status"] == "cancelled" and "partial results were discarded" in r["error"]


async def test_cancelled_analysis_persists_nothing(svc):
    cid = await connector(svc)
    await svc.collect("w1", cid, aws_doc(), "alice")

    async def cancel():
        return True
    with pytest.raises(tk.TaskCancelled):
        await svc.analyze("w1", None, None, "alice", cancel=cancel)
    assert (await svc.list_paths("w1"))["total"] == 0 and (await svc.list_findings("w1"))["total"] == 0           # nothing was written


async def test_cancelled_blast_and_simulation_persist_nothing(svc, db):
    cid = await connector(svc)
    await svc.collect("w1", cid, aws_doc(), "alice")

    async def cancel():
        return True
    change = {"op": "remove_membership", "member": "arn:aws:iam::111122223333:user/alice", "group": "arn:aws:iam::111122223333:group/Developers"}
    for call in (svc._execute("blast", "w1", {"start": "arn:aws:iam::111122223333:user/alice"}, "alice", cancel),
                 svc._execute("simulate", "w1", {"changes": [change]}, "alice", cancel)):
        with pytest.raises(tk.TaskCancelled):
            await call
    for table in ("id_blast", "id_simulations"):
        assert (await db.fetchone(f"SELECT COUNT(*) AS c FROM {table}"))["c"] == 0


async def test_recently_started_task_of_a_dead_process_is_recovered_by_its_stale_heartbeat(svc, db):
    now = time.time()
    for tid, beat in (("t-dead", now - tk.STALE_HEARTBEAT_S - 5), ("t-alive", now)):      # both started seconds ago
        await db.execute("INSERT INTO id_tasks (task_id,workspace_id,kind,status,params,progress,attempts,max_attempts,cancel_requested,created_by,created_at,started_at) VALUES (?,'w1','analyze','running','{}',?,1,3,0,'x',?,?)",
                         (tid, '{"stage": "running", "heartbeat": %f}' % beat, now - 100, now - 100))
    await svc.ensure_schema()
    assert (await svc.get_task("w1", "t-dead"))["status"] == "failed"
    assert (await svc.get_task("w1", "t-alive"))["status"] == "running"


async def test_running_task_keeps_its_heartbeat_fresh(svc, monkeypatch):
    monkeypatch.setattr(tk, "HEARTBEAT_S", 0.02)
    release = asyncio.Event()

    async def slow(self, kind, ws, params, actor, cancel):
        await release.wait()
        return {"ok": True}
    monkeypatch.setattr(type(svc), "_execute", slow)
    t = await svc.submit_task("w1", "analyze", {}, "alice")
    await asyncio.sleep(0.1)
    first = (await svc.get_task("w1", t["task_id"]))["progress"]["heartbeat"]
    await asyncio.sleep(0.1)
    assert (await svc.get_task("w1", t["task_id"]))["progress"]["heartbeat"] > first
    release.set()
    await svc.wait_idle()
    assert (await svc.get_task("w1", t["task_id"]))["status"] == "completed"


async def test_transient_failures_retry_then_succeed_or_dead_letter(svc, monkeypatch):
    monkeypatch.setattr(tk, "BACKOFF_S", (0.0, 0.0))
    calls = {"n": 0}

    async def flaky(self, kind, ws, params, actor, cancel):
        calls["n"] += 1
        if calls["n"] < 2:
            raise RuntimeError("temporary backend error")
        return {"ok": True}
    monkeypatch.setattr(type(svc), "_execute", flaky)
    t = await svc.submit_task("w1", "analyze", {}, "alice")
    await svc.wait_idle()
    r = await svc.get_task("w1", t["task_id"])
    assert r["status"] == "completed" and r["attempts"] == 2

    async def broken(self, kind, ws, params, actor, cancel):
        raise RuntimeError("always broken")
    monkeypatch.setattr(type(svc), "_execute", broken)
    d = await svc.submit_task("w1", "analyze", {}, "alice")
    await svc.wait_idle()
    dead = await svc.get_task("w1", d["task_id"])
    assert dead["status"] == "dead" and dead["attempts"] == 3 and "dead-lettered after 3 attempts" in dead["error"]


async def test_timeout_is_a_retryable_failure_and_ends_dead(svc, monkeypatch):
    monkeypatch.setattr(tk, "BACKOFF_S", (0.0, 0.0))
    monkeypatch.setattr(tk, "TASK_TIMEOUT_S", 0.05)

    async def hang(self, kind, ws, params, actor, cancel):
        await asyncio.sleep(5)
    monkeypatch.setattr(type(svc), "_execute", hang)
    t = await svc.submit_task("w1", "analyze", {}, "alice")
    await svc.wait_idle(10)
    r = await svc.get_task("w1", t["task_id"])
    assert r["status"] == "dead" and "TimeoutError" in r["error"]


async def test_recover_marks_orphaned_running_tasks_failed_and_tasks_are_tenant_scoped(svc, db):
    await db.execute("INSERT INTO id_tasks (task_id,workspace_id,kind,status,params,attempts,max_attempts,cancel_requested,created_by,created_at,started_at) VALUES ('t-old','w1','analyze','running','{}',1,3,0,'x',1.0,1.0)")
    assert await svc.recover_tasks() == 1
    r = await svc.get_task("w1", "t-old")
    assert r["status"] == "failed" and "interrupted" in r["error"]
    with pytest.raises(IntelligenceError):
        await svc.get_task("w2", "t-old")                                                                      # another tenant cannot see it
    with pytest.raises(IntelligenceError):
        await svc.cancel_task("w2", "t-old", "bob")
    cid = await connector(svc, "w1")
    with pytest.raises(IntelligenceError) as e:
        await svc.submit_task("w2", "collect", {"connector_id": cid}, "bob")                                   # another tenant's connector
    assert e.value.status_code == 404
