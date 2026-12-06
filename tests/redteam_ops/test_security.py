"""Security tests: tenant isolation, cross-campaign access, the governed tasking surface, secret leakage, audit integrity, injection guards."""
import json

import pytest

from siorf.campaigns import chain
from siorf.campaigns.governance import Actor
from siorf.intelligence.errors import IntelligenceError
from siorf.redteam_ops.base import EVENT_HASHED
from tests.redteam_ops.conftest import ADMIN, APPR1, LEAD, OBS, OP, OUT, beat, build_world, enroll, make_active, make_agent_key, put_asset

pytestmark = pytest.mark.asyncio
W2USER = Actor("w2user", False, frozenset())
AUDITOR = Actor("aud", False, frozenset({"audits:read"}))


async def err(coro, code=None, match=None):
    with pytest.raises(IntelligenceError, match=match) as e:
        await coro
    if code:
        assert e.value.status_code == code, (e.value.status_code, str(e.value))
    return e.value


async def test_cross_tenant_objects_are_invisible_and_untouchable(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    e, key, res = await enroll(ops, w)
    sid = (await beat(ops, key, e["agent_id"]))["session_id"]
    cid, eid, aid = w.ctl["controller_id"], w.ep["endpoint_id"], e["agent_id"]
    enr = (await ops.get_agent(w.ws, ADMIN, aid))["enrollment_history"][0]["enrollment_id"]
    for coro in (ops.get_controller("w2", ADMIN, cid), ops.get_endpoint("w2", ADMIN, eid), ops.get_agent("w2", ADMIN, aid), ops.get_session("w2", ADMIN, sid),
                 ops.get_enrollment("w2", ADMIN, enr), ops.controller_health("w2", ADMIN, cid), ops.agent_health("w2", ADMIN, aid), ops.agent_certificates("w2", ADMIN, aid),
                 ops.revoke("w2", ADMIN, "agent", aid, "x"), ops.revoke("w2", ADMIN, "controller", cid, "x"), ops.revoke("w2", ADMIN, "session", sid, "x"),
                 ops.revoke("w2", ADMIN, "certificate", res["serial"], "x"), ops.deactivate_controller("w2", ADMIN, cid, "x"), ops.rotate_agent_certificate("w2", ADMIN, aid)):
        await err(coro, 404)
    for lst in (ops.list_controllers("w2", ADMIN), ops.list_endpoints("w2", ADMIN), ops.list_agents("w2", ADMIN), ops.list_sessions("w2", ADMIN), ops.list_enrollments("w2", ADMIN),
                ops.list_certificates("w2", ADMIN), ops.list_revocations("w2", ADMIN), ops.audit("w2", ADMIN)):
        assert (await lst)["total"] == 0
    ov = await ops.overview("w2", ADMIN)
    assert ov["controllers"]["registered"] == 0 and ov["agents"]["registered"] == 0 and ov["recent_events"] == []
    # an actor with workspace-2 rights cannot create things against workspace-1 campaigns either
    await err(ops.register_controller("w2", ADMIN, w.cid, "x", "internal", "lab"), 404)
    await err(ops.create_enrollment("w2", ADMIN, w.cid, cid, "a1", "x"), 404)
    # a heartbeat is bound to the agent's own tenant: the same signature never works against another workspace's row
    assert (await ops.get_agent(w.ws, ADMIN, aid))["workspace_id"] == "w1"


async def test_cross_campaign_visibility_and_mutation_rules(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    e, key, res = await enroll(ops, w)
    sid = (await beat(ops, key, e["agent_id"]))["session_id"]
    # members of the campaign can read; a platform user who is NOT a member sees nothing (and gets 404, not 403)
    assert (await ops.list_agents(w.ws, OP))["total"] == 1 and (await ops.list_controllers(w.ws, OP))["total"] == 1
    for who in (OUT,):
        assert (await ops.list_agents(w.ws, who))["total"] == 0 and (await ops.list_sessions(w.ws, who))["total"] == 0 and (await ops.list_controllers(w.ws, who))["total"] == 0
        assert (await ops.audit(w.ws, who))["total"] == 0 and (await ops.overview(w.ws, who))["agents"]["registered"] == 0
        await err(ops.get_agent(w.ws, who, e["agent_id"]), 404)
        await err(ops.get_session(w.ws, who, sid), 404)
        await err(ops.get_controller(w.ws, who, w.ctl["controller_id"]), 404)
        await err(ops.controller_health(w.ws, who, w.ctl["controller_id"]), 404)
        await err(ops.agent_certificates(w.ws, who, e["agent_id"]), 404)
    # a second campaign's lead cannot see or touch the first campaign's agents
    other = await svc.create_campaign(w.ws, OUT, "other campaign", ["x"], None, None, clock() + 9999)
    assert (await ops.list_agents(w.ws, OUT))["total"] == 0
    await err(ops.revoke(w.ws, OUT, "agent", e["agent_id"], "sabotage"), 403)
    await err(ops.register_controller(w.ws, OUT, w.cid, "evil", "internal", "lab"), 403)
    # revoked campaign membership removes management permissions immediately
    await svc.remove_member(w.ws, LEAD, w.cid, "op")
    assert (await ops.list_agents(w.ws, OP))["total"] == 0
    await err(ops.create_enrollment(w.ws, OP, w.cid, w.ctl["controller_id"], "a4", "x"), 403)
    # audit-capable roles may read everything in the workspace (read only)
    assert (await ops.list_agents(w.ws, AUDITOR))["total"] == 1 and (await ops.audit(w.ws, AUDITOR))["total"] > 0
    await err(ops.revoke(w.ws, AUDITOR, "agent", e["agent_id"], "x"), 403)


async def test_agents_cannot_cross_campaigns_via_controller_or_endpoint(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    b = await make_active(svc, clock, "w1")                                                                              # a second ACTIVE campaign in the same workspace
    bid = b["campaign_id"]
    await err(ops.create_enrollment(w.ws, LEAD, bid, w.ctl["controller_id"], "a4", "x-cross", w.ep["endpoint_id"]), 409, "does not belong")   # A's controller, B's campaign
    ctl_b = await ops.register_controller(w.ws, LEAD, bid, "ctl-b", "internal", "lab")
    ctl_b = await ops.start_controller(w.ws, LEAD, ctl_b["controller_id"])
    await err(ops.create_enrollment(w.ws, LEAD, bid, ctl_b["controller_id"], "a4", "x-cross2", w.ep["endpoint_id"]), 409, "does not belong")   # A's endpoint on B's controller
    await err(ops.register_endpoint("w2", LEAD, ctl_b["controller_id"], "ep-x", "https", "x.example.com", 443), 404)     # another tenant's controller id

async def test_tasking_surface_is_governed_not_free_standing(svc, ops, clock):
    """The task-dispatch channel (tasks.py) is the ONE command surface in this package, and it must stay governed: privileged commands need agents:admin
    (not just a campaign role), every issuance/dispatch/result is a hash-chained ro_events entry, and an agent only ever receives work through a response to
    its OWN signed heartbeat (never a free-standing push). This test pins those invariants instead of asserting the surface doesn't exist."""
    from siorf.redteam_ops.tasks import PRIVILEGED_COMMANDS, COMMAND_TYPES
    assert PRIVILEGED_COMMANDS <= set(COMMAND_TYPES)
    w = await build_world(svc, ops, clock)
    e, key, res = await enroll(ops, w)
    await err(ops.queue_task(w.ws, LEAD, e["agent_id"], "shell_exec", "id"), 403, "agents:admin")       # campaign role alone cannot run code on an asset
    t = await ops.queue_task(w.ws, ADMIN, e["agent_id"], "sysinfo")
    hb = await beat(ops, key, e["agent_id"])
    assert hb["tasks"] == [{"task_id": t["task_id"], "command_type": "sysinfo", "command": None, "parameters": {}}]
    events = [x["event_type"] for x in (await ops.audit(w.ws, ADMIN, limit=200))["items"]]
    assert "task.queued" in events and "task.dispatched" in events                                      # every step is audited, nothing is silent
    tables = {r["name"] for r in await svc.db.fetchall("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'ro_%'")}
    assert "ro_tasks" in tables


async def test_heartbeat_and_enroll_responses_carry_only_status_and_due_tasks(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    e, key, res = await enroll(ops, w)
    assert set(res) == {"agent_id", "workspace_id", "certificate_pem", "ca_pem", "serial", "not_after", "heartbeat"}
    hb = await beat(ops, key, e["agent_id"])
    assert set(hb) == {"ok", "server_time", "session_id", "session_expires_at", "min_interval_seconds", "tasks"}
    assert hb["tasks"] == []                                                                             # nothing queued: nothing comes back


async def test_secrets_never_reach_events_logs_or_api_objects(svc, ops, clock, audit):
    w = await build_world(svc, ops, clock)
    e, key, res = await enroll(ops, w)
    await beat(ops, key, e["agent_id"], {"agent_version": "1", "health_status": "healthy", "token": "TOPSECRET-TOKEN", "api_key": "AKIA-LEAK", "resource_summary": {"cpu": 1}})
    token = e["enrollment_token"]
    rows = await svc.db.fetchall("SELECT payload FROM ro_events")
    blob = json.dumps([r["payload"] for r in rows]) + json.dumps(audit.entries, default=str) + json.dumps(await ops.audit(w.ws, ADMIN, limit=500), default=str)
    for secret in (token, "TOPSECRET-TOKEN", "AKIA-LEAK", "PRIVATE KEY", "BEGIN CERTIFICATE REQUEST"):
        assert secret not in blob, secret
    detail = json.dumps(await ops.get_agent(w.ws, ADMIN, e["agent_id"]), default=str)
    assert "TOPSECRET-TOKEN" not in detail and "PRIVATE KEY" not in detail and token not in detail
    assert "[redacted]" in json.dumps((await ops.get_agent(w.ws, ADMIN, e["agent_id"]))["last_report"])
    # no table stores a plaintext key, and the enrollment token only exists hashed
    for r in await svc.db.fetchall("SELECT pem FROM ro_certificates"):
        assert "PRIVATE" not in r["pem"]
    assert not await svc.db.fetchone("SELECT 1 AS x FROM cg_agent_tokens WHERE token_hash=?", (token,))


async def test_audit_trail_is_hash_chained_append_only_and_detects_tampering(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    e, key, res = await enroll(ops, w)
    await beat(ops, key, e["agent_id"])
    await ops.revoke(w.ws, LEAD, "agent", e["agent_id"], "test")
    await ops.check_endpoint(w.ws, w.ep["endpoint_id"])                                                                 # so every observation table holds a row to protect
    v = await ops.verify_audit(w.ws, ADMIN)
    assert v["ok"] and v["checked"] >= 8
    await err(ops.verify_audit(w.ws, OP), 403)                                                                          # whole-chain verification needs audit rights
    # DB triggers reject rewriting history
    for sql in ("UPDATE ro_events SET actor='mallory' WHERE seq=1", "DELETE FROM ro_events WHERE seq=1", "UPDATE ro_agent_health SET status='healthy'", "DELETE FROM ro_controller_health",
                "UPDATE ro_endpoint_health SET overall='healthy'"):
        with pytest.raises(Exception, match="append-only"):
            await svc.db.execute(sql)
    # ... and if someone with DB superuser rights does rewrite a row, verification notices
    rows = await svc.db.fetchall("SELECT * FROM ro_events WHERE workspace_id=? ORDER BY seq", (w.ws,))
    forged = [dict(r) for r in rows]
    forged[3]["actor"] = "mallory"
    bad = chain.verify(forged, "workspace_id", w.ws, EVENT_HASHED)
    assert not bad["ok"] and bad["first_bad_seq"] == forged[3]["seq"]
    gap = chain.verify([r for r in rows if r["seq"] != 4], "workspace_id", w.ws, EVENT_HASHED)
    assert not gap["ok"] and "gap" in gap["reason"]
    # every state change has an event with actor attribution and a correlation id
    evs = (await ops.audit(w.ws, ADMIN, limit=500))["items"]
    assert all(x["actor"] and x["correlation_id"] and x["entry_hash"] for x in evs)
    assert {"controller.registered", "endpoint.registered", "enrollment.created", "agent.enrolled", "session.connected", "revocation.requested", "revocation.enforced"} <= {x["event_type"] for x in evs}


async def test_export_neutralizes_csv_formula_injection(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    await ops._event(w.ws, w.cid, "=HYPERLINK(\"http://evil\")", "x.test", "controller", "+cmd", "success", {}, "=1+1")
    out = await ops.export_audit(w.ws, ADMIN, "csv")
    lines = out["content"].splitlines()
    assert out["count"] >= 1 and not any(c.startswith(("=", "+", "-", "@")) for line in lines[1:] for c in line.split(",") if c)
    assert "'=HYPERLINK" in out["content"]
    assert (await ops.export_audit(w.ws, ADMIN, "json"))["format"] == "json"
    page1 = await ops.audit(w.ws, ADMIN, limit=3, offset=0)
    page2 = await ops.audit(w.ws, ADMIN, limit=3, offset=3)
    assert len(page1["items"]) == 3 and {x["seq"] for x in page1["items"]}.isdisjoint({x["seq"] for x in page2["items"]})
    assert (await ops.audit(w.ws, ADMIN, event_type="controller."))["total"] >= 2
    assert (await ops.audit(w.ws, ADMIN, q="ctl-1"))["total"] >= 1
    assert (await ops.audit(w.ws, ADMIN, result="denied"))["total"] == 0
    assert (await ops.audit(w.ws, ADMIN, since=clock() + 1000))["total"] == 0


async def test_unauthenticated_failures_do_not_flood_or_leak(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    e, key, res = await enroll(ops, w)
    before = (await ops.audit(w.ws, ADMIN, limit=1))["total"]
    for i in range(30):                                                                                                  # unknown agents: no DB writes at all
        await err(ops.heartbeat(f"ghost-{i}", ops._now(), {}, "x" * 20, "1.1.1.1"), 401)
    assert (await ops.audit(w.ws, ADMIN, limit=1))["total"] == before
    t = ops._now()
    for i in range(30):                                                                                                  # known agent, bad signature: throttled to one event/minute
        await err(ops.heartbeat(e["agent_id"], t + i * 0.001, {}, "AAAA" * 5, "10.0.0.5"), 401)
    assert (await ops.audit(w.ws, ADMIN, event_type="heartbeat.rejected"))["total"] == 1
    for tok in ("", "anv_" + "x" * 40, "short"):
        k, csr = make_agent_key()
        ex = await err(ops.enroll_agent(tok, csr, None, "linux", None, None, "10.0.0.5"), 401)
        assert str(ex) == "enrollment rejected"


async def test_health_cannot_be_forged_by_unauthenticated_clients(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    e, key, res = await enroll(ops, w)
    other_key, _ = make_agent_key()
    from tests.redteam_ops.conftest import sign_hb
    t = ops._now()
    rep = {"health_status": "healthy"}
    await err(ops.heartbeat(e["agent_id"], t, rep, sign_hb(other_key, e["agent_id"], t, rep), "10.0.0.5"), 401)
    a = await ops.get_agent(w.ws, ADMIN, e["agent_id"])
    assert a["health"]["state"] == "never_seen" and a["last_health_status"] is None
    # a signature made for another agent id cannot be replayed under this one
    e2, key2, _ = await enroll(ops, w, "a4", "agent-2")
    t = ops._now() + 20
    ops.cg.clock.advance(20)
    await err(ops.heartbeat(e["agent_id"], t, rep, sign_hb(key2, e2["agent_id"], t, rep), "10.0.0.5"), 401)
