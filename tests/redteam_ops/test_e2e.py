"""End-to-end (service level) walk of the whole Phase 4B story:

Approved campaign -> registered asset -> enrollment authorization -> agent identity registration -> authenticated session -> health monitoring -> certificate rotation ->
session revocation -> audit verification, plus the maintenance worker and metrics."""
import pytest

from siorf.redteam_ops.base import METRICS
from siorf.redteam_ops.workers import run_once
from tests.redteam_ops.conftest import ADMIN, LEAD, beat, build_world, enroll, make_agent_key

pytestmark = pytest.mark.asyncio


async def test_full_lifecycle(svc, ops, clock, prober):
    # 1. approved + active campaign with scope and ROE (Phase 4A), registered assets
    w = await build_world(svc, ops, clock)
    camp = await svc.get_campaign(w.ws, w.cid)
    assert camp["status"] == "active"
    # 2. controller READY (observed), endpoint active
    assert w.ctl["status"] == "READY" and w.ctl["observed_state"] == "reachable" and w.ep["status"] == "active"
    # 3. enrollment authorization -> 4. agent identity registration (certificate issued)
    e, key, enr = await enroll(ops, w)
    aid = e["agent_id"]
    assert (await ops.get_agent(w.ws, ADMIN, aid))["enrollment_status"] == "enrolled"
    # 5. authenticated session + 6. health monitoring
    hb = await beat(ops, key, aid, {"agent_version": "1.0.0", "health_status": "healthy", "resource_summary": {"cpu_pct": 2}})
    for _ in range(3):
        await beat(ops, key, aid, {"agent_version": "1.0.0", "health_status": "healthy", "resource_summary": {"cpu_pct": 4}})
    health = await ops.agent_health(w.ws, ADMIN, aid)
    assert len(health["history"]) == 4 and health["health"]["state"] == "online"
    ov = await ops.overview(w.ws, ADMIN)
    assert ov["sessions"]["connected"] == 1 and ov["agents"]["enrolled"] == 1 and ov["controllers"]["healthy"] == 1 and ov["enrollments"]["enrolled"] == 1
    assert ov["certificates"]["summary"]["valid"] == 1 and ov["recent_events"][0]["seq"] > 5
    # the worker keeps everything fresh: health checks run, nothing is broken
    out = await run_once(svc.db, ops)
    assert out["errors"] == [] and out["controllers_checked"] == 1 and out["endpoints_checked"] == 1
    assert (await ops.controller_health(w.ws, ADMIN, w.ctl["controller_id"]))["history"][0]["overall"] == "healthy"
    # controller degrades (endpoint TLS failing) -> the observation is stored and visible; the controller itself stays READY (it is the endpoint that is unhealthy)
    prober.tls_ok = False
    await run_once(svc.db, ops)
    hov = await ops.health_overview(w.ws, ADMIN)
    assert hov["endpoints"][0]["health_status"] == "unhealthy" and len(hov["controller_timeline"]) >= 2
    prober.tls_ok = True
    # 7. certificate rotation (new key, same identity), session re-bound
    rot = await ops.rotate_agent_certificate(w.ws, LEAD, aid, 600)
    key2, csr2 = make_agent_key()
    new = await ops.enroll_agent(rot["enrollment_token"], csr2, None, "linux", "1.0.1", "x86_64", "10.0.0.5")
    assert new["serial"] != enr["serial"]
    hb2 = await beat(ops, key2, aid)
    assert hb2["session_id"] != hb["session_id"]
    assert (await ops.get_session(w.ws, ADMIN, hb["session_id"]))["connection_status"] == "DISCONNECTED"
    # 8. session revocation, then agent revocation
    r1 = await ops.revoke(w.ws, LEAD, "session", hb2["session_id"], "operator terminated")
    assert r1["state"] == "REVOCATION_ENFORCED"
    hb3 = await beat(ops, key2, aid)                                                                                      # allowed: only the session was revoked
    r2 = await ops.revoke(w.ws, LEAD, "agent", aid, "end of engagement")
    assert r2["state"] == "REVOCATION_ENFORCED"
    assert (await ops.get_session(w.ws, ADMIN, hb3["session_id"]))["connection_status"] == "REVOKED"
    # 9. audit verification: the whole story is in one verifiable chain
    v = await ops.verify_audit(w.ws, ADMIN)
    assert v["ok"] and v["checked"] >= 18
    types = [x["event_type"] for x in reversed((await ops.audit(w.ws, ADMIN, limit=500))["items"])]
    order = ["controller.registered", "endpoint.registered", "enrollment.created", "agent.enrolled", "session.connected", "agent.rotation_requested", "agent.certificate_rotated",
             "revocation.requested", "revocation.enforced"]
    pos = [types.index(t) for t in order]
    assert pos == sorted(pos)
    ov = await ops.overview(w.ws, ADMIN)
    assert ov["agents"]["revoked"] == 1 and ov["sessions"]["connected"] == 0 and ov["revocations"]["REVOCATION_ENFORCED"] == 2


async def test_metrics_reflect_real_state(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    e, key, enr = await enroll(ops, w)
    await beat(ops, key, e["agent_id"])
    await ops.revoke(w.ws, LEAD, "agent", e["agent_id"], "x")
    await ops.refresh_metrics()
    if not METRICS.ok:
        pytest.skip("prometheus_client not installed")
    from prometheus_client import generate_latest
    text = generate_latest().decode()
    assert 'anaveshak_ops_controllers{status="READY"}' in text and 'anaveshak_ops_sessions{state="REVOKED"} 1.0' in text
    assert 'anaveshak_ops_enrollments_total{outcome="success"}' in text and 'anaveshak_ops_revocations_total{kind="agent",state="REVOCATION_ENFORCED"}' in text
    assert "anaveshak_ops_revocation_enforcement_seconds_count" in text


async def test_worker_is_idempotent_and_survives_failing_steps(svc, ops, clock, monkeypatch):
    w = await build_world(svc, ops, clock)
    e, key, _ = await enroll(ops, w)
    await beat(ops, key, e["agent_id"])
    a = await run_once(svc.db, ops)
    b = await run_once(svc.db, ops)
    assert a["errors"] == b["errors"] == []
    n = (await ops.audit(w.ws, ADMIN, limit=1))["total"]
    await run_once(svc.db, ops, health=False)
    assert (await ops.audit(w.ws, ADMIN, limit=1))["total"] == n                                                           # nothing to do -> no new events

    async def boom(*a, **k):
        raise RuntimeError("probe exploded")

    monkeypatch.setattr(ops, "check_controller", boom)
    out = await run_once(svc.db, ops)
    assert any("health_checks" in x and "probe exploded" in x for x in out["errors"])                                       # reported, other steps still ran
    assert out["revocations"] is not None
