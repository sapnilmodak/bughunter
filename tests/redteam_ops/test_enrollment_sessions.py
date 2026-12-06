"""Enrollment workflow, agent identity, inventory, authenticated sessions, heartbeat processing and the governance checks that gate all of it."""
import hashlib

import pytest
from cryptography import x509

from siorf.intelligence.errors import IntelligenceError
from siorf.redteam_ops import agents as ag
from siorf.redteam_ops.workers import run_once
from tests.redteam_ops.conftest import ADMIN, LEAD, OBS, OP, OUT, beat, build_world, enroll, make_agent_key, sign_hb

pytestmark = pytest.mark.asyncio


async def err(coro, code=None, match=None):
    with pytest.raises(IntelligenceError, match=match) as e:
        await coro
    if code:
        assert e.value.status_code == code, (e.value.status_code, str(e.value))
    return e.value


async def test_enrollment_workflow_end_to_end(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    e = await ops.create_enrollment(w.ws, LEAD, w.cid, w.ctl["controller_id"], "a1", "agent-1", w.ep["endpoint_id"], 600)
    assert e["status"] == "pending" and e["enrollment_token"].startswith("anv_")
    row = await svc.db.fetchone("SELECT token_hash FROM cg_agent_tokens WHERE agent_id=?", (e["agent_id"],))
    assert e["enrollment_token"] not in row["token_hash"] and len(row["token_hash"]) == 64                  # only a hash is stored
    inv = await ops.list_agents(w.ws, ADMIN)
    assert inv["items"][0]["enrollment_status"] == "pending" and inv["items"][0]["health"]["state"] == "awaiting_enrollment"
    key, csr = make_agent_key()
    res = await ops.enroll_agent(e["enrollment_token"], csr, "edge-host", "Linux", "1.0.0", "arm64", "10.0.0.7")
    cert = x509.load_pem_x509_certificate(res["certificate_pem"].encode())
    assert cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)[0].value == e["agent_id"]      # identity comes from the server, not the CSR
    a = await ops.get_agent(w.ws, ADMIN, e["agent_id"])
    assert a["enrollment_status"] == "enrolled" and a["operating_system"] == "Linux" and a["architecture"] == "arm64" and a["asset_id"] == "a1"
    assert a["controller_id"] == w.ctl["controller_id"] and a["endpoint_id"] == w.ep["endpoint_id"] and a["certificate"]["state"] == "valid"
    assert a["health"]["state"] == "never_seen"                                                            # registration alone is not health
    assert a["enrollment_history"][0]["status"] == "enrolled" and len(a["certificates"]) == 1
    inv_cert = (await ops.list_certificates(w.ws, ADMIN, purpose="agent_client"))["items"]
    assert len(inv_cert) == 1 and inv_cert[0]["bound_to_id"] == e["agent_id"] and inv_cert[0]["state"] == "valid"
    await err(ops.enroll_agent(e["enrollment_token"], csr, None, None, None, None, "10.0.0.7"), 401)         # one-time
    events = [x["event_type"] for x in (await ops.audit(w.ws, ADMIN, limit=200))["items"]]
    assert "enrollment.created" in events and "agent.enrolled" in events


async def test_enrollment_prerequisites(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    c, ep = w.ctl["controller_id"], w.ep["endpoint_id"]
    await err(ops.create_enrollment(w.ws, LEAD, w.cid, c, "a3", "x-out", ep), 403, "outside the campaign scope")        # not in scope
    await err(ops.create_enrollment(w.ws, LEAD, w.cid, c, "a2", "x-excl", ep), 403, "excluded")                       # excluded host
    await err(ops.create_enrollment(w.ws, LEAD, w.cid, c, "ghost", "x-ghost", ep), 404, "not registered")
    await err(ops.create_enrollment(w.ws, OBS, w.cid, c, "a1", "x-obs", ep), 403)                                      # observer role
    await err(ops.create_enrollment(w.ws, OUT, w.cid, c, "a1", "x-out2", ep), 403)                                     # not a member
    await err(ops.create_enrollment(w.ws, LEAD, w.cid, c, "a1", "bad name!", ep), 422)
    await err(ops.create_enrollment(w.ws, LEAD, w.cid, c, "a1", "x-ttl", ep, 86400), 422, "ttl_seconds")              # beyond the endpoint policy (3600)
    refused = [x for x in (await ops.audit(w.ws, ADMIN, event_type="enrollment.refused"))["items"]]
    assert len(refused) == 3 and all(r["result"] == "denied" for r in refused)                                          # refusals are audited
    await ops.create_enrollment(w.ws, LEAD, w.cid, c, "a1", "agent-1", ep)
    await err(ops.create_enrollment(w.ws, LEAD, w.cid, c, "a1", "agent-dup", ep), 409, "already has")                 # one agent per asset
    r = await ops.register_controller(w.ws, LEAD, w.cid, "ctl-cold", "internal", "lab")
    await err(ops.create_enrollment(w.ws, LEAD, w.cid, r["controller_id"], "a4", "x-cold"), 409, "READY or DEGRADED")  # controller not serving
    await ops.deactivate_endpoint(w.ws, LEAD, ep, "off")
    await err(ops.create_enrollment(w.ws, LEAD, w.cid, c, "a4", "x-ep", ep), 409, "endpoint is inactive")


async def test_unapproved_suspended_or_expired_campaign_cannot_enroll(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    c, ep = w.ctl["controller_id"], w.ep["endpoint_id"]
    e = await ops.create_enrollment(w.ws, LEAD, w.cid, c, "a1", "agent-1", ep, 600)
    key, csr = make_agent_key()
    await svc.suspend(w.ws, LEAD, w.cid, "emergency")
    await err(ops.create_enrollment(w.ws, LEAD, w.cid, c, "a4", "agent-2", ep), 409, "suspended")                      # no new enrollment
    await err(ops.enroll_agent(e["enrollment_token"], csr, None, "linux", None, None, "10.0.0.7"), 401)               # outstanding one is refused too
    inv = (await ops.list_enrollments(w.ws, ADMIN))["items"][0]
    assert inv["status"] == "pending"                                                                                    # still pending until the worker invalidates it
    out = await run_once(svc.db, ops, health=False)
    assert out["errors"] == []
    assert (await ops.list_enrollments(w.ws, ADMIN))["items"][0]["status"] == "revoked"                                 # emergency suspension invalidated the authorization
    assert not await svc.db.fetchone("SELECT 1 AS x FROM cg_agent_tokens WHERE agent_id=? AND used_at IS NULL", (e["agent_id"],))
    # a draft (never approved) campaign cannot enroll either
    draft = await svc.create_campaign(w.ws, LEAD, "draft one", ["o"], None, None, clock() + 9999)
    await err(ops.create_enrollment(w.ws, LEAD, draft["campaign_id"], c, "a4", "agent-3", ep), 409, "draft")


async def test_enrollment_expiry_and_cleanup(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    e = await ops.create_enrollment(w.ws, LEAD, w.cid, w.ctl["controller_id"], "a1", "agent-1", w.ep["endpoint_id"], 60)
    key, csr = make_agent_key()
    clock.advance(120)
    await err(ops.enroll_agent(e["enrollment_token"], csr, None, "linux", None, None, "10.0.0.7"), 401)
    out = await run_once(svc.db, ops, health=False)
    assert out["enrollments_expired"] == 1
    assert (await ops.list_enrollments(w.ws, ADMIN))["items"][0]["status"] == "expired"
    assert (await ops.get_agent(w.ws, ADMIN, e["agent_id"]))["enrollment_status"] == "revoked"
    # the asset is free again
    await ops.create_enrollment(w.ws, LEAD, w.cid, w.ctl["controller_id"], "a1", "agent-1b", w.ep["endpoint_id"], 60)


async def test_enrollment_is_gated_by_endpoint_network_scope_and_platform_policy(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    e = await ops.create_enrollment(w.ws, LEAD, w.cid, w.ctl["controller_id"], "a1", "agent-1", w.ep["endpoint_id"], 600)
    key, csr = make_agent_key()
    await err(ops.enroll_agent(e["enrollment_token"], csr, None, "linux", None, None, "203.0.113.9"), 401)             # outside allowed_networks
    await err(ops.enroll_agent(e["enrollment_token"], csr, None, "linux", None, None, None), 401)                      # unknown address with a policy: fail closed
    # asset leaves the scope after authorization was issued -> enrollment refused
    sc = await svc.db.fetchall("SELECT scope_id FROM cg_scope WHERE campaign_id=? AND kind='include'", (w.cid,))
    await svc.db.execute("UPDATE cg_scope SET removed_at=1.0 WHERE scope_id=?", (sc[0]["scope_id"],))
    await err(ops.enroll_agent(e["enrollment_token"], csr, None, "linux", None, None, "10.0.0.7"), 401)
    ev = (await ops.audit(w.ws, ADMIN, event_type="enrollment.refused", actor_filter=f"agent:{e['agent_id']}"))["items"]
    reasons = [x["payload"]["reason"] for x in ev]
    assert any("allowed networks" in r for r in reasons) and any(r.startswith("asset:") for r in reasons)
    # the token is NOT burned by refusals, so the same token works once the problem is fixed
    await svc.db.execute("UPDATE cg_scope SET removed_at=NULL WHERE scope_id=?", (sc[0]["scope_id"],))
    assert (await ops.enroll_agent(e["enrollment_token"], csr, None, "linux", None, None, "10.0.0.7"))["agent_id"] == e["agent_id"]


async def test_endpoint_platform_policy(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    ep = await ops.register_endpoint(w.ws, LEAD, w.ctl["controller_id"], "ep-win", "https", "win.example.com", 443, None, ["10.0.0.0/24"], {"allowed_platforms": ["windows"]})
    ep = await ops.activate_endpoint(w.ws, LEAD, ep["endpoint_id"])
    e = await ops.create_enrollment(w.ws, LEAD, w.cid, w.ctl["controller_id"], "a1", "agent-w", ep["endpoint_id"], 600)
    key, csr = make_agent_key()
    await err(ops.enroll_agent(e["enrollment_token"], csr, None, "linux", None, None, "10.0.0.7"), 401)
    assert (await ops.enroll_agent(e["enrollment_token"], csr, None, "Windows", None, None, "10.0.0.7"))["serial"]


async def test_bad_csr_does_not_burn_the_token(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    e = await ops.create_enrollment(w.ws, LEAD, w.cid, w.ctl["controller_id"], "a1", "agent-1", w.ep["endpoint_id"], 600)
    await err(ops.enroll_agent(e["enrollment_token"], "not a csr", None, "linux", None, None, "10.0.0.7"), 422, "CSR")
    key, csr = make_agent_key()
    assert (await ops.enroll_agent(e["enrollment_token"], csr, None, "linux", None, None, "10.0.0.7"))["agent_id"]


async def test_certificate_lifetime_is_bounded_by_the_campaign(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    camp = await svc.db.fetchone("SELECT expires_at FROM cg_campaigns WHERE campaign_id=?", (w.cid,))
    await svc.db.execute("UPDATE cg_campaigns SET expires_at=? WHERE campaign_id=?", (clock() + 2 * 86400, w.cid))
    e, key, res = await enroll(ops, w)
    assert res["not_after"] - clock() <= 3 * 86400                                                                      # 30-day default is cut to the campaign's remaining life


# ---------------------------------------------------------------- sessions + heartbeat
async def test_heartbeat_creates_an_authenticated_session_and_records_health(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    e, key, res = await enroll(ops, w)
    aid = e["agent_id"]
    r = await beat(ops, key, aid)
    assert r["ok"] and r["session_id"] and set(r) == {"ok", "server_time", "session_id", "session_expires_at", "min_interval_seconds", "tasks"}
    assert r["tasks"] == []                                                                                 # no operator-queued work for this agent
    s = await ops.get_session(w.ws, ADMIN, r["session_id"])
    assert s["connection_status"] == "CONNECTED" and s["authenticated_identity"] == f"CN={aid}" and s["agent_id"] == aid and s["controller_id"] == w.ctl["controller_id"]
    assert s["expiration_time"] > s["connected_at"] and s["termination_reason"] is None
    assert any(h["event_type"] == "session.connected" and h["payload"]["transitions"] == ["REGISTERED", "CONNECTING", "CONNECTED"] for h in s["history"])
    a = await ops.get_agent(w.ws, ADMIN, aid)
    assert a["health"]["state"] == "online" and a["last_health_status"] == "healthy" and a["last_report"]["resource_summary"]["cpu_pct"] == 3.5
    h = await ops.agent_health(w.ws, ADMIN, aid)
    assert len(h["history"]) == 1 and h["history"][0]["resources"]["mem_mb"] == 120 and "not that any assessment ran" in h["note"]
    r2 = await beat(ops, key, aid, {"agent_version": "1.0.1", "health_status": "degraded"})
    assert r2["session_id"] == r["session_id"]                                                                          # same session, refreshed
    assert (await ops.get_agent(w.ws, ADMIN, aid))["last_health_status"] == "degraded"
    sess = await ops.list_sessions(w.ws, ADMIN, agent_id=aid)
    assert sess["total"] == 1


async def test_heartbeat_authentication_failures_are_generic_and_rate_limited(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    e, key, res = await enroll(ops, w)
    aid = e["agent_id"]
    report = {"health_status": "healthy"}
    t = ops._now()
    good_sig = sign_hb(key, aid, t, report)
    msgs = set()
    for coro in (ops.heartbeat("no-such-agent", t, report, good_sig, "10.0.0.5"),                                       # unknown agent
                 ops.heartbeat(aid, t, report, sign_hb(make_agent_key()[0], aid, t, report), "10.0.0.5"),               # wrong key
                 ops.heartbeat(aid, t, {"health_status": "unhealthy"}, good_sig, "10.0.0.5"),                           # report tampered after signing
                 ops.heartbeat(aid, t - 1000, report, sign_hb(key, aid, t - 1000, report), "10.0.0.5"),                 # stale timestamp
                 ops.heartbeat(aid, "bad", report, "x" * 20, "10.0.0.5")):
        exc = await err(coro, 401)
        msgs.add(str(exc))
    assert msgs == {"heartbeat rejected"}                                                                               # no oracle for which check failed
    assert (await beat(ops, key, aid, advance=0))["ok"]
    t2 = ops._now()
    await err(ops.heartbeat(aid, t2 - 0.5, report, sign_hb(key, aid, t2 - 0.5, report), "10.0.0.5"), 401)               # older than the last accepted one: replay/reorder
    await err(beat(ops, key, aid, advance=1.0), 429, "limited")                                                         # bounded frequency
    denied = (await ops.audit(w.ws, ADMIN, event_type="heartbeat.rejected"))["items"]
    assert 1 <= len(denied) <= 4                                                                                        # audit is throttled, not flooded
    assert all(d["result"] == "denied" for d in denied)


async def test_heartbeat_replay_of_an_exact_message_is_rejected(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    e, key, res = await enroll(ops, w)
    report = {"health_status": "healthy"}
    clock.advance(10)
    t = ops._now()
    sig = sign_hb(key, e["agent_id"], t, report)
    assert (await ops.heartbeat(e["agent_id"], t, report, sig, "10.0.0.5"))["ok"]
    clock.advance(10)
    await err(ops.heartbeat(e["agent_id"], t, report, sig, "10.0.0.5"), 401)                                            # same bytes again


async def test_report_validation(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    e, key, res = await enroll(ops, w)
    await err(beat(ops, key, e["agent_id"], {"health_status": "on fire"}), 422)
    await err(beat(ops, key, e["agent_id"], {"resource_summary": {"x": {"nested": 1}}}), 422)
    await err(beat(ops, key, e["agent_id"], {"resource_summary": {f"k{i}": i for i in range(30)}}), 422)


async def test_heartbeat_sources_are_enforced_by_endpoint_policy_and_connection_limit(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    e, key, res = await enroll(ops, w)
    await err(beat(ops, key, e["agent_id"], remote="198.51.100.4"), 401)                                                 # outside allowed_networks
    await ops.update_endpoint(w.ws, LEAD, w.ep["endpoint_id"], {"connection_limit": 1})
    assert (await beat(ops, key, e["agent_id"]))["ok"]
    e2, key2, _ = await enroll(ops, w, asset="a4", name="agent-2")
    await err(beat(ops, key2, e2["agent_id"]), 429)                                                                     # endpoint is full
    await ops.update_endpoint(w.ws, LEAD, w.ep["endpoint_id"], {"connection_limit": 5})
    assert (await beat(ops, key2, e2["agent_id"]))["ok"]


async def test_campaign_suspension_ends_sessions_immediately_and_blocks_reconnect(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    e, key, res = await enroll(ops, w)
    sid = (await beat(ops, key, e["agent_id"]))["session_id"]
    await svc.suspend(w.ws, LEAD, w.cid, "incident")
    await err(beat(ops, key, e["agent_id"]), 401)
    s = await ops.get_session(w.ws, ADMIN, sid)
    assert s["connection_status"] == "REVOKED" and "suspended" in s["termination_reason"]


async def test_worker_ends_sessions_of_a_non_active_campaign_even_without_heartbeats(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    e, key, res = await enroll(ops, w)
    sid = (await beat(ops, key, e["agent_id"]))["session_id"]
    await svc.suspend(w.ws, LEAD, w.cid, "incident")
    out = await run_once(svc.db, ops, health=False)
    assert out["sessions"]["ended_campaign"] == 1
    assert (await ops.get_session(w.ws, ADMIN, sid))["connection_status"] == "REVOKED"
    await run_once(svc.db, ops, health=False)                                                                            # idempotent
    assert (await ops.get_session(w.ws, ADMIN, sid))["connection_status"] == "REVOKED"


async def test_scope_removal_stops_the_agent(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    e, key, res = await enroll(ops, w)
    sid = (await beat(ops, key, e["agent_id"]))["session_id"]
    await svc.db.execute("UPDATE cg_scope SET removed_at=1.0 WHERE campaign_id=? AND kind='include'", (w.cid,))
    await err(beat(ops, key, e["agent_id"]), 401)
    assert (await ops.get_session(w.ws, ADMIN, sid))["connection_status"] == "REVOKED"


async def test_session_idle_disconnect_expiry_and_renewal(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    e, key, res = await enroll(ops, w)
    aid = e["agent_id"]
    r = await beat(ops, key, aid)
    sid, exp0 = r["session_id"], r["session_expires_at"]
    clock.advance(ag.IDLE_AFTER + 5)
    assert (await run_once(svc.db, ops, health=False))["sessions"]["idle"] == 1
    assert (await ops.get_session(w.ws, ADMIN, sid))["connection_status"] == "IDLE"
    r = await beat(ops, key, aid, advance=0)                                                                              # a heartbeat brings it back
    assert r["session_id"] == sid and (await ops.get_session(w.ws, ADMIN, sid))["connection_status"] == "CONNECTED"
    clock.advance(ag.IDLE_AFTER + 5)
    await run_once(svc.db, ops, health=False)
    clock.advance(ag.DISCONNECT_AFTER)
    out = await run_once(svc.db, ops, health=False)
    assert out["sessions"]["disconnected"] == 1 and (await ops.get_session(w.ws, ADMIN, sid))["connection_status"] == "DISCONNECTED"
    # renewal: close to expiry a heartbeat extends the session (bounded)
    r = await beat(ops, key, aid)                                                                                         # new session after disconnect
    new_sid = r["session_id"]
    assert new_sid != sid
    row = await svc.db.fetchone("SELECT expiration_time, max_expiration_time FROM ro_sessions WHERE session_id=?", (new_sid,))
    clock.advance(row["expiration_time"] - ops._now() - 60)                                                               # 60 s before expiry
    r = await beat(ops, key, aid, advance=0)
    assert r["session_id"] == new_sid and r["session_expires_at"] > row["expiration_time"] and r["session_expires_at"] <= row["max_expiration_time"]
    assert any(x["event_type"] == "session.renewed" for x in (await ops.audit(w.ws, ADMIN, resource_id=new_sid))["items"])
    # expiry: no heartbeat until after expiration -> the worker expires it, the next heartbeat opens a fresh session
    clock.advance(ag.SESSION_TTL + 10)
    assert (await run_once(svc.db, ops, health=False))["sessions"]["expired"] >= 1
    assert (await ops.get_session(w.ws, ADMIN, new_sid))["connection_status"] == "EXPIRED"
    assert (await beat(ops, key, aid))["session_id"] not in (sid, new_sid)


async def test_expired_certificate_is_rejected_and_sessions_expire(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    await svc.db.execute("UPDATE cg_campaigns SET expires_at=? WHERE campaign_id=?", (clock() + 200 * 86400, w.cid))     # keep the campaign alive so the CERTIFICATE is what ends the session
    e, key, res = await enroll(ops, w)
    sid = (await beat(ops, key, e["agent_id"]))["session_id"]
    clock.advance(res["not_after"] - ops._now() + 10)                                                                     # past the certificate's end
    await err(beat(ops, key, e["agent_id"], advance=0), 401)
    out = await run_once(svc.db, ops, health=False)
    assert (await ops.get_session(w.ws, ADMIN, sid))["connection_status"] == "EXPIRED" and out["sessions"]["ended_cert"] >= 1
    a = await ops.get_agent(w.ws, ADMIN, e["agent_id"])
    assert a["certificate"]["state"] == "expired"
    ev = await ops.audit(w.ws, ADMIN, event_type="certificate.expired")
    assert ev["total"] == 1 and ev["items"][0]["result"] == "failure"
    await run_once(svc.db, ops, health=False)
    assert (await ops.audit(w.ws, ADMIN, event_type="certificate.expired"))["total"] == 1                                 # one warning per day, not per pass


async def test_certificate_rotation_rebinds_identity(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    e, key, res = await enroll(ops, w)
    aid = e["agent_id"]
    old_sid = (await beat(ops, key, aid))["session_id"]
    rot = await ops.rotate_agent_certificate(w.ws, LEAD, aid, 600)
    key2, csr2 = make_agent_key()
    new = await ops.enroll_agent(rot["enrollment_token"], csr2, None, "linux", None, "x86_64", "10.0.0.5")
    assert new["serial"] != res["serial"]
    certs = await ops.agent_certificates(w.ws, ADMIN, aid)
    assert [c["state"] for c in certs] == ["valid", "superseded"]
    assert (await ops.get_session(w.ws, ADMIN, old_sid))["connection_status"] == "DISCONNECTED"                           # session bound to the old identity ended
    await err(beat(ops, key, aid), 401)                                                                                    # old key no longer authenticates
    r = await beat(ops, key2, aid)
    assert r["session_id"] != old_sid
    await err(ops.rotate_agent_certificate(w.ws, OBS, aid), 403)


async def test_phase4a_gateway_cannot_be_used_to_bypass_phase4b_policy(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    e, key, res = await enroll(ops, w)
    clock.advance(10)
    report = {"health_status": "healthy"}
    t = svc._now()
    with pytest.raises(IntelligenceError) as ex:
        await svc.heartbeat(e["agent_id"], t, report, sign_hb(key, e["agent_id"], t, report), "10.0.0.5")
    assert ex.value.status_code == 401
    e2 = await ops.create_enrollment(w.ws, LEAD, w.cid, w.ctl["controller_id"], "a4", "agent-2", w.ep["endpoint_id"], 600)
    k, csr = make_agent_key()
    with pytest.raises(IntelligenceError) as ex:
        await svc.enroll(e2["enrollment_token"], csr, None, "linux", None, "10.9.9.9")                                    # 4A enroll refuses 4B-governed agents
    assert ex.value.status_code == 401


async def test_inventory_search_filter_sort_pagination_and_derived_health(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    e1, k1, _ = await enroll(ops, w, "a1", "alpha", platform="linux")
    e2, k2, _ = await enroll(ops, w, "a4", "bravo", platform="windows")
    e3 = await ops.create_enrollment(w.ws, LEAD, w.cid, w.ctl["controller_id"], "a5", "charlie", w.ep["endpoint_id"], 600)
    await beat(ops, k1, e1["agent_id"])
    inv = await ops.list_agents(w.ws, ADMIN)
    assert inv["total"] == 3
    assert (await ops.list_agents(w.ws, ADMIN, q="brav"))["items"][0]["agent_name"] == "bravo"
    assert (await ops.list_agents(w.ws, ADMIN, operating_system="windows"))["total"] == 1
    assert (await ops.list_agents(w.ws, ADMIN, status="pending"))["items"][0]["agent_name"] == "charlie"
    assert (await ops.list_agents(w.ws, ADMIN, health="online"))["total"] == 1 and (await ops.list_agents(w.ws, ADMIN, health="never_seen"))["total"] == 1
    assert [a["agent_name"] for a in (await ops.list_agents(w.ws, ADMIN, sort="agent_name", order="asc"))["items"]] == ["alpha", "bravo", "charlie"]
    assert len((await ops.list_agents(w.ws, ADMIN, limit=2, offset=2))["items"]) == 1
    assert (await ops.list_agents(w.ws, ADMIN, asset_id="a4"))["items"][0]["agent_name"] == "bravo"
    clock.advance(ag.DISCONNECT_AFTER + 60)
    assert (await ops.list_agents(w.ws, ADMIN, health="offline"))["items"][0]["agent_name"] == "alpha"                    # derived from observations, not registration
