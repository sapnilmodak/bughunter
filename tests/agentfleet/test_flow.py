"""End-to-end behaviour of the real agent against the real control-plane code (network leg bridged in-process): enrollment trust pinning, signed policy, signed tasks, agent-side refusal,
revocation, offline recovery, tenant isolation, replay."""
import asyncio
import json

import pytest

from siorf.intelligence.errors import IntelligenceError

from tests.agentfleet.conftest import ADMIN, LEAD, OP, OUT, IP, policy_body
from anaveshak_agent.protocol import request_message

pytestmark = pytest.mark.asyncio


def audit_events(agent):
    with open(agent.audit.path, encoding="utf-8") as f:
        return [json.loads(l) for l in f if l.strip()]


async def test_enrollment_pins_the_control_plane_key_and_policy_is_applied(ready, fleet):
    ag = ready.agent
    assert ag.enrollment["fleet_signing_key_pem"] == fleet.signer.public_pem
    pol = ag.policy.current()
    assert pol["policy_id"] == ready.policy["policy_id"]
    assert {c["capability_id"] for c in pol["allowed_capabilities"]} == {"agent.self_test", "host.os_inventory"}


async def test_task_runs_end_to_end_and_result_becomes_signed_evidence(ready, fleet, harness):
    t = await fleet.create_task(ready.ws, OP, ready.agent_id, "agent.self_test", {})
    assert t["status"] == "queued"
    await harness.cycle(ready.agent)
    done = await fleet.get_task(ready.ws, OP, t["task_id"])
    assert done["status"] == "succeeded", (done["error"], done.get("result"))
    assert done["result"]["evidence_artifact_id"], "the result is stored as evidence"
    assert done["result"]["output"]["identity_ok"] is True
    ev = {e["event"] for e in audit_events(ready.agent)}
    assert {"task.started", "task.finished", "policy.applied"} <= ev


async def test_tampered_task_signature_is_refused_by_the_agent(ready, fleet, harness):
    t = await fleet.create_task(ready.ws, OP, ready.agent_id, "agent.self_test", {})

    def tamper(path, res):
        for env in res.get("tasks") or []:
            env["payload"]["capability_id"] = "host.os_inventory"      # signature no longer covers this
        return res
    ready.agent.transport.tamper = tamper
    await harness.cycle(ready.agent)
    ready.agent.transport.tamper = None
    await harness.cycle(ready.agent)
    done = await fleet.get_task(ready.ws, OP, t["task_id"])
    assert done["status"] == "rejected"
    assert "agent refused" in (done["error"] or "")
    assert any(e["event"] == "task.rejected" for e in audit_events(ready.agent))


async def test_agent_refuses_a_task_its_own_policy_does_not_allow_even_if_the_server_signs_it(ready, fleet, harness, keys):
    """Server authorization alone is not sufficient: forge a validly SIGNED task for a capability the agent's local policy does not list."""
    from siorf.agentfleet.signing import sign_envelope
    payload = {"task_id": "forged-1", "agent_id": ready.agent_id, "workspace_id": ready.ws, "campaign_id": ready.cid, "asset_id": "a1", "capability_id": "host.software_inventory", "capability_version": "1.0.0",
               "capability_sha256": "0" * 64, "params": {"limit": 5}, "policy_id": ready.policy["policy_id"], "policy_version": 1, "policy_digest": ready.agent.policy.current()["digest"],
               "issued_at": harness.clock(), "not_after": harness.clock() + 300, "limits": {"timeout_seconds": 10, "max_output_bytes": 4096}, "correlation_id": "c"}
    env = sign_envelope(fleet.signer, "task", payload)
    ready.agent._handle_task(env)
    ev = [e for e in audit_events(ready.agent) if e["event"] == "task.rejected"]
    assert ev and "allow" in json.dumps(ev[-1]["detail"]).lower()
    assert not any(e["event"] == "task.started" for e in audit_events(ready.agent))


async def test_task_signed_by_another_key_is_refused(ready, fleet, harness):
    from siorf.agentfleet.signing import sign_envelope
    from siorf.campaigns.store import Signer
    rogue = Signer.load(str(harness.tmp / "rogue.pem"))
    payload = {"task_id": "rogue-1", "agent_id": ready.agent_id, "workspace_id": ready.ws, "capability_id": "agent.self_test", "capability_version": "1.0.0", "params": {}}
    ready.agent._handle_task(sign_envelope(rogue, "task", payload))
    assert not any(e["event"] == "task.started" for e in audit_events(ready.agent))
    assert any(e["event"] == "task.rejected" for e in audit_events(ready.agent))


async def test_replayed_task_is_executed_only_once(ready, fleet, harness):
    t = await fleet.create_task(ready.ws, OP, ready.agent_id, "agent.self_test", {})
    captured = []

    def grab(path, res):
        captured.extend(res.get("tasks") or [])
        return res
    ready.agent.transport.tamper = grab
    await harness.cycle(ready.agent)
    ready.agent.transport.tamper = None
    assert len(captured) == 1
    before = sum(1 for e in audit_events(ready.agent) if e["event"] == "task.started")
    ready.agent._handle_task(captured[0])                          # an attacker replays the captured envelope
    after = sum(1 for e in audit_events(ready.agent) if e["event"] == "task.started")
    assert before == after == 1


async def test_policy_revocation_stops_work_on_the_server_and_on_the_agent(ready, fleet, harness):
    t = await fleet.create_task(ready.ws, OP, ready.agent_id, "agent.self_test", {})
    await fleet.revoke_policy(ready.ws, LEAD, ready.policy["policy_id"], "retired")
    await harness.cycle(ready.agent)
    done = await fleet.get_task(ready.ws, OP, t["task_id"])
    assert done["status"] == "queued" and not done["delivered_at"], "a task is never delivered once its policy is revoked"
    assert not any(e["event"] == "task.started" for e in audit_events(ready.agent))
    assert ready.agent.policy.current() is None, "the agent drops the revoked policy"
    harness.clock.advance(3600)
    assert await fleet.expire_tasks() == 1                         # it can never run: it ages out and is recorded as expired
    assert (await fleet.get_task(ready.ws, OP, t["task_id"]))["status"] == "expired"
    with pytest.raises(IntelligenceError) as e:
        await fleet.create_task(ready.ws, OP, ready.agent_id, "agent.self_test", {})
    assert e.value.status_code == 403


async def test_expired_policy_makes_the_agent_stop_accepting_work(ready, fleet, harness):
    ready.agent.transport.down = True
    harness.clock.advance(31 * 86400)                              # past the 30 day policy validity, control plane unreachable
    assert ready.agent.policy.current() is None
    st = ready.agent.status()
    assert st["policy"]["state"] != "active"


async def test_creation_refusals(ready, fleet):
    with pytest.raises(IntelligenceError) as e:                    # capability not in the policy
        await fleet.create_task(ready.ws, OP, ready.agent_id, "host.software_inventory", {"limit": 5})
    assert e.value.status_code == 403
    with pytest.raises(IntelligenceError) as e:                    # command-like parameter is outside the schema
        await fleet.create_task(ready.ws, OP, ready.agent_id, "agent.self_test", {"command": "id"})
    assert e.value.status_code == 422
    with pytest.raises(IntelligenceError) as e:                    # unknown capability
        await fleet.create_task(ready.ws, OP, ready.agent_id, "shell.exec", {})
    assert e.value.status_code == 403
    with pytest.raises(IntelligenceError):                         # viewer / non-member cannot operate on the campaign
        await fleet.create_task(ready.ws, OUT, ready.agent_id, "agent.self_test", {})


async def test_request_replay_and_bad_signature_are_rejected(ready, fleet, harness):
    await harness.cycle(ready.agent)
    aid, ts, sig, method, path, body = ready.agent.transport.last_request
    with pytest.raises(IntelligenceError) as e:                    # identical request again
        await fleet.authenticate(aid, ts, sig, method, path, body, IP)
    assert e.value.status_code == 401
    harness.clock.advance(5)
    t2 = harness.clock()
    with pytest.raises(IntelligenceError):                         # signature over another body
        await fleet.authenticate(aid, t2, ready.agent.identity.sign(request_message(aid, t2, method, path, b"{}")), method, path, b'{"x":1}', IP)
    with pytest.raises(IntelligenceError):                         # old timestamp (reorder)
        old = ts - 1
        await fleet.authenticate(aid, old, ready.agent.identity.sign(request_message(aid, old, method, path, body)), method, path, body, IP)
    with pytest.raises(IntelligenceError):                         # unknown agent
        await fleet.authenticate("nope", t2 + 1, sig, method, path, body, IP)


async def test_revoked_agent_is_rejected_on_the_next_call(ready, fleet, harness):
    await fleet.revoke_agent(ready.ws, LEAD, ready.agent_id, "decommissioned")
    out = await harness.cycle(ready.agent)
    assert out["error"]["kind"] == "auth"


async def test_offline_agent_keeps_results_and_recovers(ready, fleet, harness):
    t = await fleet.create_task(ready.ws, OP, ready.agent_id, "agent.self_test", {})
    ag = ready.agent
    # the task is delivered and executed, then the control plane becomes unreachable before the result is flushed
    orig = ag.sync
    state = {"n": 0}

    def flaky():
        state["n"] += 1
        if state["n"] == 2:
            ag.transport.down = True
            return orig()
        return orig()
    ag.sync = flaky
    out = await harness.cycle(ag)
    ag.sync = orig
    assert "error" in out and len(ag._results()) == 1, "the executed task's signed result is kept on disk"
    assert (await fleet.get_task(ready.ws, OP, t["task_id"]))["status"] == "delivered"
    ag.transport.down = False
    out = await harness.cycle(ag, advance=60)
    assert "error" not in out
    assert (await fleet.get_task(ready.ws, OP, t["task_id"]))["status"] == "succeeded"
    assert ag._results() == []
    assert any(e["event"] == "agent.reconnected" for e in audit_events(ag))


async def test_outage_is_detected_on_the_heartbeat_and_recovery_is_audited_and_shipped(ready, fleet, harness):
    """Regression for a defect found by the real network-partition E2E: the heartbeat fails first, so offline/reconnected were never recorded."""
    ag = ready.agent
    ag.transport.down = True
    out1, out2 = await harness.cycle(ag), await harness.cycle(ag)
    assert out1["error"]["kind"] == "network" and out2["error"]["kind"] == "network" and ag.offline_since is not None
    assert [e["event"] for e in audit_events(ag)].count("agent.offline") == 1, "audited once, not once per failed cycle"
    ag.transport.down = False
    out3 = await harness.cycle(ag)
    assert "error" not in out3 and ag.offline_since is None
    assert [e["event"] for e in audit_events(ag)].count("agent.reconnected") == 1
    await harness.cycle(ag)
    rows = await fleet.db.fetchall("SELECT payload FROM ro_events WHERE event_type='fleet.agent.audit' AND actor=?", (f"agent:{ready.agent_id}",))
    assert {"agent.offline", "agent.reconnected"} <= {json.loads(r["payload"]).get("event") for r in rows}, "both events reached the control plane's audit chain"


async def test_an_authentication_rejection_is_not_treated_as_an_outage(ready, fleet, harness):
    await fleet.revoke_agent(ready.ws, LEAD, ready.agent_id, "decommissioned")
    out = await harness.cycle(ready.agent)
    assert out["error"]["kind"] == "auth" and ready.agent.offline_since is None
    assert not any(e["event"] == "agent.offline" for e in audit_events(ready.agent))


async def test_status_probe_and_healthcheck_write_no_audit_events(ready, harness, capsys):
    """The container HEALTHCHECK runs `anaveshak-agent status` every minute; it must not write (or queue for upload) an audit event each time."""
    import json as _json
    from anaveshak_agent.__main__ import main
    ag = ready.agent
    cfg = harness.tmp / "probe.json"
    cfg.write_text(_json.dumps({"control_plane_url": ag.cfg.control_plane_url, "state_dir": ag.cfg.state_dir, "server_ca_file": ag.cfg.server_ca_file}))
    before, queued = len(audit_events(ag)), len(ag.audit.pending)
    for _ in range(3):
        assert await asyncio.to_thread(main, ["--config", str(cfg), "status"]) == 0
    assert len(audit_events(ag)) == before and len(ag.audit.pending) == queued
    out = capsys.readouterr().out
    assert '"enrolled": true' in out and ready.agent_id in out


async def test_prometheus_counters_are_emitted_for_real_events(ready, fleet, harness):
    prom = pytest.importorskip("prometheus_client")
    t = await fleet.create_task(ready.ws, OP, ready.agent_id, "agent.self_test", {})
    with pytest.raises(IntelligenceError):
        await fleet.create_task(ready.ws, OP, ready.agent_id, "shell.exec", {})
    await harness.cycle(ready.agent)
    text = prom.generate_latest().decode()
    assert 'anaveshak_fleet_diagnostics_total{outcome="succeeded"}' in text
    assert 'anaveshak_fleet_refusals_total{klass="task_403"}' in text
    assert 'anaveshak_fleet_policy_total{event="created"}' in text
    await fleet.overview(ready.ws, LEAD)
    assert "anaveshak_fleet_agents{" in prom.generate_latest().decode()


async def test_certificate_rotation_generates_a_new_key_and_the_agent_keeps_working(ready, fleet, ops, harness):
    ag = ready.agent
    before = ag.identity.cert_info()["serial"]
    old_pub = open(ag.identity.key_path).read()
    ren = await ops.rotate_agent_certificate(ready.ws, LEAD, ready.agent_id, 600)
    res = await asyncio.to_thread(ag.enroll, ren["enrollment_token"], True)
    after = ag.identity.cert_info()["serial"]
    assert after != before and res["agent_id"] == ready.agent_id
    assert open(ag.identity.key_path).read() != old_pub, "a NEW private key was generated on the device"
    rows = await fleet.db.fetchall("SELECT serial, status FROM cg_agent_certs WHERE agent_id=?", (ready.agent_id,))
    assert {r["serial"]: r["status"] for r in rows}[after] == "active" and sum(r["status"] == "active" for r in rows) == 1, "exactly one active certificate; the old one is superseded"
    t = await fleet.create_task(ready.ws, OP, ready.agent_id, "agent.self_test", {})
    out = await harness.cycle(ag)
    assert "error" not in out, out
    # The policy is bound to the certificate lifetime: when the new certificate expires in a different second, the first sync only refreshes the policy
    # and the server delivers the task on the next one (it never delivers against a policy the agent has not applied).
    out = await harness.cycle(ag)
    assert "error" not in out, out
    assert (await fleet.get_task(ready.ws, OP, t["task_id"]))["status"] == "succeeded"
    assert ag.store.read("enrollment")["fleet_signing_key_pem"] == fleet.signer.public_pem


async def test_tenant_isolation(ready, fleet, ops, harness):
    t = await fleet.create_task(ready.ws, OP, ready.agent_id, "agent.self_test", {})
    for call in (fleet.get_task("other-ws", OP, t["task_id"]), fleet.agent_detail("other-ws", LEAD, ready.agent_id), fleet.get_policy("other-ws", LEAD, ready.policy["policy_id"])):
        with pytest.raises(IntelligenceError) as e:
            await call
        assert e.value.status_code == 404
    assert (await fleet.list_tasks("other-ws", LEAD))["total"] == 0
    assert (await fleet.list_fleet("other-ws", LEAD))["total"] == 0


async def test_fleet_views_audit_and_overview(ready, fleet, harness, ops):
    await fleet.create_task(ready.ws, OP, ready.agent_id, "agent.self_test", {})
    await harness.cycle(ready.agent)
    fl = await fleet.list_fleet(ready.ws, LEAD)
    assert fl["total"] == 1 and fl["items"][0]["agent_id"] == ready.agent_id
    ov = await fleet.overview(ready.ws, LEAD)
    assert ov["agents"]["total"] == 1
    inv = await fleet.agent_inventory(ready.ws, LEAD, ready.agent_id)
    assert inv["agent_id"] == ready.agent_id
    aud = await fleet.fleet_audit(ready.ws, LEAD)
    kinds = {e.get("event_type") or e.get("event") or e.get("type") for e in aud["items"]}
    assert kinds != {None}, aud["items"][:1]
    assert {"fleet.policy.created", "fleet.diagnostic.requested", "fleet.diagnostic.delivered", "fleet.diagnostic.succeeded"} <= kinds
    v = await ops.verify_audit(ready.ws, ADMIN)
    assert v.get("ok", v.get("valid")) is True, v                  # one hash chain covers 4B and Phase 5 events
