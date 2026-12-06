"""Revocation engine (requested vs enforced, reconciliation) and certificate / trust-anchor management."""
import datetime as dt

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from siorf.intelligence.errors import IntelligenceError
from siorf.redteam_ops.workers import run_once
from tests.redteam_ops.conftest import ADMIN, LEAD, OBS, OP, OUT, beat, build_world, enroll, make_agent_key
from tests.redteam_ops.test_registry import make_server_cert

pytestmark = pytest.mark.asyncio


async def err(coro, code=None, match=None):
    with pytest.raises(IntelligenceError, match=match) as e:
        await coro
    if code:
        assert e.value.status_code == code
    return e.value


async def test_agent_revocation_is_enforced_verified_and_honest_about_remote_state(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    e, key, _ = await enroll(ops, w)
    aid = e["agent_id"]
    sid = (await beat(ops, key, aid))["session_id"]
    rev = await ops.revoke(w.ws, LEAD, "agent", aid, "host compromised")
    assert rev["state"] == "REVOCATION_ENFORCED" and rev["enforced_at"] and rev["attempts"] == 1
    assert rev["enforcement"]["remote_confirmed"] is False and "not observed to stop" in rev["enforcement"]["note"]       # never claims the remote process stopped
    assert rev["enforcement"]["sessions_ended"] == 1
    a = await ops.get_agent(w.ws, ADMIN, aid)
    assert a["enrollment_status"] == "revoked" and a["revoked_at"] and a["revocations"][0]["state"] == "REVOCATION_ENFORCED"
    assert (await ops.get_session(w.ws, ADMIN, sid))["connection_status"] == "REVOKED"
    assert [c["state"] for c in a["certificates"]] == ["revoked"]
    assert (await ops.list_certificates(w.ws, ADMIN, purpose="agent_client"))["items"][0]["state"] == "revoked"
    with pytest.raises(IntelligenceError) as ex:                                                                         # revoked agent can never reconnect
        await beat(ops, key, aid)
    assert ex.value.status_code == 401
    await err(ops.revoke(w.ws, LEAD, "agent", aid, "again"), 409, "already revoked")
    assert any(x["event_type"] == "revocation.requested" for x in (await ops.audit(w.ws, ADMIN, resource_id=aid))["items"])
    assert any(x["event_type"] == "revocation.enforced" for x in (await ops.audit(w.ws, ADMIN, resource_id=aid))["items"])
    # the asset is free for a new agent
    await ops.create_enrollment(w.ws, LEAD, w.cid, w.ctl["controller_id"], "a1", "agent-new", w.ep["endpoint_id"], 600)


async def test_revocation_authorization_and_validation(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    e, key, _ = await enroll(ops, w)
    aid = e["agent_id"]
    await err(ops.revoke(w.ws, OBS, "agent", aid, "x"), 403)                                                            # observers cannot
    await err(ops.revoke(w.ws, OP, "agent", aid, "x"), 403)                                                              # only the campaign lead (or platform admin)
    await err(ops.revoke(w.ws, OUT, "agent", aid, "x"), 403)
    await err(ops.revoke(w.ws, LEAD, "agent", aid, "  "), 422, "reason")
    await err(ops.revoke(w.ws, LEAD, "robot", aid, "x"), 422)
    await err(ops.revoke(w.ws, LEAD, "agent", "no-such", "x"), 404)
    assert (await ops.get_agent(w.ws, ADMIN, aid))["enrollment_status"] == "enrolled"                                    # nothing happened
    assert (await ops.revoke(w.ws, ADMIN, "agent", aid, "admin override"))["state"] == "REVOCATION_ENFORCED"


async def test_revocation_works_even_when_the_campaign_is_suspended_or_expired(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    e, key, _ = await enroll(ops, w)
    await svc.suspend(w.ws, LEAD, w.cid, "incident")
    assert (await ops.revoke(w.ws, LEAD, "agent", e["agent_id"], "contain"))["state"] == "REVOCATION_ENFORCED"


async def test_session_termination_is_a_revocation_and_the_agent_may_reconnect(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    e, key, _ = await enroll(ops, w)
    sid = (await beat(ops, key, e["agent_id"]))["session_id"]
    rev = await ops.revoke(w.ws, LEAD, "session", sid, "stale session")
    assert rev["state"] == "REVOCATION_ENFORCED" and "new session" in rev["enforcement"]["agent_may_reconnect"]
    s = await ops.get_session(w.ws, ADMIN, sid)
    assert s["connection_status"] == "REVOKED" and s["termination_reason"] == "stale session"
    new = await beat(ops, key, e["agent_id"])
    assert new["session_id"] != sid                                                                                       # a terminated session is never resurrected
    assert (await ops.get_session(w.ws, ADMIN, sid))["connection_status"] == "REVOKED"


async def test_certificate_revocation_invalidates_authentication_and_sessions(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    e, key, res = await enroll(ops, w)
    sid = (await beat(ops, key, e["agent_id"]))["session_id"]
    rev = await ops.revoke(w.ws, LEAD, "certificate", res["serial"], "key leaked")
    assert rev["state"] == "REVOCATION_ENFORCED"
    assert (await ops.get_session(w.ws, ADMIN, sid))["connection_status"] == "REVOKED"
    with pytest.raises(IntelligenceError):
        await beat(ops, key, e["agent_id"])                                                                               # no active certificate
    assert res["serial"] in [r["serial"] for r in await svc.revocation_list(w.ws)]


async def test_endpoint_and_controller_revocation_cascade(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    e, key, _ = await enroll(ops, w)
    sid = (await beat(ops, key, e["agent_id"]))["session_id"]
    pending = await ops.create_enrollment(w.ws, LEAD, w.cid, w.ctl["controller_id"], "a4", "agent-2", w.ep["endpoint_id"], 600)
    rev = await ops.revoke(w.ws, LEAD, "endpoint", w.ep["endpoint_id"], "decommissioned")
    assert rev["state"] == "REVOCATION_ENFORCED"
    assert (await ops.get_endpoint(w.ws, ADMIN, w.ep["endpoint_id"]))["status"] == "revoked"
    assert (await ops.get_session(w.ws, ADMIN, sid))["connection_status"] == "REVOKED"
    assert (await ops.get_enrollment(w.ws, ADMIN, pending["enrollment_id"]))["status"] == "revoked"
    await err(ops.activate_endpoint(w.ws, LEAD, w.ep["endpoint_id"]), 409)                                                # revoked is terminal
    ep2 = await ops.register_endpoint(w.ws, LEAD, w.ctl["controller_id"], "ep-2", "https", "gw9.example.com", 443)
    rev = await ops.revoke(w.ws, LEAD, "controller", w.ctl["controller_id"], "compromised")
    assert rev["state"] == "REVOCATION_ENFORCED"
    c = await ops.get_controller(w.ws, ADMIN, w.ctl["controller_id"])
    assert c["status"] == "REVOKED" and c["revoke_reason"] == "compromised"
    assert (await ops.get_endpoint(w.ws, ADMIN, ep2["endpoint_id"]))["status"] == "revoked"
    await err(ops.start_controller(w.ws, LEAD, w.ctl["controller_id"]), 409)                                               # REVOKED is terminal
    await err(ops.update_controller(w.ws, LEAD, w.ctl["controller_id"], {"version": "9"}), 409)
    assert (await ops.check_controller(w.ws, w.ctl["controller_id"]))["skipped"]


async def test_enrollment_revocation_pending_and_enrolled(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    p = await ops.create_enrollment(w.ws, LEAD, w.cid, w.ctl["controller_id"], "a1", "agent-1", w.ep["endpoint_id"], 600)
    rev = await ops.revoke(w.ws, LEAD, "enrollment", p["enrollment_id"], "cancelled by lead")
    assert rev["state"] == "REVOCATION_ENFORCED"
    key, csr = make_agent_key()
    await err(ops.enroll_agent(p["enrollment_token"], csr, None, "linux", None, None, "10.0.0.5"), 401)                    # token is gone
    e, k2, _ = await enroll(ops, w, asset="a4", name="agent-2")
    en = (await ops.list_agents(w.ws, ADMIN, asset_id="a4"))["items"][0]
    enr_id = (await ops.get_agent(w.ws, ADMIN, e["agent_id"]))["enrollment_history"][0]["enrollment_id"]
    rev = await ops.revoke(w.ws, LEAD, "enrollment", enr_id, "revoking the enrolled identity")                             # revoking an ENROLLED enrollment revokes the agent
    assert rev["state"] == "REVOCATION_ENFORCED" and (await ops.get_agent(w.ws, ADMIN, e["agent_id"]))["enrollment_status"] == "revoked"


async def test_failed_enforcement_is_reported_failed_then_reconciled(svc, ops, clock, monkeypatch):
    w = await build_world(svc, ops, clock)
    e, key, _ = await enroll(ops, w)
    real = svc.revoke_agent
    calls = {"n": 0}

    async def flaky(*a, **kw):
        calls["n"] += 1
        if calls["n"] <= 2:
            raise IntelligenceError("identity store unavailable", 503)
        return await real(*a, **kw)

    monkeypatch.setattr(svc, "revoke_agent", flaky)
    rev = await ops.revoke(w.ws, LEAD, "agent", e["agent_id"], "contain")
    assert rev["state"] == "REVOCATION_FAILED" and "unavailable" in rev["last_error"] and rev["enforced_at"] is None       # not claimed as done
    assert (await ops.get_agent(w.ws, ADMIN, e["agent_id"]))["enrollment_status"] == "enrolled"
    out = await ops.reconcile_revocations()                                                                                # backoff: too early
    assert out["retried"] == 0
    clock.advance(120)
    out = await ops.reconcile_revocations()
    assert out["retried"] == 1 and out["enforced"] == 0                                                                    # fails again
    clock.advance(600)
    out = await run_once(svc.db, ops, health=False)                                                                        # the worker reconciles
    assert out["revocations"]["enforced"] == 1
    rev = (await ops.list_revocations(w.ws, ADMIN, state="REVOCATION_ENFORCED"))["items"][0]
    assert rev["attempts"] == 3 and rev["enforcement"]["remote_confirmed"] is False
    assert (await ops.get_agent(w.ws, ADMIN, e["agent_id"]))["enrollment_status"] == "revoked"
    assert (await ops.reconcile_revocations()) == {"retried": 0, "enforced": 0, "gave_up": 0}                              # idempotent


async def test_reconciliation_gives_up_after_bounded_attempts(svc, ops, clock, monkeypatch):
    w = await build_world(svc, ops, clock)
    e, key, _ = await enroll(ops, w)

    async def broken(*a, **kw):
        raise IntelligenceError("down", 503)

    monkeypatch.setattr(svc, "revoke_agent", broken)
    await ops.revoke(w.ws, LEAD, "agent", e["agent_id"], "x")
    for _ in range(10):
        clock.advance(4000)
        await ops.reconcile_revocations()
    row = (await ops.list_revocations(w.ws, ADMIN))["items"][0]
    assert row["state"] == "REVOCATION_FAILED" and row["attempts"] == 6                                                    # bounded
    assert (await ops.reconcile_revocations())["gave_up"] == 1


# ---------------------------------------------------------------- certificates
async def test_register_certificate_rejects_private_keys_and_secrets(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    key = ec.generate_private_key(ec.SECP256R1())
    pem_key = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    await err(ops.register_certificate(w.ws, LEAD, "controller", pem_key), 422, "private keys")
    cert = make_server_cert(clock())
    await err(ops.register_certificate(w.ws, LEAD, "controller", cert + "\n" + pem_key), 422, "private keys")             # bundled with a key
    await err(ops.register_certificate(w.ws, LEAD, "controller", "garbage" * 20), 422)
    for bad_ref in (pem_key, "-----BEGIN PRIVATE KEY-----", "no spaces allowed", "x"):
        await err(ops.register_certificate(w.ws, LEAD, "controller", cert, key_reference=bad_ref), 422, "key_reference")
    ok = await ops.register_certificate(w.ws, LEAD, "controller", cert, "controller", w.ctl["controller_id"], "vault:secret/anaveshak/ctl-1")
    assert ok["state"] == "valid" and ok["key_reference"] == "vault:secret/anaveshak/ctl-1" and "pem" not in ok
    await err(ops.register_certificate(w.ws, LEAD, "controller", cert), 409, "already registered")
    await err(ops.register_certificate(w.ws, LEAD, "controller", make_server_cert(clock(), cn="b.example.com"), "controller", "ghost-ctl"), 404)
    await err(ops.register_certificate(w.ws, LEAD, "controller", make_server_cert(clock() - 90 * 86400, days=30, cn="old.example.com")), 422, "expired")
    ev = await ops.audit(w.ws, ADMIN, resource_kind="certificate")
    assert "PRIVATE KEY" not in str(ev) and "vault:" not in str(ev)


async def test_certificate_states_and_overview_alerts(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    soon = await ops.register_certificate(w.ws, LEAD, "endpoint", make_server_cert(clock(), days=5, cn="soon.example.com"))
    fine = await ops.register_certificate(w.ws, LEAD, "endpoint", make_server_cert(clock(), days=200, cn="fine.example.com"))
    assert soon["state"] == "expiring" and fine["state"] == "valid"
    ov = await ops.certificate_overview(w.ws, ADMIN)
    assert ov["summary"]["expiring"] == 1 and ov["warnings"][0]["subject"] == "soon.example.com"
    assert ov["trust_anchors"][0]["source"] == "platform"
    assert ov["agent_ca_provisioned"] is True
    clock.advance(6 * 86400)
    assert (await ops.list_certificates(w.ws, ADMIN, state="expired"))["total"] == 1
    out = await run_once(svc.db, ops, health=False)
    assert out["cert_warnings"] >= 1
    # a controller bound to an expired certificate is reported unhealthy by the health engine
    ctl = await ops.update_controller(w.ws, LEAD, w.ctl["controller_id"], {"certificate_reference": soon["cert_id"]})
    chk = await ops.check_controller(w.ws, w.ctl["controller_id"])
    assert chk["checks"]["certificate_validity"]["status"] == "fail" and chk["overall"] == "unhealthy"


async def test_certificate_overview_degrades_when_agent_ca_missing(svc, ops, clock, monkeypatch):
    """The dashboard summary must not 500 just because the platform Agent CA was never
    provisioned (certificate_overview); a trust decision (validate_chain) must still
    fail loudly, since that case is security-relevant, not cosmetic."""
    w = await build_world(svc, ops, clock)
    soon = await ops.register_certificate(w.ws, LEAD, "endpoint", make_server_cert(clock(), days=5, cn="soon.example.com"))
    assert soon["state"] == "expiring"

    def raising_ca(self):
        raise RuntimeError("no agent CA key/cert found in AGENT_CA_DIR and generating one is disabled in production")

    monkeypatch.setattr(type(svc), "ca", property(raising_ca))

    ov = await ops.certificate_overview(w.ws, ADMIN)
    assert ov["agent_ca_provisioned"] is False
    assert ov["trust_anchors"] == []
    assert ov["summary"]["expiring"] == 1 and ov["warnings"][0]["subject"] == "soon.example.com"  # unaffected

    overview = await ops.overview(w.ws, ADMIN)
    assert overview["certificates"]["agent_ca_provisioned"] is False

    with pytest.raises(RuntimeError):
        await ops.list_trust_anchors(w.ws)
    with pytest.raises(RuntimeError):
        await ops.validate_chain(w.ws, make_server_cert(clock()), "server")


async def test_trust_anchors_and_chain_validation(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    # a certificate issued by the platform CA through enrollment validates
    e, key, res = await enroll(ops, w)
    v = await ops.validate_chain(w.ws, res["certificate_pem"], "client")
    assert v["valid"] and v["issuer"] == "Anaveshak Agent CA"
    # a self-signed stranger is not trusted
    stranger = make_server_cert(clock())
    v = await ops.validate_chain(w.ws, stranger, "client")
    assert not v["valid"] and any("no trusted issuer" in p for p in v["problems"])
    # only CA certificates are accepted as anchors
    await err(ops.add_trust_anchor(w.ws, LEAD, "not-a-ca", stranger), 422, "CA certificate")
    ca_pem = make_ca(clock())
    anchor = await ops.add_trust_anchor(w.ws, LEAD, "corp-root", ca_pem)
    await err(ops.add_trust_anchor(w.ws, LEAD, "dup", ca_pem), 409)
    anchors = await ops.list_trust_anchors(w.ws)
    assert [a["source"] for a in anchors] == ["platform", "registered"]
    await ops.remove_trust_anchor(w.ws, LEAD, anchor["anchor_id"])
    assert len(await ops.list_trust_anchors(w.ws)) == 1
    # revoked certificates stop validating
    await ops.revoke(w.ws, LEAD, "certificate", res["serial"], "leak")
    v = await ops.validate_chain(w.ws, res["certificate_pem"], "client")
    assert not v["valid"] and any("revoked" in p for p in v["problems"])
    # server (non-client) leaf lacks clientAuth
    v = await ops.validate_chain(w.ws, stranger, "server")
    assert not any("clientAuth" in p for p in v["problems"])


def make_ca(now, cn="Corp Root"):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, cn)])
    n = dt.datetime.fromtimestamp(now, dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(n - dt.timedelta(minutes=5)).not_valid_after(n + dt.timedelta(days=365)).add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM).decode()
