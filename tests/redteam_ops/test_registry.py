"""Controller registry + lifecycle, endpoint administration, health engine."""
import pytest

from siorf.intelligence.errors import IntelligenceError
from tests.redteam_ops.conftest import ADMIN, LEAD, OBS, OP, OUT, build_world

pytestmark = pytest.mark.asyncio


async def test_register_list_filter_and_duplicates(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    r = await ops.register_controller(w.ws, LEAD, w.cid, "ctl-remote", "remote", "staging", "2.1", "https://ctl.example.com:9443/api/", None, {"region": "eu", "api_key": "SECRET"})
    assert r["status"] == "REGISTERED" and r["observed_state"] == "unknown" and r["endpoint_reference"] == "https://ctl.example.com:9443/api"
    assert r["config"]["api_key"] == "[redacted]"                                      # secrets never come back
    with pytest.raises(IntelligenceError) as e:
        await ops.register_controller(w.ws, LEAD, w.cid, "ctl-remote", "remote", "staging", None, "https://x.example.com")
    assert e.value.status_code == 409
    allc = await ops.list_controllers(w.ws, ADMIN)
    assert allc["total"] == 2
    assert (await ops.list_controllers(w.ws, ADMIN, status="READY"))["total"] == 1
    assert (await ops.list_controllers(w.ws, ADMIN, q="remote"))["items"][0]["controller_name"] == "ctl-remote"
    page = await ops.list_controllers(w.ws, ADMIN, limit=1, offset=1)
    assert len(page["items"]) == 1 and page["total"] == 2


@pytest.mark.parametrize("ref", ["http://x.example.com", "https://user:pw@x.example.com", "https://169.254.169.254/latest", "ftp://x.example.com", "not a url", ""])
async def test_remote_controller_reference_validation(svc, ops, clock, ref):
    w = await build_world(svc, ops, clock)
    with pytest.raises(IntelligenceError) as e:
        await ops.register_controller(w.ws, LEAD, w.cid, "bad", "remote", "lab", None, ref)
    assert e.value.status_code == 422


async def test_registration_needs_campaign_role_and_a_live_campaign(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    with pytest.raises(IntelligenceError) as e:                                        # observer role may not write
        await ops.register_controller(w.ws, OBS, w.cid, "x1", "internal", "lab")
    assert e.value.status_code == 403
    with pytest.raises(IntelligenceError) as e:                                        # not a member at all
        await ops.register_controller(w.ws, OUT, w.cid, "x2", "internal", "lab")
    assert e.value.status_code == 403
    with pytest.raises(IntelligenceError) as e:
        await ops.register_controller(w.ws, LEAD, "no-such-campaign", "x3", "internal", "lab")
    assert e.value.status_code == 404
    await svc.cancel(w.ws, LEAD, w.cid, "done")
    with pytest.raises(IntelligenceError, match="cancelled"):
        await ops.register_controller(w.ws, LEAD, w.cid, "x4", "internal", "lab")


async def test_start_runs_a_real_health_check_and_lifecycle_follows_the_observation(svc, ops, clock, prober):
    w = await build_world(svc, ops, clock)
    assert w.ctl["status"] == "READY" and w.ctl["health_status"] == "healthy" and w.ctl["observed_state"] == "reachable"
    h = await ops.controller_health(w.ws, ADMIN, w.ctl["controller_id"])
    assert len(h["history"]) == 1 and h["last_successful_check"] and h["degradation_reasons"] == []
    checks = h["history"][0]["checks"]
    assert checks["database"]["status"] == "pass" and checks["queue"]["status"] == "not_applicable"      # unmeasurable things are not faked
    # remote controller that cannot be reached: INITIALIZING -> FAILED, never READY
    r = await ops.register_controller(w.ws, LEAD, w.cid, "ctl-r", "remote", "lab", None, "https://ctl.example.com")
    prober.http_ok = False
    r = await ops.start_controller(w.ws, LEAD, r["controller_id"])
    assert r["status"] == "FAILED" and r["observed_state"] == "unreachable" and r["health_status"] == "unhealthy"
    hist = await ops.controller_health(w.ws, ADMIN, r["controller_id"])
    assert any("api_availability" in x for x in hist["degradation_reasons"]) and "refused" in hist["last_error"]
    # recovery is an explicit action and needs a healthy observation
    prober.http_ok = True
    r = await ops.start_controller(w.ws, LEAD, r["controller_id"])
    assert r["status"] == "READY"
    # a later failed probe degrades the controller by itself
    prober.http_ok = False
    out = await ops.check_controller(w.ws, r["controller_id"])
    assert out["overall"] == "unhealthy" and (await ops.get_controller(w.ws, ADMIN, r["controller_id"]))["status"] == "FAILED"


async def test_health_check_timeout_is_reported_not_hung(svc, ops, clock, prober, monkeypatch):
    import asyncio
    from siorf.redteam_ops import registry as reg
    monkeypatch.setattr(reg, "HEALTH_TIMEOUT", 0.05)

    async def slow(url, timeout=5.0, cadata=None):
        await asyncio.sleep(5)

    prober.http_get = slow
    w = await build_world(svc, ops, clock)
    r = await ops.register_controller(w.ws, LEAD, w.cid, "ctl-slow", "remote", "lab", None, "https://slow.example.com")
    out = await ops.start_controller(w.ws, LEAD, r["controller_id"])
    assert out["status"] == "FAILED"
    h = await ops.controller_health(w.ws, ADMIN, r["controller_id"])
    assert "timed out" in h["history"][0]["checks"]["api_availability"]["detail"]


async def test_maintenance_and_invalid_transitions(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    cid = w.ctl["controller_id"]
    assert (await ops.set_maintenance(w.ws, LEAD, cid, True))["status"] == "MAINTENANCE"
    with pytest.raises(IntelligenceError):                                              # cannot be started again while in maintenance
        await ops.start_controller(w.ws, LEAD, cid)
    assert (await ops.set_maintenance(w.ws, LEAD, cid, False))["status"] == "READY"
    with pytest.raises(IntelligenceError) as e:                                         # READY -> INITIALIZING is not a transition
        await ops.start_controller(w.ws, LEAD, cid)
    assert e.value.status_code == 409


async def test_deactivation_requested_versus_observed(svc, ops, clock, prober):
    w = await build_world(svc, ops, clock)
    # internal: the platform stops it itself, so STOPPED is true immediately; endpoints stop admitting
    d = await ops.deactivate_controller(w.ws, LEAD, w.ctl["controller_id"], "decommission")
    assert d["status"] == "STOPPED" and d["observed_state"] == "stopped"
    assert (await ops.get_endpoint(w.ws, ADMIN, w.ep["endpoint_id"]))["status"] == "inactive"
    # remote: STOPPING until a probe actually finds it down
    r = await ops.register_controller(w.ws, LEAD, w.cid, "ctl-r2", "remote", "lab", None, "https://r2.example.com")
    r = await ops.start_controller(w.ws, LEAD, r["controller_id"])
    assert r["status"] == "READY"
    d = await ops.deactivate_controller(w.ws, LEAD, r["controller_id"], "retire")
    assert d["status"] == "STOPPING"                                                     # a database write is not proof it stopped
    await ops.check_controller(w.ws, r["controller_id"])                                 # still answering -> still STOPPING
    assert (await ops.get_controller(w.ws, ADMIN, r["controller_id"]))["status"] == "STOPPING"
    prober.http_ok = False
    await ops.check_controller(w.ws, r["controller_id"])                                 # now observed unreachable -> STOPPED
    final = await ops.get_controller(w.ws, ADMIN, r["controller_id"])
    assert final["status"] == "STOPPED" and final["observed_state"] == "unreachable"
    with pytest.raises(IntelligenceError):
        await ops.deactivate_controller(w.ws, LEAD, r["controller_id"], "")             # reason required


async def test_optimistic_locking_on_configuration(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    cid = w.ctl["controller_id"]
    v = (await ops.get_controller(w.ws, ADMIN, cid))["row_version"]
    out = await ops.update_controller(w.ws, LEAD, cid, {"version": "1.1"}, v)
    assert out["version"] == "1.1" and out["row_version"] == v + 1
    with pytest.raises(IntelligenceError, match="concurrently") as e:
        await ops.update_controller(w.ws, LEAD, cid, {"version": "1.2"}, v)             # stale version
    assert e.value.status_code == 409
    with pytest.raises(IntelligenceError):
        await ops.update_controller(w.ws, LEAD, cid, {}, None)                          # nothing to update


async def test_endpoint_registration_validation_and_no_listener(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    cid = w.ctl["controller_id"]
    assert w.ep["status"] == "active" and w.ep["listener_started_by_platform"] is False
    bad = [dict(protocol="ftp"), dict(hostname="169.254.169.254"), dict(port=0), dict(port=70000), dict(connection_limit=0), dict(allowed_networks=["nope"]),
           dict(enrollment_policy={"surprise": 1}), dict(enrollment_policy={"require_scope": False}), dict(enrollment_policy={"max_token_ttl_seconds": 5}), dict(expires_at=1.0)]
    for i, over in enumerate(bad):
        args = dict(controller_id=cid, name=f"e{i}", protocol="https", hostname="gw2.example.com", port=443)
        args.update(over)
        with pytest.raises(IntelligenceError) as e:
            await ops.register_endpoint(w.ws, LEAD, args["controller_id"], args["name"], args["protocol"], args["hostname"], args["port"], None, args.get("allowed_networks"),
                                        args.get("enrollment_policy"), args.get("connection_limit", 100), args.get("expires_at"))
        assert e.value.status_code == 422, over
    with pytest.raises(IntelligenceError) as e:                                          # duplicate name
        await ops.register_endpoint(w.ws, LEAD, cid, "ep-1", "https", "other.example.com", 443)
    assert e.value.status_code == 409


async def test_mtls_endpoint_needs_a_valid_bound_certificate_before_activation(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    ep = await ops.register_endpoint(w.ws, LEAD, w.ctl["controller_id"], "ep-mtls", "mtls", "mtls.example.com", 8444)
    det = await ops.get_endpoint(w.ws, ADMIN, ep["endpoint_id"])
    assert any(p["level"] == "error" for p in det["validation"])
    with pytest.raises(IntelligenceError, match="not valid"):
        await ops.activate_endpoint(w.ws, LEAD, ep["endpoint_id"])
    pem = make_server_cert(clock(), days=90)
    cert = await ops.register_certificate(w.ws, LEAD, "endpoint", pem, "endpoint", ep["endpoint_id"], "vault:secret/anaveshak/mtls-ep")
    await ops.update_endpoint(w.ws, LEAD, ep["endpoint_id"], {"certificate_reference": cert["cert_id"]})
    assert (await ops.activate_endpoint(w.ws, LEAD, ep["endpoint_id"]))["status"] == "active"


async def test_endpoint_activation_requires_serving_controller_and_active_campaign(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    r = await ops.register_controller(w.ws, LEAD, w.cid, "ctl-reg", "internal", "lab")
    ep = await ops.register_endpoint(w.ws, LEAD, r["controller_id"], "ep-2", "https", "gw3.example.com", 443)
    with pytest.raises(IntelligenceError, match="READY or DEGRADED"):
        await ops.activate_endpoint(w.ws, LEAD, ep["endpoint_id"])                       # controller still REGISTERED
    await svc.suspend(w.ws, LEAD, w.cid, "incident")
    with pytest.raises(IntelligenceError, match="suspended"):
        await ops.activate_endpoint(w.ws, LEAD, w.ep["endpoint_id"])


async def test_endpoint_health_checks_and_history(svc, ops, clock, prober):
    w = await build_world(svc, ops, clock)
    eid = w.ep["endpoint_id"]
    ok = await ops.check_endpoint(w.ws, eid)
    assert ok["overall"] == "healthy" and ok["checks"]["tls"]["status"] == "pass"
    prober.tls_ok = False
    bad = await ops.check_endpoint(w.ws, eid)
    assert bad["overall"] == "unhealthy" and "handshake" in bad["checks"]["tls"]["detail"]
    h = await ops.endpoint_health(w.ws, ADMIN, eid)
    assert h["health_status"] == "unhealthy" and len(h["history"]) == 2
    await ops.deactivate_endpoint(w.ws, LEAD, eid, "maintenance")
    inactive = await ops.check_endpoint(w.ws, eid)
    assert inactive["checks"]["tls"]["status"] == "not_applicable"                        # an endpoint that is not serving is not probed


async def test_endpoint_expiry_enforced_by_admission(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    ep = await ops.register_endpoint(w.ws, LEAD, w.ctl["controller_id"], "ep-exp", "https", "exp.example.com", 443, None, [], None, 10, clock() + 100)
    ep = await ops.activate_endpoint(w.ws, LEAD, ep["endpoint_id"])
    row = await ops._ep(w.ws, ep["endpoint_id"])
    assert await ops.endpoint_admission(w.ws, row, "1.2.3.4") is None
    clock.advance(200)
    assert "expired" in await ops.endpoint_admission(w.ws, row, "1.2.3.4")


def make_server_cert(now, days=90, cn="gw.example.com"):
    import datetime as dt
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, cn)])
    n = dt.datetime.fromtimestamp(now, dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(n - dt.timedelta(minutes=5)).not_valid_after(n + dt.timedelta(days=days)).sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM).decode()
