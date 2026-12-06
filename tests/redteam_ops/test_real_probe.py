"""REAL network verification (loopback sockets, real TLS handshakes, no fake prober): a remote controller is an actual HTTPS server whose certificate is issued by a private CA.

Covers what the fake-prober tests cannot: certificate-chain + hostname verification, trust anchors extending the verification roots, TLS version reporting, a controller going down
being OBSERVED (unreachable) rather than assumed, and STOPPING -> STOPPED only after that observation."""
import asyncio
import datetime as dt
import ipaddress
import ssl
import tempfile

import pytest
import pytest_asyncio
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from siorf.intelligence.errors import IntelligenceError
from siorf.redteam_ops.prober import Prober
from siorf.redteam_ops.service import OpsService
from tests.redteam_ops.conftest import ADMIN, LEAD, build_world

pytestmark = pytest.mark.asyncio


def _pem(obj, priv=False):
    if priv:
        return obj.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return obj.public_bytes(serialization.Encoding.PEM)


def make_pki(now):
    n = dt.datetime.fromtimestamp(now, dt.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "Private Controller CA")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(n - dt.timedelta(minutes=5)).not_valid_after(n + dt.timedelta(days=30)).add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
          .sign(ca_key, hashes.SHA256()))
    key = ec.generate_private_key(ec.SECP256R1())
    srv = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "controller")])).issuer_name(ca_name).public_key(key.public_key())
           .serial_number(x509.random_serial_number()).not_valid_before(n - dt.timedelta(minutes=5)).not_valid_after(n + dt.timedelta(days=30))
           .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False).sign(ca_key, hashes.SHA256()))
    return ca, srv, key


class HttpsController:
    """A tiny real HTTPS controller: answers GET /health with 200 over TLS."""

    def __init__(self, srv_cert, srv_key):
        self.dir = tempfile.mkdtemp()
        self.cert_path, self.key_path = f"{self.dir}/c.pem", f"{self.dir}/k.pem"
        open(self.cert_path, "wb").write(_pem(srv_cert))
        open(self.key_path, "wb").write(_pem(srv_key, True))
        self.server, self.port, self.hits = None, 0, 0

    async def _handle(self, reader, writer):
        try:
            await reader.readuntil(b"\r\n\r\n")
            self.hits += 1
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()

    async def start(self, port=0):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(self.cert_path, self.key_path)
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", port, ssl=ctx)
        self.port = self.server.sockets[0].getsockname()[1]

    async def stop(self):
        if self.server:
            self.server.close()
            await self.server.wait_closed()
            self.server = None


@pytest_asyncio.fixture
async def real_ops(svc):
    o = OpsService(svc, Prober())                                    # the REAL prober
    await o.ensure_schema()
    return o


async def test_remote_controller_against_a_real_tls_server(svc, real_ops, clock):
    import time
    ops = real_ops
    ca, srv, key = make_pki(time.time())
    server = HttpsController(srv, key)
    await server.start()
    try:
        w = await build_world(svc, ops, clock)
        ref = f"https://127.0.0.1:{server.port}"
        ctl = await ops.register_controller(w.ws, LEAD, w.cid, "ctl-real", "remote", "lab", "1.0", ref)
        # 1. private CA is NOT trusted yet: the real handshake fails verification and the controller is FAILED, never READY
        out = await ops.start_controller(w.ws, LEAD, ctl["controller_id"])
        assert out["status"] == "FAILED" and out["observed_state"] == "unreachable"
        h = await ops.controller_health(w.ws, ADMIN, ctl["controller_id"])
        assert "SSL" in h["last_error"] or "certificate" in h["last_error"].lower() or "CERTIFICATE_VERIFY_FAILED" in h["last_error"]
        assert server.hits == 0                                       # verification failed before any HTTP request was sent
        # 2. register the CA as a workspace trust anchor: now the same server verifies, chain + hostname (IP SAN) checked for real
        await ops.add_trust_anchor(w.ws, LEAD, "private-controller-ca", _pem(ca).decode())
        out = await ops.start_controller(w.ws, LEAD, ctl["controller_id"])
        assert out["status"] == "READY" and out["observed_state"] == "reachable" and out["health_status"] == "healthy"
        assert server.hits >= 1
        chk = (await ops.controller_health(w.ws, ADMIN, ctl["controller_id"]))["history"][0]["checks"]["api_availability"]
        assert chk["status"] == "pass" and "HTTP 200" in chk["detail"]
        # 3. real endpoint TLS probe: handshake succeeds and the negotiated version is reported
        ep = await ops.register_endpoint(w.ws, LEAD, ctl["controller_id"], "ep-real", "https", "127.0.0.1", server.port, None, ["127.0.0.0/8"], None, 10)
        ep = await ops.activate_endpoint(w.ws, LEAD, ep["endpoint_id"])
        res = await ops.check_endpoint(w.ws, ep["endpoint_id"])
        assert res["overall"] == "healthy" and res["checks"]["tls"]["tls_version"] in ("TLSv1.3", "TLSv1.2")
        # 4. the controller goes down: the next probe OBSERVES it; lifecycle follows the observation
        await server.stop()
        down = await ops.check_controller(w.ws, ctl["controller_id"])
        assert down["observed_state"] == "unreachable" and down["overall"] == "unhealthy"
        assert (await ops.get_controller(w.ws, ADMIN, ctl["controller_id"]))["status"] == "FAILED"
        bad = await ops.check_endpoint(w.ws, ep["endpoint_id"])
        assert bad["overall"] == "unhealthy" and bad["checks"]["tls"]["status"] == "fail"
    finally:
        await server.stop()


async def test_remote_deactivation_waits_for_the_real_controller_to_stop(svc, real_ops, clock):
    import time
    ops = real_ops
    ca, srv, key = make_pki(time.time())
    server = HttpsController(srv, key)
    await server.start()
    try:
        w = await build_world(svc, ops, clock)
        await ops.add_trust_anchor(w.ws, LEAD, "ca", _pem(ca).decode())
        ctl = await ops.register_controller(w.ws, LEAD, w.cid, "ctl-real2", "remote", "lab", None, f"https://127.0.0.1:{server.port}")
        assert (await ops.start_controller(w.ws, LEAD, ctl["controller_id"]))["status"] == "READY"
        d = await ops.deactivate_controller(w.ws, LEAD, ctl["controller_id"], "retire")
        assert d["status"] == "STOPPING"
        await ops.check_controller(w.ws, ctl["controller_id"])                          # still serving -> stays STOPPING
        assert (await ops.get_controller(w.ws, ADMIN, ctl["controller_id"]))["status"] == "STOPPING"
        await server.stop()                                                             # the operator really stops the process
        await ops.check_controller(w.ws, ctl["controller_id"])
        final = await ops.get_controller(w.ws, ADMIN, ctl["controller_id"])
        assert final["status"] == "STOPPED" and final["observed_state"] == "unreachable"
    finally:
        await server.stop()


async def test_prober_refuses_plain_http_and_wrong_hostnames(real_ops):
    p = Prober()
    assert (await p.http_get("http://127.0.0.1:1/health"))["error"] == "only https:// endpoints are probed"
    import time
    ca, srv, key = make_pki(time.time())
    server = HttpsController(srv, key)
    await server.start()
    try:
        pem = _pem(ca).decode()
        ok = await p.http_get(f"https://127.0.0.1:{server.port}/health", 5, pem)
        assert ok["ok"] and ok["status"] == 200
        wrong = await p.http_get(f"https://localhost:{server.port}/health", 5, pem)     # certificate has an IP SAN only: hostname mismatch must fail
        assert not wrong["ok"] and wrong["status"] is None
        tls = await p.tls_probe("127.0.0.1", server.port, 5, pem)
        assert tls["ok"] and tls["tls_version"] in ("TLSv1.3", "TLSv1.2")
        assert not (await p.tls_probe("127.0.0.1", server.port, 5))["ok"]               # without the anchor it is untrusted
    finally:
        await server.stop()
