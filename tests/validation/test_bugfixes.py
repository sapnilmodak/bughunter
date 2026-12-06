"""Regressions for Phase 4C defects."""
import asyncio
import datetime as dt
import socket
import ssl
import threading

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from siorf.intelligence.errors import IntelligenceError
from siorf.validation.adapters import PolicyViolation, RunContext, Limits, get_adapter
from siorf.validation.engine import _redacted
from tests.validation.conftest import LEAD, OUT, publish, version_module

pytestmark = pytest.mark.asyncio


async def plan(vs, world):
    return await vs.create_plan("w1", LEAD, world.cid, "plan", [{"asset_id": "h1", "module_id": "nginx-version", "input": {"asset_id": "h1"}}], "lab")


async def test_revising_a_finished_plan_leaves_no_orphan_draft(vs, pubkey, world):
    await publish(vs, pubkey, version_module())
    p = await plan(vs, world)
    await vs.cancel_plan("w1", LEAD, p["plan_id"], "no longer needed")
    with pytest.raises(IntelligenceError) as exc:
        await vs.revise_plan("w1", LEAD, p["plan_id"])
    assert exc.value.status_code == 409
    assert (await vs.list_plans("w1", LEAD))["total"] == 1


async def test_non_members_cannot_probe_a_campaign_scope(vs, pubkey, world):
    await publish(vs, pubkey, version_module())
    for call in (vs.compatibility("w1", OUT, "h1", None, "lab", world.cid), vs.analyze_preconditions("w1", OUT, "nginx-version", None, "h1", None, world.cid)):
        with pytest.raises(IntelligenceError) as exc:
            await call
        assert exc.value.status_code == 404
    assert (await vs.compatibility("w1", OUT, "h1", None, "lab", None))["environment"] == "lab"
    assert (await vs.compatibility("w1", LEAD, "h1", None, "lab", world.cid))["total"] >= 1


async def test_overview_counts_only_trusted_publishers(vs, pubkey, world):
    pid = (await vs.list_publishers("w1"))[0]["publisher_id"]
    from tests.validation.conftest import ADMIN
    await vs.revoke_publisher("w1", ADMIN, pid, "compromised")
    assert (await vs.overview("w1", ADMIN))["publishers"] == 0


def test_redact_names_also_cover_evidence():
    assert _redacted({"host": "h", "nested": [{"host": "h", "port": 1}]}, {"host"}) == {"host": "[redacted]", "nested": [{"host": "[redacted]", "port": 1}]}


def test_allowlist_compares_host_names_case_insensitively():
    ctx = RunContext(asset=None, input={}, config={}, allowed_targets=[("App1.Example.com", 443)], limits=Limits())
    ctx.guard("app1.example.com", 443)
    with pytest.raises(PolicyViolation):
        ctx.guard("app2.example.com", 443)


def _self_signed(tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1)
            .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=90)).sign(key, hashes.SHA256()))
    (tmp_path / "c.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "k.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return str(tmp_path / "c.pem"), str(tmp_path / "k.pem")


@pytest.mark.filterwarnings("ignore::DeprecationWarning")
async def test_tls_check_observes_an_obsolete_protocol_instead_of_failing(tmp_path):
    cert, key = _self_signed(tmp_path)
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(cert, key)
    server.minimum_version = server.maximum_version = ssl.TLSVersion.TLSv1_1
    server.set_ciphers("DEFAULT:@SECLEVEL=0")
    sock = socket.create_server(("127.0.0.1", 0))
    sock.settimeout(15)
    port = sock.getsockname()[1]

    def serve():
        for _ in range(2):                      # the refused default handshake, then the observing one
            try:
                raw, _addr = sock.accept()
                with server.wrap_socket(raw, server_side=True) as s:
                    s.recv(1)
            except OSError:
                pass

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    try:
        ctx = RunContext(asset=None, input={"host": "127.0.0.1", "port": port}, config={"min_tls": "TLSv1.2"}, allowed_targets=[("127.0.0.1", port)], limits=Limits(timeout_seconds=15))
        out = await asyncio.wait_for(get_adapter("tls-configuration-check").run(ctx), 30)
    finally:
        sock.close()
    assert out.status == "VALIDATED" and "TLSv1.1" in out.summary and out.evidence["verified"] is False, out
