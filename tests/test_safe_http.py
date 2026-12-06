"""SSRF protection for settings-supplied URLs, the Jira client (which was unusable: it relied on base_url/auth/.json() that its HTTP client did not provide), and `Database.execute` row counts
(seven delete endpoints answered 500 because it returned None)."""
import asyncio
import base64
import datetime
import ipaddress
import json
import ssl

import aiohttp
import pytest
from aiohttp import web

from siorf.integrations.jira import JIRAIntegration
from siorf.storage.database import Database
from siorf.storage.exec_result import ExecuteResult
from siorf.utils.safe_http import ALLOW_ENV, OutboundBlocked, SafeHTTPClient, address_allowed, check_url, resolve_allowed

pytestmark = pytest.mark.asyncio


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.0.0.1", "172.16.5.5", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1", "::1", "fe80::1", "fc00::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "2002:7f00:1::"])
async def test_non_public_addresses_are_blocked_by_default(ip, monkeypatch):
    monkeypatch.delenv(ALLOW_ENV, raising=False)
    assert address_allowed(ip) is False


async def test_public_addresses_pass_and_private_ones_only_when_listed(monkeypatch):
    monkeypatch.delenv(ALLOW_ENV, raising=False)
    assert address_allowed("93.184.216.34") and address_allowed("2606:2800:220:1:248:1893:25c8:1946")
    monkeypatch.setenv(ALLOW_ENV, "10.20.0.0/16, not-a-network")
    assert address_allowed("10.20.3.4") and not address_allowed("10.21.0.1") and not address_allowed("127.0.0.1")
    monkeypatch.setenv(ALLOW_ENV, "0.0.0.0/0, ::/0")
    assert not address_allowed("169.254.169.254") and not address_allowed("fe80::1"), "metadata/link-local can never be allowed"


@pytest.mark.parametrize("url", ["file:///etc/passwd", "gopher://x", "ftp://h/", "http://", "http://169.254.169.254/latest/meta-data/", "http://[::1]:8000/", "http://127.0.0.1/", "http://10.1.1.1/x", "http://x:99999/"])
async def test_url_checks(url, monkeypatch):
    monkeypatch.delenv(ALLOW_ENV, raising=False)
    with pytest.raises(OutboundBlocked):
        check_url(url)


async def test_names_that_resolve_to_internal_addresses_are_blocked(monkeypatch):
    monkeypatch.delenv(ALLOW_ENV, raising=False)
    for host in ("localhost",):
        with pytest.raises(OutboundBlocked, match="not allowed"):
            await resolve_allowed(host, 80)
    with pytest.raises(OutboundBlocked):
        await SafeHTTPClient().get("http://localhost:1/")


async def serve(handler):
    app = web.Application()
    app.router.add_route("*", "/{tail:.*}", handler)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    return runner, site._server.sockets[0].getsockname()[1]


async def test_real_requests_do_not_follow_redirects_and_cap_responses(monkeypatch):
    monkeypatch.setenv(ALLOW_ENV, "127.0.0.0/8")
    hits = []

    async def handler(req):
        hits.append(req.path)
        if req.path == "/redirect":
            raise web.HTTPFound("/secret")
        if req.path == "/huge":
            return web.Response(body=b"x" * (3 * 1024 * 1024))
        return web.json_response({"ok": True, "got": await req.text()})
    runner, port = await serve(handler)
    try:
        c = SafeHTTPClient({"timeout": 5})
        r = await c.post(f"http://127.0.0.1:{port}/a", json={"k": 1})
        assert r.status_code == 200 and json.loads(r.json()["got"]) == {"k": 1}
        assert (await c.get(f"http://127.0.0.1:{port}/redirect")).status_code == 302 and "/secret" not in hits
        with pytest.raises(OutboundBlocked, match="size"):
            await c.get(f"http://127.0.0.1:{port}/huge")
    finally:
        await runner.cleanup()


async def test_jira_creates_and_transitions_issues_against_a_real_http_server(monkeypatch):
    monkeypatch.setenv(ALLOW_ENV, "127.0.0.0/8")
    seen = []

    async def handler(req):
        seen.append((req.method, req.path, req.headers.get("Authorization")))
        if req.path == "/rest/api/3/issue":
            return web.json_response({"key": "SEC-1", "id": "100"}, status=201)
        if req.method == "GET":
            return web.json_response({"transitions": [{"id": "31", "to": {"name": "Done"}}]})
        return web.Response(status=204)
    runner, port = await serve(handler)
    try:
        j = JIRAIntegration(config={"jira_url": f"http://127.0.0.1:{port}", "jira_email": "bot@example.test", "jira_api_token": "tok", "jira_project_key": "SEC"})
        t = await j.create_ticket_from_finding({"vulnerability": "x", "severity": "high", "endpoint": "/e"}, "f1", "s1")
        assert t and t["ticket_key"] == "SEC-1"
        assert await j.update_ticket_status("SEC-1", "Done") is True
        auth = "Basic " + base64.b64encode(b"bot@example.test:tok").decode()
        assert all(a == auth for _, _, a in seen) and [p for _, p, _ in seen] == ["/rest/api/3/issue", "/rest/api/3/issue/SEC-1/transitions", "/rest/api/3/issue/SEC-1/transitions"]
    finally:
        await runner.cleanup()


async def test_basic_credentials_are_never_sent_to_another_host(monkeypatch):
    monkeypatch.setenv(ALLOW_ENV, "127.0.0.0/8")
    seen = []

    async def handler(req):
        seen.append(req.headers.get("Authorization"))
        return web.Response(text="ok")
    runner, port = await serve(handler)
    try:
        c = SafeHTTPClient({"base_url": "https://jira.example.test", "auth": {"type": "basic", "username": "u", "password": "p"}})
        await c.get(f"http://127.0.0.1:{port}/other")
        assert seen == [None]
    finally:
        await runner.cleanup()


def self_signed(tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1).not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False).add_extension(x509.BasicConstraints(True, None), True).sign(key, hashes.SHA256()))
    pem = cert.public_bytes(serialization.Encoding.PEM)
    (tmp_path / "c.pem").write_bytes(pem)
    (tmp_path / "k.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.load_cert_chain(tmp_path / "c.pem", tmp_path / "k.pem")
    return ctx, pem.decode()


async def test_certificates_are_always_verified(tmp_path, monkeypatch):
    monkeypatch.setenv(ALLOW_ENV, "127.0.0.0/8")
    ctx, ca = self_signed(tmp_path)
    app = web.Application()
    app.router.add_get("/", lambda r: _ok())
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0, ssl_context=ctx)
    await site.start()
    url = f"https://127.0.0.1:{site._server.sockets[0].getsockname()[1]}/"
    try:
        with pytest.raises(aiohttp.ClientConnectorCertificateError):
            await SafeHTTPClient({"timeout": 5}).get(url)
        assert (await SafeHTTPClient({"timeout": 5, "ca_pem": ca}).get(url)).status_code == 200
    finally:
        await runner.cleanup()


async def _ok():
    return web.Response(text="ok")


async def test_execute_reports_affected_rows(tmp_path):
    d = Database(str(tmp_path / "r.db"))
    await d.connect()
    await d.execute("CREATE TABLE t (a INTEGER)")
    assert (await d.execute("INSERT INTO t VALUES (1)")).rowcount == 1
    assert (await d.execute("DELETE FROM t WHERE a = ?", (2,))).rowcount == 0
    assert (await d.execute("DELETE FROM t WHERE a = ?", (1,))).rowcount == 1
    await d.close()
    assert [ExecuteResult.from_status(s).rowcount for s in ("DELETE 3", "INSERT 0 1", "UPDATE 0", "CREATE TABLE", None)] == [3, 1, 0, -1, -1]
