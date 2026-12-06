"""Network adapters check every resolved address and connect to it; execute_plan claims each item atomically."""
import asyncio
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from siorf.validation import adapters as ad
from tests.validation.conftest import LEAD, OP, publish, version_module
from tests.validation.test_registry_and_engine import approve_plan, make_plan

pytestmark = pytest.mark.asyncio

ALWAYS_REFUSED = ("169.254.169.254", "fe80::1", "224.0.0.1", "0.0.0.0", "::", "240.0.0.1", "fd00:ec2::254", "100.100.100.200", "::ffff:169.254.169.254")
PRIVATE = ("10.1.2.3", "172.16.0.1", "192.168.1.1", "100.64.0.1", "fc00::1", "::ffff:10.0.0.1", "127.0.0.1", "::1")


def fake_dns(monkeypatch, table, seen=None):
    real = socket.getaddrinfo

    def lookup(host, port, *a, **k):
        if host not in table:
            return real(host, port, *a, **k)
        if seen is not None:
            seen.append(host)
        if not table[host]:
            raise socket.gaierror("no such host")
        return [(socket.AF_INET6 if ":" in x else socket.AF_INET, socket.SOCK_STREAM, 6, "", (x, port)) for x in table[host]]

    monkeypatch.setattr(socket, "getaddrinfo", lookup)


async def test_address_rules(monkeypatch):
    monkeypatch.delenv(ad.LOOPBACK_ENV, raising=False)
    monkeypatch.delenv(ad.PRIVATE_ENV, raising=False)
    assert ad.address_allowed("8.8.8.8") and ad.address_allowed("2606:4700:4700::1111")
    assert not any(ad.address_allowed(a) for a in ALWAYS_REFUSED + PRIVATE)
    monkeypatch.setenv(ad.PRIVATE_ENV, "0.0.0.0/0,::/0,junk")
    assert all(ad.address_allowed(a) for a in PRIVATE)
    assert not any(ad.address_allowed(a) for a in ALWAYS_REFUSED)                 # not even when listed
    monkeypatch.setenv(ad.PRIVATE_ENV, "10.1.0.0/16")
    assert ad.address_allowed("10.1.2.3") and not ad.address_allowed("10.2.0.1") and not ad.address_allowed("127.0.0.1")


async def test_every_resolved_address_is_checked_and_failures_refuse(monkeypatch):
    monkeypatch.delenv(ad.PRIVATE_ENV, raising=False)
    fake_dns(monkeypatch, {"mixed.test": ["8.8.8.8", "169.254.169.254"], "inside.test": ["10.0.0.5"], "gone.test": [], "ok.test": ["8.8.8.8"]})
    for host in ("mixed.test", "inside.test", "gone.test"):
        with pytest.raises(ad.PolicyViolation):
            ad.checked_addresses(host, 443)
    assert ad.checked_addresses("ok.test", 443) == ["8.8.8.8"]
    for adapter, inp in (("tls-configuration-check", {"host": "inside.test"}), ("http-security-headers-check", {"url": "https://inside.test/"})):
        ctx = ad.RunContext(asset=None, input=inp, config={"required": ["x-frame-options"]}, allowed_targets=[("inside.test", 443)], limits=ad.Limits())
        with pytest.raises(ad.PolicyViolation, match="not allowed"):
            await ad.get_adapter(adapter).run(ctx)


async def test_connection_goes_to_the_checked_address_without_a_second_lookup(monkeypatch):
    monkeypatch.setenv(ad.LOOPBACK_ENV, "true")
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")                        # must be ignored
    hosts = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            hosts.append(self.headers["Host"])
            self.send_response(200)
            self.send_header("X-Frame-Options", "DENY")
            self.end_headers()

        def log_message(self, *a):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        port, seen = server.server_address[1], []
        fake_dns(monkeypatch, {"rebind.test": ["127.0.0.1"]}, seen)
        ctx = ad.RunContext(asset=None, input={"url": f"http://rebind.test:{port}/"}, config={"required": ["x-frame-options"]}, allowed_targets=[("rebind.test", port)], limits=ad.Limits())
        out = await ad.get_adapter("http-security-headers-check").run(ctx)
        assert out.status == "NOT_REPRODUCED" and hosts == [f"rebind.test:{port}"] and seen == ["rebind.test"]
    finally:
        server.shutdown()
        server.server_close()


async def test_concurrent_execute_runs_each_item_once(vs, pubkey, world, monkeypatch):
    await publish(vs, pubkey, version_module())
    plan = await make_plan(vs, world)
    await approve_plan(vs, plan["plan_id"])
    original, calls = vs.run_item, []

    async def slow(*args, **kwargs):
        calls.append(args)
        await asyncio.sleep(0.05)
        return await original(*args, **kwargs)

    monkeypatch.setattr(vs, "run_item", slow)
    out = await asyncio.gather(*(vs.execute_plan("w1", OP, plan["plan_id"]) for _ in range(3)), return_exceptions=True)
    assert len(calls) == 1 and sum(len(x["results"]) for x in out if isinstance(x, dict)) == 1, out
    assert all(getattr(x, "status_code", None) == 409 for x in out if not isinstance(x, dict)), out
    assert (await vs.list_results("w1", LEAD))["total"] == 1
    assert (await vs.get_plan("w1", LEAD, plan["plan_id"]))["status"] == "completed"


async def test_a_claim_is_returned_when_no_result_was_recorded(vs, pubkey, world, monkeypatch):
    await publish(vs, pubkey, version_module())
    plan = await make_plan(vs, world)
    await approve_plan(vs, plan["plan_id"])

    async def boom(*args, **kwargs):
        raise RuntimeError("storage down")

    monkeypatch.setattr(vs, "run_item", boom)
    with pytest.raises(RuntimeError):
        await vs.execute_plan("w1", OP, plan["plan_id"])
    assert [i["status"] for i in (await vs.get_plan("w1", LEAD, plan["plan_id"]))["items"]] == ["pending"]
