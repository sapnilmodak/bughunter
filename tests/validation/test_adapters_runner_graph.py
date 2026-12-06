"""Adapters against REAL loopback TLS/HTTPS servers, runner limits (timeout, egress, budget), and the attack-graph link."""
import asyncio
import json
import time

import pytest

from siorf.validation import adapters as ad
from tests.redteam_ops.test_real_probe import HttpsController, _pem, make_pki
from tests.reasoning.conftest import put_finding
from tests.validation.conftest import APR, LEAD, OP, APPR1, build_manifest, publish, version_module
from tests.validation.test_registry_and_engine import approve_plan, make_plan, refused

pytestmark = pytest.mark.asyncio


def rctx(port, cfg, inp=None, cadata=None, max_requests=3, targets=None):
    return ad.RunContext(asset=None, input=inp or {"host": "127.0.0.1", "port": port}, config=cfg, allowed_targets=targets if targets is not None else [("127.0.0.1", port)],
                         limits=ad.Limits(10, max_requests, 100000), cadata=cadata)


class HeaderServer(HttpsController):
    def __init__(self, cert, key, headers=b"", status=b"200 OK"):
        super().__init__(cert, key)
        self.extra, self.status = headers, status

    async def _handle(self, reader, writer):
        try:
            await reader.readuntil(b"\r\n\r\n")
            self.hits += 1
            writer.write(b"HTTP/1.1 " + self.status + b"\r\n" + self.extra + b"Content-Length: 0\r\nConnection: close\r\n\r\n")
            await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()


async def test_guard_enforces_allowlist_and_budget():
    c = rctx(443, {}, targets=[("a.example.com", 443)], max_requests=1)
    with pytest.raises(ad.PolicyViolation):
        c.guard("evil.example.com", 443)
    with pytest.raises(ad.PolicyViolation):
        c.guard("a.example.com", 8443)
    c.guard("a.example.com", 443)
    with pytest.raises(ad.PolicyViolation):
        c.guard("a.example.com", 443)                                                # budget of 1 exhausted


async def test_tls_adapter_real_handshake_trust_and_expiry():
    ca, srv, key = make_pki(time.time())
    s = HttpsController(srv, key)
    await s.start()
    try:
        a = ad.get_adapter("tls-configuration-check")
        out = await a.run(rctx(s.port, {"min_tls": "TLSv1.2", "min_cert_days": 7}))        # private CA not trusted: still observed, not an error
        names = {o.name: o.value for o in out.observations}
        assert names["negotiated_protocol"] in ("TLSv1.2", "TLSv1.3") and names["chain_and_hostname_verified"] is False
        assert out.status == "NOT_REPRODUCED" and s.hits == 0                              # no application data sent
        out = await a.run(rctx(s.port, {"min_tls": "TLSv1.2", "min_cert_days": 7}, cadata=_pem(ca).decode()))
        assert {o.name: o.value for o in out.observations}["chain_and_hostname_verified"] is True
        out = await a.run(rctx(s.port, {"min_tls": "TLSv1.2", "min_cert_days": 90}))       # 30-day cert vs 90-day policy -> observed problem
        assert out.status == "VALIDATED" and "expires" in out.summary
        out = await a.run(rctx(s.port, {"min_tls": "TLSv1.2", "require_trusted_chain": True}))
        assert out.status == "VALIDATED" and "not verified" in out.summary
        with pytest.raises(ad.PolicyViolation):
            await a.run(rctx(s.port, {}, targets=[("127.0.0.1", s.port + 1)]))             # outside the allowlist: nothing is sent
    finally:
        await s.stop()


async def test_http_headers_adapter_reports_missing_and_does_not_follow_redirects():
    ca, srv, key = make_pki(time.time())
    s = HeaderServer(srv, key, b"Location: https://127.0.0.1:1/\r\nStrict-Transport-Security: max-age=1\r\n", b"302 Found")
    await s.start()
    try:
        a = ad.get_adapter("http-security-headers-check")
        c = rctx(s.port, {"required": ["strict-transport-security", "content-security-policy"]}, {"url": f"https://127.0.0.1:{s.port}/"}, cadata=_pem(ca).decode())
        out = await a.run(c)
        assert out.status == "VALIDATED" and out.evidence["missing"] == ["content-security-policy"] and out.evidence["status"] == 302
        assert s.hits == 1                                                                   # the redirect target was never contacted
    finally:
        await s.stop()


async def test_adapter_config_validation():
    assert ad.get_adapter("tls-configuration-check").validate_config({"min_tls": "SSLv3"})
    assert ad.get_adapter("http-security-headers-check").validate_config({"required": ["Bad Header"]})
    assert ad.get_adapter("software-version-check").validate_config({"software": "x", "affected": {"foo": 1}})
    assert ad.get_adapter("asset-configuration-check").validate_config({"conditions": [{"key": "a", "op": "run"}]})
    with pytest.raises(KeyError):
        ad.get_adapter("shell")


class SlowAdapter(ad.Adapter):
    adapter_id = "slow-check"
    categories = ("tls_certificate",)

    async def run(self, ctx):
        await asyncio.sleep(30)


class BoomAdapter(ad.Adapter):
    adapter_id = "boom-check"
    categories = ("tls_certificate",)

    async def run(self, ctx):
        raise RuntimeError("secret-token-123 leaked in message")


async def run_custom(vs, pubkey, world, aid, **over):
    m = build_manifest(module_id=aid, adapter=aid, config={}, **over)
    await publish(vs, pubkey, m)
    p = await vs.create_plan("w1", LEAD, world.cid, "p", [{"asset_id": "h1", "module_id": aid, "input": {"host": "app1.example.com"}}], "lab")
    await approve_plan(vs, p["plan_id"])
    return (await vs.execute_plan("w1", OP, p["plan_id"]))["results"][0]


async def test_timeout_is_enforced_and_recorded(vs, pubkey, world, monkeypatch):
    monkeypatch.setitem(ad.REGISTRY, "slow-check", SlowAdapter())
    t0 = time.time()
    r = await run_custom(vs, pubkey, world, "slow-check", execution={"timeout_seconds": 1, "max_requests": 1, "max_output_bytes": 2048})
    assert r["status"] == "EXECUTION_FAILED" and "timed out" in r["summary"] and time.time() - t0 < 15


async def test_adapter_crash_is_a_failed_result_not_a_success(vs, pubkey, world, monkeypatch):
    monkeypatch.setitem(ad.REGISTRY, "boom-check", BoomAdapter())
    r = await run_custom(vs, pubkey, world, "boom-check")
    assert r["status"] == "EXECUTION_FAILED"
    assert "secret-token-123" not in json.dumps(r)                                          # the exception text must not reach the summary


# ------------------------------------------------------------------ graph + finding link
async def put_path(db, ws, aid, pid, steps):
    t = time.time()
    await db.execute("INSERT INTO rs_graphs (graph_id,workspace_id,digest,data,created_by,created_at) VALUES (?,?,?,?,?,?)", ("g1", ws, "d1", "{}", "t", t))
    await db.execute("INSERT INTO rs_analyses (analysis_id,workspace_id,graph_id,entry,ruleset_digest,engine_version,status,created_by,created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                     (aid, ws, "g1", "e", "r", "1", "done", "t", t))
    await db.execute("INSERT INTO rs_paths (workspace_id,analysis_id,path_id,status,level,score,goal_kind,hops,data,created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                     (ws, aid, pid, "plausible", "medium", 50, "x", len(steps), json.dumps({"steps": steps}), time.time()))


async def test_path_plan_checks_steps_but_never_proves_the_chain(vs, pubkey, world, svc):
    await publish(vs, pubkey, version_module())
    await put_finding(svc.db, "w1", "f1", "h1", "old nginx", 1)
    steps = [{"index": 0, "label": "exploit nginx", "refs": {"finding_id": "f1"}, "preconditions": [{"kind": "finding_verified", "status": "conditional", "explanation": "reported only"}]},
             {"index": 1, "label": "pivot", "refs": {}}]
    await put_path(svc.db, "w1", "an1", "p1", steps)
    out = await vs.plan_from_path("w1", LEAD, world.cid, "an1", "p1")
    assert [c["step"] for c in out["covered_steps"]] == [0] and out["uncovered_steps"][0]["step"] == 1 and "cannot prove" in out["note"]
    pv = await vs.path_validation("w1", LEAD, "an1", "p1")
    assert pv["chain_proven"] is False and pv["coverage"]["validated"] == 0 and pv["coverage"]["unvalidated"] == 2
    await refused(vs.path_validation("w2", LEAD, "an1", "p1"), 404)                         # other workspace cannot see the path
