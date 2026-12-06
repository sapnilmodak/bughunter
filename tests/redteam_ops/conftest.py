"""Fixtures for Phase 4B. Re-uses the Phase 4A fixtures (templated SQLite database, fake clock, CampaignService with a throw-away CA) and adds the operations service with a fake
network prober, so no test touches a real network."""
import os

import pytest
import pytest_asyncio

os.environ.setdefault("REDTEAM_ALLOW_LOOPBACK_ENDPOINTS", "true")

from tests.campaigns.conftest import *  # noqa: F401,F403  (fixtures: clock, template_db, db, audit, svc; actors; make_active)
from tests.campaigns.conftest import ADMIN, LEAD, OP, APPR1, OBS, OUT, make_active  # noqa: F401
from tests.campaigns.test_identity_agents_report import make_agent_key, sign_hb  # noqa: F401
from tests.reasoning.conftest import put_asset

from siorf.redteam_ops.service import OpsService


class FakeProber:
    """Scriptable replacement for the real prober: tests flip `http_ok` / `tls_ok` to simulate a controller or endpoint going down."""

    def __init__(self):
        self.http_ok, self.tls_ok, self.calls = True, True, []

    async def http_get(self, url, timeout=5.0, cadata=None):
        self.calls.append(("http", url))
        return {"ok": self.http_ok, "status": 200 if self.http_ok else None, "ms": 3.0, "error": None if self.http_ok else "ConnectionRefusedError: refused"}

    async def tls_probe(self, host, port, timeout=5.0, cadata=None):
        self.calls.append(("tls", host, port))
        return {"ok": self.tls_ok, "ms": 4.0, "tls_version": "TLSv1.3" if self.tls_ok else None, "peer_not_after": None, "error": None if self.tls_ok else "ssl.SSLError: handshake failure"}


@pytest.fixture
def prober():
    return FakeProber()


@pytest_asyncio.fixture
async def ops(svc, prober):
    o = OpsService(svc, prober)
    await o.ensure_schema()
    return o


class World:
    """An active campaign (scope example.com, pay.example.com excluded) with three assets, one READY internal controller and one active endpoint."""


async def build_world(svc, ops, clock, ws="w1", networks=("10.0.0.0/24",)):
    w = World()
    camp = await make_active(svc, clock, ws)
    w.cid = camp["campaign_id"]
    for aid, key in (("a1", "app1.example.com"), ("a2", "pay.example.com"), ("a3", "other.org"), ("a4", "app2.example.com"), ("a5", "app3.example.com")):
        await put_asset(svc.db, ws, aid, "host", key, key)
    ctl = await ops.register_controller(ws, LEAD, w.cid, "ctl-1", "internal", "lab", "1.0")
    w.ctl = await ops.start_controller(ws, LEAD, ctl["controller_id"])
    ep = await ops.register_endpoint(ws, LEAD, w.ctl["controller_id"], "ep-1", "https", "gw.example.com", 8443, None, list(networks), {"max_token_ttl_seconds": 3600}, 5)
    w.ep = await ops.activate_endpoint(ws, LEAD, ep["endpoint_id"])
    w.ws = ws
    return w


@pytest_asyncio.fixture
async def world(svc, ops, clock):
    return await build_world(svc, ops, clock)


async def enroll(ops, w, asset="a1", name="agent-1", remote="10.0.0.5", actor=LEAD, platform="linux"):
    e = await ops.create_enrollment(w.ws, actor, w.cid, w.ctl["controller_id"], asset, name, w.ep["endpoint_id"], 600)
    key, csr = make_agent_key()
    res = await ops.enroll_agent(e["enrollment_token"], csr, "host-" + name, platform, "1.0.0", "x86_64", remote)
    return e, key, res


async def beat(ops, key, agent_id, report=None, remote="10.0.0.5", advance=10.0, ts=None):
    ops.cg.clock.advance(advance)
    report = report if report is not None else {"agent_version": "1.0.0", "health_status": "healthy", "resource_summary": {"cpu_pct": 3.5, "mem_mb": 120}, "connection_status": "ok"}
    t = ts if ts is not None else ops._now()
    return await ops.heartbeat(agent_id, t, report, sign_hb(key, agent_id, t, report), remote)
