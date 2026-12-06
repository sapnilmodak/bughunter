"""Phase 5 fixtures. Re-uses the 4A/4B fixtures (templated SQLite DB, fake clock, throw-away CA, operations service, a world with campaign/controller/endpoint/assets).

The REAL agent (agent/anaveshak_agent) is driven in-process: `Bridge` replaces only the network leg of its Transport. It signs requests with the agent's own certificate key and hands the exact
bytes to the control plane's real authentication and sync code, so what is under test is the agent code and the server code, not a mock of either."""
import asyncio
import json
import os
import sys

import pytest
import pytest_asyncio
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "agent"))

from tests.redteam_ops.conftest import *  # noqa: F401,F403  (clock, template_db, db, audit, svc, prober, ops, world, enroll, beat, LEAD, OP, ...)
from tests.redteam_ops.conftest import build_world, LEAD, OP, OBS, OUT, ADMIN  # noqa: F401

from anaveshak_agent.agent import Agent, ENROLL, SYNC  # noqa: E402
from anaveshak_agent.config import AgentConfig  # noqa: E402
from anaveshak_agent.protocol import canonical, request_message  # noqa: E402
from anaveshak_agent.transport import TransportError  # noqa: E402

from siorf.agentfleet.base import load_catalog  # noqa: E402
from siorf.agentfleet.service import FleetService  # noqa: E402
from siorf.agentfleet.signing import canonical as scanon  # noqa: E402
from siorf.campaigns.store import Signer  # noqa: E402
from siorf.intelligence.errors import IntelligenceError  # noqa: E402

IP = "10.0.0.5"


def new_ed25519():
    k = Ed25519PrivateKey.generate()
    pem = k.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    return k, pem


def sign_b64(key, data: bytes) -> str:
    import base64
    return base64.b64encode(key.sign(data)).decode()


class Keys:
    """Trusted publisher keys: one for capabilities, one for releases."""

    def __init__(self):
        self.cap_key, self.cap_pem = new_ed25519()
        self.rel_key, self.rel_pem = new_ed25519()


@pytest.fixture
def keys():
    return Keys()


@pytest_asyncio.fixture
async def fleet(ops, tmp_path):
    fl = FleetService(ops, Signer.load(str(tmp_path / "fleet_key.pem")))
    await fl.ensure_schema()
    return fl


async def register_catalog(fl, ws, keys, only=None, actor=LEAD):
    """Trust the capability + release publishers and register (signed) every implemented capability."""
    await fl.add_publisher(ws, actor, "cap-pub", "capability", keys.cap_pem)
    await fl.add_publisher(ws, actor, "rel-pub", "release", keys.rel_pem)
    for entry in load_catalog()["capabilities"]:
        if only and entry["capability_id"] not in only:
            continue
        await fl.register_capability(ws, actor, entry, sign_b64(keys.cap_key, scanon(entry)), "cap-pub")


def policy_body(fl_caps=("agent.self_test", "host.os_inventory"), allow=("*.example.com",), **kw):
    versions = {c["capability_id"]: c["version"] for c in load_catalog()["capabilities"]}
    body = {"allowed_capabilities": [{"capability_id": c, "version": versions.get(c, "1.0.0")} for c in fl_caps], "limits": {"max_concurrent": 2, "max_timeout_seconds": 30, "max_output_bytes": 65536},
            "intervals": {"heartbeat_seconds": 60, "sync_seconds": 60, "inventory_seconds": 3600}, "network_allowlist": list(allow), "config": {"log_level": "INFO", "update_channel": "stable"}}
    body.update(kw)
    return body


class Bridge:
    """Network leg of the agent Transport, in-process. Mirrors anaveshak_agent.transport.Transport.request/heartbeat semantics including TransportError kinds."""

    def __init__(self, loop, fl, ops, identity, clock):
        self.loop, self.fl, self.ops, self.identity, self.clock = loop, fl, ops, identity, clock
        self.down = False
        self.tamper = None           # callable(path, response_dict) -> response_dict, applied to what the "network" returns
        self.calls = []
        self.last_request = None     # (agent_id, ts, sig, method, path, body) of the last signed request, for replay tests
        self.last_ok = None
        self.consecutive_failures = 0

    def _run(self, coro):
        return asyncio.run_coroutine_threadsafe(coro, self.loop).result(timeout=60)

    def request(self, method, path, payload=None, *, signed=True, agent_id=None, raw=False, with_cert=True):
        from anaveshak_agent.protocol import request_message as rm
        self.calls.append((method, path))
        if self.down:
            raise TransportError("network", "ConnectionRefusedError")
        body = canonical(payload) if payload is not None else b""
        try:
            if path == ENROLL:
                res = self._run(self.ops.enroll_agent(payload["token"], payload["csr_pem"], payload.get("hostname"), payload.get("platform"), payload.get("version"), payload.get("architecture"), IP))
                res["fleet_trust"] = self.fl.trust_block(self._run(self.fl.release_key_pems(res["workspace_id"])))
                return self._tamper(path, json.loads(json.dumps(res)))
            ts = float(self.clock())
            sig = self.identity.sign(rm(agent_id or "", ts, method, path, body))
            self.last_request = (agent_id, ts, sig, method, path, body)
            a, cert = self._run(self.fl.authenticate(agent_id or "", ts, sig, method, path, body, IP))
            if path == SYNC:
                out = self._run(self.fl.sync(a, cert, json.loads(body or b"{}"), IP))
            elif path.endswith("/cancellations"):
                rows = self._run(self.fl.db.fetchall("SELECT task_id FROM af_tasks WHERE workspace_id=? AND agent_id=? AND status='cancel_requested'", (a["workspace_id"], a["agent_id"])))
                out = {"cancel": [r["task_id"] for r in rows]}
            elif "/releases/" in path and path.endswith("/artifact"):
                r = self._run(self.fl.release_artifact_for(a["workspace_id"], a, path.split("/releases/")[1].split("/")[0]))
                return r["data"]
            else:
                raise TransportError("http", f"unknown path {path}", 404)
            self.last_ok, self.consecutive_failures = self.clock(), 0
            return self._tamper(path, json.loads(json.dumps(out, default=str)))
        except IntelligenceError as exc:
            self.consecutive_failures += 1
            code = getattr(exc, "status_code", 500)
            if code in (401, 403):
                raise TransportError("auth", "the control plane rejected this agent's credentials", code)
            raise TransportError("http", f"server returned {code}: {exc}", code)

    def _tamper(self, path, res):
        return self.tamper(path, res) if self.tamper else res

    def heartbeat(self, agent_id, report):
        from anaveshak_agent.protocol import heartbeat_message
        if self.down:
            raise TransportError("network", "ConnectionRefusedError")
        ts = float(self.clock())
        sig = self.identity.sign(heartbeat_message(agent_id, ts, report))
        try:
            return self._run(self.ops.heartbeat(agent_id, ts, report, sig, IP))
        except IntelligenceError as exc:
            code = getattr(exc, "status_code", 500)
            raise TransportError("auth" if code in (401, 403) else "http", str(exc), code)


class Harness:
    def __init__(self, tmp_path, loop, fl, ops, clock):
        self.tmp, self.loop, self.fl, self.ops, self.clock = tmp_path, loop, fl, ops, clock
        self.n = 0
        self.release_keys = []          # publisher keys the "administrator" pins in each new agent's local configuration

    def make_agent(self, tags=("linux",), name="state"):
        self.n += 1
        d = self.tmp / f"{name}{self.n}"
        d.mkdir()
        ca = self.tmp / "ca.pem"
        ca.write_text("placeholder")
        cfg = AgentConfig(control_plane_url="https://cp.test:8443", state_dir=str(d), server_ca_file=str(ca), release_keys=list(self.release_keys))
        sleeps = []
        ag = Agent(cfg, clock=self.clock, sleep=sleeps.append, tags=list(tags))
        ag.transport = Bridge(self.loop, self.fl, self.ops, ag.identity, self.clock)
        ag.sleeps = sleeps
        return ag

    async def enrolled_agent(self, world, asset="a1", name="agent-1", tags=("linux",)):
        """Real enrollment: operator issues a one-time token, the agent generates its own key + CSR and installs the issued certificate."""
        e = await self.ops.create_enrollment(world.ws, LEAD, world.cid, world.ctl["controller_id"], asset, name, world.ep["endpoint_id"], 600)
        ag = self.make_agent(tags)
        res = await asyncio.to_thread(ag.enroll, e["enrollment_token"])
        return ag, res["agent_id"]

    async def cycle(self, ag, advance=30.0):
        self.clock.advance(advance)
        return await asyncio.to_thread(ag.run_once)


@pytest_asyncio.fixture
async def harness(tmp_path, fleet, ops, clock):
    return Harness(tmp_path, asyncio.get_running_loop(), fleet, ops, clock)


@pytest_asyncio.fixture
async def ready(world, fleet, keys, harness):
    """World + registered capabilities + one enrolled agent + a campaign-wide policy applied by the agent."""
    await register_catalog(fleet, world.ws, keys)
    pol = await fleet.create_policy(world.ws, LEAD, world.cid, "baseline", policy_body(), 30)
    await fleet.assign_policy(world.ws, LEAD, pol["policy_id"])
    harness.release_keys = [keys.rel_pem]
    ag, aid = await harness.enrolled_agent(world)
    await harness.cycle(ag)
    assert ag.policy.current() is not None, "the agent must have applied the signed policy"
    w = world
    w.agent, w.agent_id, w.policy = ag, aid, pol
    return w
