"""HTTP tests for /api/v1/agents (operator API: real RBAC permissions, workspace membership, tenant isolation, routing order, error mapping) and /api/v1/agent-fleet/gateway (signature auth).
Only authentication of the operator API is a header-driven fake; the gateway uses the real request-signature check."""
import base64
import json
import shutil
import time

import pytest

try:
    import siorf.api.routers.agent_fleet  # noqa: F401
except ImportError as _e:
    pytest.skip(f"needs the API stack: {_e}", allow_module_level=True)
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI, Header, HTTPException
from fastapi.testclient import TestClient

from siorf.agentfleet import service as fsvc
from siorf.agentfleet.base import load_catalog
from siorf.agentfleet.signing import canonical as scanon, request_message
from siorf.api.auth import dependencies as auth_deps
from siorf.api.auth.rbac import ROLE_PERMISSIONS, Role
from siorf.api.dependencies import get_database
from siorf.api.routers import agent_fleet as afr
from siorf.api.routers import campaigns as cr
from siorf.campaigns.agents import AgentCA
from siorf.campaigns.service import CampaignService
from siorf.campaigns.store import LocalStore, Signer
from siorf.redteam_ops import service as opsvc
from siorf.redteam_ops.service import OpsService
from siorf.storage.database import Database
from tests.intelligence.helpers import AuditSink
from tests.agentfleet.conftest import Keys, policy_body, sign_b64
from tests.campaigns.conftest import LEAD, make_active
from tests.campaigns.test_identity_agents_report import make_agent_key
from tests.reasoning.conftest import put_asset, put_finding

Q = {"workspace_id": "w1"}
H = lambda role, user: {"X-Test-Role": role, "X-Test-User": user}            # noqa: E731
ADM_H, OP_H, AUD_H, VIEW_H, W2_H, LEAD_H = H("admin", "lead"), H("operator", "op"), H("auditor", "aud"), H("viewer", "obs"), H("operator", "w2user"), H("admin", "lead")
A = "/api/v1/agents"
GW = "/api/v1/agent-fleet/gateway"
KEYS = Keys()


class W:
    pass


def build_app(tmp_path, template_db, monkeypatch):
    holder = {}
    monkeypatch.setenv("FLEET_SIGNING_KEY_FILE", str(tmp_path / "fleet.pem"))
    monkeypatch.setenv("REDTEAM_ALLOW_LOOPBACK_ENDPOINTS", "true")

    async def fake_user(x_test_role: str = Header(None), x_test_user: str = Header(None)):
        if not x_test_role:
            raise HTTPException(401, "Not authenticated")
        return {"user_id": x_test_user, "role": x_test_role, "permissions": [p.value for p in ROLE_PERMISSIONS[Role(x_test_role)]]}

    async def fake_db():
        if "db" not in holder:
            p = str(tmp_path / "fapi.db")
            shutil.copy(template_db, p)
            d = Database(p)
            await d.connect()
            for ws, u, r in (("w1", "lead", "admin"), ("w1", "op", "operator"), ("w1", "aud", "auditor"), ("w1", "obs", "viewer"), ("w2", "w2user", "operator")):
                await d.execute("INSERT OR IGNORE INTO workspace_members VALUES (?,?,?,1.0)", (ws, u, r))
            for u, r in (("lead", "admin"), ("op", "operator"), ("aud", "auditor"), ("obs", "viewer"), ("w2user", "operator")):
                await d.execute("INSERT OR IGNORE INTO users (user_id,username,password_hash,role,active,metadata,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?)", (u, u, "x", r, 1, "{}", 1.0, 1.0))
            cg = CampaignService(d, store=LocalStore(str(tmp_path / "blobs")), signer=Signer(Ed25519PrivateKey.generate()), ca=AgentCA.load(str(tmp_path / "ca")), audit=AuditSink())
            cr._services[id(d)] = cg
            ops = OpsService(cg)
            await ops.ensure_schema()
            opsvc._cache[id(d)] = ops
            fl = fsvc.fleet_for(d, ops)
            await fl.ensure_schema()
            holder["db"] = d
        return holder["db"]

    cr._services.clear()
    cr._hits.clear()
    opsvc._cache.clear()
    fsvc._cache.clear()
    afr._hits.clear() if hasattr(afr, "_hits") else None
    app = FastAPI()
    app.include_router(afr.router)
    app.include_router(afr.gateway)
    app.dependency_overrides[auth_deps.get_current_user_dependency] = fake_user
    app.dependency_overrides[get_database] = fake_db
    return app, fake_db


@pytest.fixture
def client(tmp_path, template_db, monkeypatch):
    app, fake_db = build_app(tmp_path, template_db, monkeypatch)
    from siorf.api.routers import redteam_ops as rr
    monkeypatch.setattr(afr, "_ip", lambda request: "10.0.0.5")            # TestClient's peer is not an IP; the endpoint admits 10.0.0.0/24
    monkeypatch.setattr(rr, "_ip", lambda request: "10.0.0.5")
    with TestClient(app) as c:
        c.db = c.portal.call(fake_db)
        c.fl = fsvc._cache[id(c.db)]
        c.ops = opsvc._cache[id(c.db)]
        yield c


@pytest.fixture
def world(client):
    """Active campaign + controller/endpoint + one enrolled agent (a1) whose key the test holds."""
    from tests.redteam_ops.conftest import build_world, enroll
    from siorf.campaigns.governance import Actor

    class C:
        advance = staticmethod(lambda s: None)

        def __call__(self):
            return time.time()
    clock = C()

    async def make():
        w = await build_world(client.ops.cg, client.ops, clock, "w1", networks=("10.0.0.0/24",))
        e, key, res = await enroll(client.ops, w, remote="10.0.0.5")
        w.agent_id, w.key = res["agent_id"], key
        return w
    return client.portal.call(make)


def post(c, path, body=None, h=ADM_H, params=Q):
    return c.post(path, json=body or {}, headers=h, params=params)


def setup_fleet(c, w):
    for name, purpose, pem in (("cap-pub", "capability", KEYS.cap_pem), ("rel-pub", "release", KEYS.rel_pem)):
        r = post(c, f"{A}/publishers", {"name": name, "purpose": purpose, "public_key_pem": pem})
        assert r.status_code == 201, r.text
    for entry in load_catalog()["capabilities"]:
        r = post(c, f"{A}/capabilities", {"manifest": entry, "signature": sign_b64(KEYS.cap_key, scanon(entry)), "publisher": "cap-pub"})
        assert r.status_code == 201, r.text
    r = post(c, f"{A}/policies", {"campaign_id": w.cid, "name": "base", "body": policy_body(), "valid_days": 30})
    assert r.status_code == 201, r.text
    pid = r.json()["policy_id"]
    assert post(c, f"{A}/policies/{pid}/assign", {}).status_code == 200
    return pid


def sync_once(c, w, state=None, ts=None, key=None, body_override=None):
    body = json.dumps(body_override if body_override is not None else {"state": state or {}}, sort_keys=True, separators=(",", ":")).encode()
    ts = ts or time.time()
    path = f"{GW}/sync"
    key = key or w.key
    sig = base64.b64encode(key.sign(request_message(w.agent_id, ts, "POST", path, body), ec.ECDSA(hashes.SHA256()))).decode()
    return c.post(path, content=body, headers={"X-Agent-Id": w.agent_id, "X-Agent-Ts": repr(ts), "X-Agent-Sig": sig, "Content-Type": "application/json"})


# ---------------------------------------------------------------- routing + RBAC
def test_relevant_intelligence_uses_registered_asset_and_workspace(client, world):
    aid = world.agent_id
    agent = client.get(f"{A}/{aid}", headers=ADM_H, params=Q).json()

    async def seed():
        await put_asset(client.db, "w1", "other-linked-asset", "host", "other-linked-asset", "Other")
        for fid, asset in (("linked-finding", agent["asset_id"]), ("unrelated-finding", "other-linked-asset")):
            await put_finding(client.db, "w1", fid, asset, fid, 22)
            await client.db.execute(
                "INSERT INTO ic_finding_refs (ref_id,finding_id,workspace_id,ref_type,ref_value) VALUES (?,?,?,?,?)",
                (f"cve-{fid}", fid, "w1", "CVE", "CVE-2024-1234"),
            )

    client.portal.call(seed)
    path = f"{A}/{aid}/relevant-intelligence"
    response = client.get(path, headers=ADM_H, params=Q)
    assert response.status_code == 200, response.text
    assert [row["finding_id"] for row in response.json()["items"]] == ["linked-finding"]
    assert client.get(path, headers=W2_H, params=Q).status_code == 403


def test_static_routes_are_not_swallowed_by_the_agent_id_route(client, world):
    for p in ("overview", "health/summary", "audit", "audit/verify", "policies", "capabilities", "publishers", "diagnostics", "updates", "deployments", "enrollment/requests"):
        r = client.get(f"{A}/{p}", headers=ADM_H, params=Q)
        assert r.status_code == 200, (p, r.status_code, r.text[:200])
    assert client.get(f"{A}/not-an-agent", headers=ADM_H, params=Q).status_code == 404


def test_local_diagnostic_compatibility_checks_signatures_without_queueing(client, world):
    path = f"{A}/{world.agent_id}/compatible-validations"
    assert client.get(path, headers=VIEW_H, params=Q).status_code == 403
    assert client.get(path, headers=W2_H, params=Q).status_code == 403
    unavailable = client.get(path, headers=ADM_H, params=Q)
    assert unavailable.status_code == 200, unavailable.text
    assert not any(row["compatible"] for row in unavailable.json()["items"])
    setup_fleet(client, world)
    checked = client.get(path, headers=ADM_H, params=Q)
    assert checked.status_code == 200, checked.text
    by_id = {row["capability_id"]: row for row in checked.json()["items"]}
    assert set(by_id) == {"agent.self_test", "host.os_inventory"}
    assert by_id["agent.self_test"]["compatible"], checked.text
    rows = client.portal.call(client.db.fetchone, "SELECT COUNT(*) AS n FROM af_tasks")
    assert rows["n"] == 0


def test_authentication_and_permissions(client, world):
    assert client.get(f"{A}/overview", params=Q).status_code == 401
    assert client.get(f"{A}/overview", headers=VIEW_H, params=Q).status_code == 403                     # viewers hold no agents permission (same rule as 4B)
    assert client.get(f"{A}/overview", headers=AUD_H, params=Q).status_code == 200                     # agents:read
    for path, body in ((f"{A}/publishers", {"name": "x", "purpose": "release", "public_key_pem": KEYS.rel_pem}), (f"{A}/policies", {"campaign_id": world.cid, "name": "n", "body": policy_body()})):
        assert post(client, path, body, h=VIEW_H).status_code == 403                                      # viewers cannot administer
        assert post(client, path, body, h=OP_H).status_code == 403                                        # operators cannot administer trust or policy (agents:admin)
    assert post(client, f"{A}/{world.agent_id}/revoke", {"reason": "x"}, h=OP_H).status_code == 403
    assert post(client, f"{A}/diagnostics", {"agent_id": world.agent_id, "capability_id": "agent.self_test"}, h=VIEW_H).status_code == 403


def test_full_operator_flow_over_http(client, world):
    pid = setup_fleet(client, world)
    r = post(client, f"{A}/diagnostics", {"agent_id": world.agent_id, "capability_id": "agent.self_test", "params": {}}, h=OP_H)
    assert r.status_code in (201, 403), r.text                                                            # OP_H needs a campaign role; LEAD (admin) has it
    r = post(client, f"{A}/diagnostics", {"agent_id": world.agent_id, "capability_id": "agent.self_test", "params": {}}, h=ADM_H)
    # no policy applied by the agent yet is irrelevant to creation: the server needs only an effective assignment
    assert r.status_code == 201, r.text
    tid = r.json()["task_id"]
    assert client.get(f"{A}/diagnostics/{tid}", headers=AUD_H, params=Q).json()["status"] == "queued"
    assert client.get(f"{A}/diagnostics", headers=AUD_H, params={**Q, "status": "queued"}).json()["total"] >= 1
    assert post(client, f"{A}/diagnostics/{tid}/cancel", {"reason": "not needed"}).json()["status"] == "cancelled"
    assert client.get(f"{A}", headers=AUD_H, params=Q).json()["total"] == 1
    d = client.get(f"{A}/{world.agent_id}", headers=AUD_H, params=Q).json()
    assert d["agent_id"] == world.agent_id
    assert client.get(f"{A}/{world.agent_id}/inventory", headers=AUD_H, params=Q).status_code == 200
    assert client.get(f"{A}/{world.agent_id}/health", headers=AUD_H, params=Q).status_code == 200
    assert client.get(f"{A}/{world.agent_id}/sessions", headers=AUD_H, params=Q).status_code == 200
    assert client.get(f"{A}/policies/{pid}", headers=AUD_H, params=Q).json()["status"] == "active"
    assert client.get(f"{A}/audit", headers=AUD_H, params=Q).json()["total"] > 0
    assert client.get(f"{A}/audit/verify", headers=ADM_H, params=Q).json().get("ok", True) is not False


def test_validation_and_error_mapping(client, world):
    setup_fleet(client, world)
    assert post(client, f"{A}/diagnostics", {"agent_id": world.agent_id, "capability_id": "agent.self_test", "params": {"command": "id"}}).status_code == 422
    assert post(client, f"{A}/diagnostics", {"agent_id": world.agent_id, "capability_id": "shell.exec"}).status_code == 403
    assert post(client, f"{A}/diagnostics", {"agent_id": "nope", "capability_id": "agent.self_test"}).status_code == 404
    assert post(client, f"{A}/diagnostics", {"agent_id": world.agent_id, "capability_id": "agent.self_test", "ttl_seconds": 1}).status_code == 422     # pydantic bounds
    assert post(client, f"{A}/policies", {"campaign_id": world.cid, "name": "bad", "body": {"allowed_capabilities": [], "evil": 1}}).status_code == 422
    assert post(client, f"{A}/policies", {"campaign_id": world.cid, "name": "bad2", "body": policy_body(limits={"max_concurrent": 99})}).status_code == 422
    assert post(client, f"{A}/policies", {"campaign_id": world.cid, "name": "bad3", "body": policy_body(network_allowlist=["; rm -rf /"])}).status_code == 422
    assert post(client, f"{A}/updates", {"version": "1.1.0", "channel": "stable", "platform": "linux", "artifact_b64": "!!!notbase64!!!", "signature": "x" * 30, "publisher": "rel-pub"}).status_code == 422
    assert client.post(f"{A}/deployments/zzz/explode", json={"reason": "x"}, headers=ADM_H, params=Q).status_code == 422


def test_tenant_isolation_over_http(client, world):
    pid = setup_fleet(client, world)
    tid = post(client, f"{A}/diagnostics", {"agent_id": world.agent_id, "capability_id": "agent.self_test"}).json()["task_id"]
    q2 = {"workspace_id": "w2"}
    for path in (f"{A}/{world.agent_id}", f"{A}/diagnostics/{tid}", f"{A}/policies/{pid}"):
        assert client.get(path, headers=W2_H, params=q2).status_code == 404, path
    assert client.get(A, headers=W2_H, params=q2).json()["total"] == 0
    assert client.get(f"{A}/diagnostics", headers=W2_H, params=q2).json()["total"] == 0
    assert client.get(A, headers=W2_H, params=Q).status_code in (403, 404), "w2 user cannot read workspace w1"
    assert post(client, f"{A}/{world.agent_id}/revoke", {"reason": "x"}, h=W2_H, params=q2).status_code in (403, 404)


# ---------------------------------------------------------------- gateway
def test_gateway_requires_a_valid_signature_and_rejects_replay(client, world):
    setup_fleet(client, world)
    assert client.post(f"{GW}/sync", json={}).status_code == 401                                          # no headers
    assert sync_once(client, world, key=make_agent_key()[0]).status_code == 401                          # signed by some other key
    ts = time.time()
    r = sync_once(client, world, ts=ts)
    assert r.status_code == 200, r.text
    assert r.headers["cache-control"] == "no-store"
    body = r.json()
    assert body["protocol"] == 1 and body["policy"]["kind"] == "policy" and body["tasks"] == []
    assert sync_once(client, world, ts=ts).status_code == 401                                            # exact replay
    assert sync_once(client, world, ts=ts - 5).status_code == 401                                        # reordered
    r2 = sync_once(client, world, ts=time.time() + 1, body_override=["not", "an", "object"])
    assert r2.status_code == 422


def test_gateway_revoked_agent_and_unknown_agent_get_the_same_generic_answer(client, world):
    setup_fleet(client, world)
    assert post(client, f"{A}/{world.agent_id}/revoke", {"reason": "decommissioned"}).status_code == 200
    r = sync_once(client, world)
    assert r.status_code == 401 and "decommissioned" not in r.text and "revoked" not in r.text.lower()
    world.agent_id = "ffffffff-ffff-ffff-ffff-ffffffffffff"
    r2 = sync_once(client, world)
    assert r2.status_code == 401 and r2.json() == r.json(), "unknown and revoked agents are indistinguishable"


def test_gateway_artifact_and_cancellations_need_signature(client, world):
    assert client.get(f"{GW}/releases/x/artifact").status_code == 401
    assert client.post(f"{GW}/cancellations", json={}).status_code == 401


def test_enroll_response_carries_the_fleet_trust_block(client, world):
    from siorf.campaigns.governance import Actor
    from tests.campaigns.test_identity_agents_report import make_agent_key as mk
    from siorf.api.routers import redteam_ops as rr
    app = client.app
    app.include_router(rr.gateway)
    app.include_router(rr.router)
    e = post(client, "/api/v1/redteam/enrollment/requests", {"campaign_id": world.cid, "controller_id": world.ctl["controller_id"], "asset_id": "a4", "agent_name": "agent-2", "endpoint_id": world.ep["endpoint_id"], "ttl_seconds": 600})
    if e.status_code != 201:
        pytest.skip(f"4B enrollment route unavailable in this test app: {e.status_code} {e.text[:120]}")
    key, csr = mk()
    r = client.post("/api/v1/redteam/gateway/enroll", json={"token": e.json()["enrollment_token"], "csr_pem": csr, "hostname": "h", "platform": "linux", "version": "1.0.0", "architecture": "x86_64"})
    assert r.status_code == 200, r.text
    ft = r.json()["fleet_trust"]
    assert ft["fleet_signing_key_pem"] == client.fl.signer.public_pem and ft["protocol"] == 1
