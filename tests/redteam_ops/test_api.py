"""HTTP tests for /api/v1/redteam and the agent gateway: real RBAC (agents:read / agents:admin), workspace enforcement, validation, error mapping and gateway rate limits; only the
authentication step is substituted by a header-driven fake."""
import base64
import hashlib
import json

import pytest

try:
    import siorf.api.routers.redteam_ops  # noqa: F401
except ImportError as _e:
    pytest.skip(f"needs the API stack: {_e}", allow_module_level=True)
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import FastAPI, Header, HTTPException
from fastapi.testclient import TestClient

from siorf.api.auth import dependencies as auth_deps
from siorf.api.auth.rbac import ROLE_PERMISSIONS, Role
from siorf.api.dependencies import get_database
from siorf.api.routers import campaigns as cr
from siorf.api.routers import redteam_ops as rr
from siorf.campaigns import agents as ag
from siorf.campaigns.agents import AgentCA
from siorf.campaigns.service import CampaignService
from siorf.campaigns.store import LocalStore, Signer
from siorf.redteam_ops import service as ops_service
from siorf.redteam_ops.service import OpsService
from siorf.storage.database import Database
from tests.intelligence.helpers import AuditSink
from tests.redteam_ops.conftest import FakeProber, make_agent_key, put_asset
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

B = "/api/v1/redteam"
Q = {"workspace_id": "w1"}
LEAD_H = {"X-Test-Role": "admin", "X-Test-User": "lead"}          # platform admin AND campaign lead 'lead'
OP_H = {"X-Test-Role": "operator", "X-Test-User": "op"}
AUD_H = {"X-Test-Role": "auditor", "X-Test-User": "aud"}
VIEW_H = {"X-Test-Role": "viewer", "X-Test-User": "obs"}
W2_H = {"X-Test-Role": "operator", "X-Test-User": "w2user"}


def build_app(tmp_path, template_db):
    import shutil
    holder = {}

    async def fake_user(x_test_role: str = Header(None), x_test_user: str = Header(None)):
        if not x_test_role:
            raise HTTPException(401, "Not authenticated")
        return {"user_id": x_test_user, "role": x_test_role, "permissions": [p.value for p in ROLE_PERMISSIONS[Role(x_test_role)]]}

    async def fake_db():
        if "db" not in holder:
            p = str(tmp_path / "rtapi.db")
            shutil.copy(template_db, p)
            d = Database(p)
            await d.connect()
            for ws, u, r in (("w1", "lead", "admin"), ("w1", "op", "operator"), ("w1", "aud", "auditor"), ("w1", "obs", "viewer"), ("w2", "w2user", "operator")):
                await d.execute("INSERT OR IGNORE INTO workspace_members VALUES (?,?,?,1.0)", (ws, u, r))
            for u, r in (("lead", "admin"), ("op", "operator"), ("aud", "auditor"), ("obs", "viewer"), ("w2user", "operator")):
                await d.execute("INSERT OR IGNORE INTO users (user_id,username,password_hash,role,active,metadata,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?)", (u, u, "x", r, 1, "{}", 1.0, 1.0))
            cg = CampaignService(d, store=LocalStore(str(tmp_path / "blobs")), signer=Signer(Ed25519PrivateKey.generate()), ca=AgentCA.load(str(tmp_path / "ca")), audit=AuditSink())
            cr._services[id(d)] = cg
            ops_service._cache[id(d)] = OpsService(cg, FakeProber())
            holder["db"] = d
        return holder["db"]

    cr._services.clear()
    cr._hits.clear()
    rr._gw_hits.clear()
    ops_service._cache.clear()
    app = FastAPI()
    app.include_router(rr.router)
    app.include_router(rr.gateway)
    app.dependency_overrides[auth_deps.get_current_user_dependency] = fake_user
    app.dependency_overrides[get_database] = fake_db
    return app, fake_db


@pytest.fixture
def client(tmp_path, template_db):
    app, fake_db = build_app(tmp_path, template_db)
    with TestClient(app) as c:
        c.db = c.portal.call(fake_db)
        yield c


def ok(r, code=200):
    assert r.status_code == code, (r.status_code, r.text[:500])
    return r.json()


def seed(client):
    """active campaign (lead = 'lead') with scope example.com + assets, via the service layer (Phase 4A is tested elsewhere)."""
    from siorf.campaigns.governance import Actor
    cg = cr._services[id(client.db)]
    lead = Actor("lead", True, frozenset({"system:admin"}))
    appr = Actor("aud", False, frozenset())

    async def go():
        c = await cg.create_campaign("w1", lead, "api campaign", ["o"], None, None, cg._now() + 86400 * 30)
        cid = c["campaign_id"]
        await cg.add_member("w1", lead, cid, "op", "operator")
        await cg.add_member("w1", lead, cid, "aud", "approver")
        await cg.change_scope("w1", lead, cid, [{"kind": "include", "target_type": "domain", "value": "example.com"}], [], None)
        await cg.propose_roe("w1", lead, cid, {"allowed_actions": ["web_scan", "recon", "network_discovery", "scanner_module", "purple_team", "validation", "agent_diagnostics"], "forbidden_actions": [], "required_approvals": 1})
        req = await cg.request_activation("w1", lead, cid)
        await cg.vote("w1", appr, req["approval_id"], "approve", "ok")
        await cg.activate("w1", lead, cid)
        for aid, key in (("a1", "app1.example.com"), ("a2", "app2.example.com")):
            await put_asset(client.db, "w1", aid, "host", key, key)
        return cid

    return client.portal.call(go)


def sign(key, agent_id, ts, report):
    digest = hashlib.sha256(json.dumps(report, sort_keys=True, default=str).encode()).hexdigest()
    return base64.b64encode(key.sign(ag.heartbeat_message(agent_id, ts, digest), ec.ECDSA(hashes.SHA256()))).decode()


def test_rbac_and_workspace_enforcement(client):
    assert client.get(f"{B}/controllers", params=Q).status_code == 401                                 # unauthenticated
    for path in ("controllers", "endpoints", "agents", "sessions", "certificates", "revocations", "operations/overview", "operations/audit", "operations/health", "trust-anchors", "enrollment/requests"):
        ok(client.get(f"{B}/{path}", params=Q, headers=AUD_H))                                         # auditors (agents:read) can read everything
        assert client.get(f"{B}/{path}", params=Q, headers=VIEW_H).status_code == 403, path            # viewers have no agents:read
        assert client.get(f"{B}/{path}", headers=AUD_H).status_code == 422, path                       # workspace_id is mandatory
        assert client.get(f"{B}/{path}", params={"workspace_id": "w2"}, headers=AUD_H).status_code == 403, path   # not a member of w2
    body = {"campaign_id": "x", "controller_name": "c", "controller_type": "internal", "deployment_environment": "lab"}
    assert client.post(f"{B}/controllers", params=Q, headers=OP_H, json=body).status_code == 404     # operators hold agents:operate: permission passes, the (unknown) campaign does not
    for h in (AUD_H, VIEW_H):
        assert client.post(f"{B}/controllers", params=Q, headers=h, json=body).status_code == 403     # only agents:admin may change things
    for path in ("controllers/x/revoke", "controllers/x/deactivate", "endpoints/x/deactivate", "endpoints/x/revoke", "enrollment/requests/x/revoke", "agents/x/revoke", "sessions/x/terminate"):
        assert client.post(f"{B}/{path}", params=Q, headers=OP_H, json={"reason": "r"}).status_code == 403, path
    # platform admins may address any workspace (platform rule), but the campaign belongs to another tenant, so nothing is found\r\n    assert client.post(f"{B}/controllers", params={"workspace_id": "w2"}, headers=LEAD_H, json=body).status_code == 404


def test_validation_errors_are_structured_422(client):
    cid = seed(client)
    base = {"campaign_id": cid, "controller_name": "c1", "controller_type": "internal", "deployment_environment": "lab"}
    for bad in ({**base, "controller_type": "weird"}, {**base, "deployment_environment": "moon"}, {**base, "controller_name": ""}, {**base, "campaign_id": ""}, {"campaign_id": cid}):
        assert client.post(f"{B}/controllers", params=Q, headers=LEAD_H, json=bad).status_code == 422
    assert client.post(f"{B}/controllers", params=Q, headers=LEAD_H, json={**base, "controller_type": "remote", "endpoint_reference": "http://insecure.example.com"}).status_code == 422
    assert client.get(f"{B}/agents", params={**Q, "limit": 100000}, headers=AUD_H).status_code == 422
    assert client.get(f"{B}/agents", params={**Q, "sort": "password"}, headers=AUD_H).status_code == 422        # sort column is an allowlist
    assert client.get(f"{B}/operations/audit", params={**Q, "result": "weird"}, headers=AUD_H).status_code == 422
    assert client.post(f"{B}/controllers/nope/revoke", params=Q, headers=LEAD_H, json={"reason": ""}).status_code == 422
    assert client.post(f"{B}/controllers/nope/revoke", params=Q, headers=LEAD_H, json={"reason": "x"}).status_code == 404


def test_full_http_flow_with_gateway(client):
    cid = seed(client)
    ctl = ok(client.post(f"{B}/controllers", params=Q, headers=LEAD_H, json={"campaign_id": cid, "controller_name": "ctl-http", "controller_type": "internal", "deployment_environment": "lab"}), 201)
    ctl = ok(client.post(f"{B}/controllers/{ctl['controller_id']}/start", params=Q, headers=LEAD_H))
    assert ctl["status"] == "READY"
    ep = ok(client.post(f"{B}/endpoints", params=Q, headers=LEAD_H, json={"controller_id": ctl["controller_id"], "endpoint_name": "ep-http", "protocol": "https", "hostname": "gw.example.com", "port": 8443,
                                                                          "allowed_networks": ["127.0.0.0/8"], "connection_limit": 10}), 201)
    ep = ok(client.post(f"{B}/endpoints/{ep['endpoint_id']}/activate", params=Q, headers=LEAD_H))
    assert ep["status"] == "active"
    enr = ok(client.post(f"{B}/enrollment/requests", params=Q, headers=LEAD_H, json={"campaign_id": cid, "controller_id": ctl["controller_id"], "endpoint_id": ep["endpoint_id"], "asset_id": "a1",
                                                                                    "agent_name": "agent-http", "ttl_seconds": 600}), 201)
    assert enr["enrollment_token"].startswith("anv_")
    # out-of-scope assets are refused with 403 and audited
    client.portal.call(put_asset, client.db, "w1", "a9", "host", "evil.org", "evil.org")
    assert client.post(f"{B}/enrollment/requests", params=Q, headers=LEAD_H, json={"campaign_id": cid, "controller_id": ctl["controller_id"], "asset_id": "a9", "agent_name": "bad"}).status_code == 403
    # gateway: enroll (unauthenticated, token-gated); TestClient's source address is 'testclient', which is not an IP => fail-closed policy => rejected
    key, csr = make_agent_key()
    r = client.post(f"{B}/gateway/enroll", json={"token": enr["enrollment_token"], "csr_pem": csr, "platform": "linux"})
    assert r.status_code == 401 and r.json()["detail"] == "enrollment rejected"
    # relax the endpoint's network policy to 'any' and enroll
    ok(client.patch(f"{B}/endpoints/{ep['endpoint_id']}", params=Q, headers=LEAD_H, json={"allowed_networks": []}))
    r = ok(client.post(f"{B}/gateway/enroll", json={"token": enr["enrollment_token"], "csr_pem": csr, "platform": "linux", "architecture": "x86_64", "hostname": "h1"}))
    assert r["agent_id"] == enr["agent_id"] and "BEGIN CERTIFICATE" in r["certificate_pem"] and r["heartbeat"]["min_interval_seconds"] >= 1
    assert client.post(f"{B}/gateway/enroll", json={"token": enr["enrollment_token"], "csr_pem": csr}).status_code == 401           # token is one-time
    # heartbeat
    import time
    ts = time.time()
    rep = {"agent_version": "1.0", "health_status": "healthy", "resource_summary": {"cpu": 1}}
    hb = ok(client.post(f"{B}/gateway/heartbeat", json={"agent_id": enr["agent_id"], "ts": ts, "report": rep, "signature": sign(key, enr["agent_id"], ts, rep)}))
    assert hb["ok"] and set(hb) == {"ok", "server_time", "session_id", "session_expires_at", "min_interval_seconds", "tasks"} and hb["tasks"] == []
    bad = client.post(f"{B}/gateway/heartbeat", json={"agent_id": enr["agent_id"], "ts": ts + 1, "report": rep, "signature": "A" * 40})
    assert bad.status_code == 401 and bad.json()["detail"] == "heartbeat rejected"
    # inventory, sessions, health, certificates through the API
    inv = ok(client.get(f"{B}/agents", params={**Q, "q": "agent-http", "health": "online"}, headers=AUD_H))
    assert inv["total"] == 1 and inv["items"][0]["certificate"]["state"] == "valid"
    detail = ok(client.get(f"{B}/agents/{enr['agent_id']}", params=Q, headers=OP_H))
    assert detail["recent_sessions"][0]["connection_status"] == "CONNECTED" and detail["enrollment_history"][0]["status"] == "enrolled"
    assert ok(client.get(f"{B}/agents/{enr['agent_id']}/health", params=Q, headers=OP_H))["history"][0]["status"] == "healthy"
    assert len(ok(client.get(f"{B}/agents/{enr['agent_id']}/certificates", params=Q, headers=OP_H))["items"]) == 1
    sess = ok(client.get(f"{B}/agents/{enr['agent_id']}/sessions", params=Q, headers=OP_H))
    assert sess["total"] == 1
    ok(client.get(f"{B}/sessions/{hb['session_id']}", params=Q, headers=OP_H))
    ov = ok(client.get(f"{B}/operations/overview", params=Q, headers=OP_H))
    assert ov["agents"]["enrolled"] == 1 and ov["sessions"]["connected"] == 1 and ov["controllers"]["healthy"] == 1
    ok(client.post(f"{B}/controllers/{ctl['controller_id']}/health-check", params=Q, headers=LEAD_H))
    assert ok(client.get(f"{B}/controllers/{ctl['controller_id']}/health", params=Q, headers=OP_H))["history"]
    ok(client.post(f"{B}/endpoints/{ep['endpoint_id']}/health-check", params=Q, headers=LEAD_H))
    assert ok(client.get(f"{B}/endpoints/{ep['endpoint_id']}/health", params=Q, headers=OP_H))["history"]
    # tenant isolation over HTTP: a user of another workspace gets 403 (membership) or 404 (unknown object)
    assert client.get(f"{B}/agents/{enr['agent_id']}", params=Q, headers=W2_H).status_code == 403
    assert client.get(f"{B}/agents/{enr['agent_id']}", params={"workspace_id": "w2"}, headers=W2_H).status_code == 404
    # rotation
    rot = ok(client.post(f"{B}/agents/{enr['agent_id']}/rotate-certificate", params=Q, headers=LEAD_H, json={"ttl_seconds": 300}))
    assert rot["enrollment_token"].startswith("anv_")
    # revocation: session terminate + agent revoke
    t = ok(client.post(f"{B}/sessions/{hb['session_id']}/terminate", params=Q, headers=LEAD_H, json={"reason": "test"}))
    assert t["state"] == "REVOCATION_ENFORCED"
    assert client.post(f"{B}/sessions/{hb['session_id']}/terminate", params=Q, headers=LEAD_H, json={"reason": "again"}).status_code == 409
    r = ok(client.post(f"{B}/agents/{enr['agent_id']}/revoke", params=Q, headers=LEAD_H, json={"reason": "done"}))
    assert r["state"] == "REVOCATION_ENFORCED" and r["enforcement"]["remote_confirmed"] is False
    assert ok(client.get(f"{B}/revocations", params={**Q, "kind": "agent"}, headers=AUD_H))["total"] == 1
    # audit trail: filters, verification, export
    aud = ok(client.get(f"{B}/operations/audit", params={**Q, "event_type": "revocation."}, headers=AUD_H))
    assert aud["total"] >= 3
    assert ok(client.get(f"{B}/operations/audit/verify", params=Q, headers=AUD_H))["ok"] is True
    assert client.get(f"{B}/operations/audit/verify", params=Q, headers=OP_H).status_code == 403            # members only: needs audit rights
    csv = client.get(f"{B}/operations/audit/export", params={**Q, "format": "csv"}, headers=AUD_H)
    assert csv.status_code == 200 and csv.headers["content-type"].startswith("text/csv") and csv.text.startswith("seq,")
    assert ok(client.get(f"{B}/operations/audit/export", params=Q, headers=AUD_H))["count"] > 5
    # the one-time token never appears in any readable response
    for path in ("operations/audit", f"agents/{enr['agent_id']}", "enrollment/requests"):
        assert enr["enrollment_token"] not in client.get(f"{B}/{path}", params=Q, headers=AUD_H).text


def test_controller_revoke_deactivate_and_endpoint_routes(client):
    cid = seed(client)
    ctl = ok(client.post(f"{B}/controllers", params=Q, headers=LEAD_H, json={"campaign_id": cid, "controller_name": "c2", "controller_type": "internal", "deployment_environment": "staging"}), 201)
    cc = ctl["controller_id"]
    assert ok(client.patch(f"{B}/controllers/{cc}", params=Q, headers=LEAD_H, json={"version": "2.0", "expected_version": ctl["row_version"]}))["version"] == "2.0"
    assert client.patch(f"{B}/controllers/{cc}", params=Q, headers=LEAD_H, json={"version": "2.1", "expected_version": ctl["row_version"]}).status_code == 409     # stale
    ok(client.post(f"{B}/controllers/{cc}/start", params=Q, headers=LEAD_H))
    assert ok(client.post(f"{B}/controllers/{cc}/maintenance", params=Q, headers=LEAD_H, json={"on": True}))["status"] == "MAINTENANCE"
    assert ok(client.post(f"{B}/controllers/{cc}/maintenance", params=Q, headers=LEAD_H, json={"on": False}))["status"] == "READY"
    ep = ok(client.post(f"{B}/endpoints", params=Q, headers=LEAD_H, json={"controller_id": cc, "endpoint_name": "e2", "protocol": "https", "hostname": "e2.example.com", "port": 443}), 201)
    got = ok(client.get(f"{B}/endpoints/{ep['endpoint_id']}", params=Q, headers=OP_H))
    assert got["listener_started_by_platform"] is False and got["validation"]
    assert ok(client.get(f"{B}/endpoints", params={**Q, "status": "registered"}, headers=OP_H))["total"] == 1
    assert ok(client.post(f"{B}/endpoints/{ep['endpoint_id']}/deactivate", params=Q, headers=LEAD_H, json={"reason": "r"}))["status"] == "inactive"
    d = ok(client.post(f"{B}/controllers/{cc}/deactivate", params=Q, headers=LEAD_H, json={"reason": "retire"}))
    assert d["status"] == "STOPPED"
    rv = ok(client.post(f"{B}/controllers/{cc}/revoke", params=Q, headers=LEAD_H, json={"reason": "gone"}))
    assert rv["state"] == "REVOCATION_ENFORCED" and ok(client.get(f"{B}/controllers/{cc}", params=Q, headers=OP_H))["status"] == "REVOKED"


def test_certificate_and_trust_anchor_routes(client):
    seed(client)
    from tests.redteam_ops.test_registry import make_server_cert
    from tests.redteam_ops.test_revocation_certs import make_ca
    import time
    pem = make_server_cert(time.time())
    c = ok(client.post(f"{B}/certificates", params=Q, headers=LEAD_H, json={"purpose": "controller", "pem": pem, "key_reference": "vault:secret/x"}), 201)
    assert "pem" not in c and c["state"] == "valid"
    assert client.post(f"{B}/certificates", params=Q, headers=LEAD_H, json={"purpose": "controller", "pem": "-----BEGIN PRIVATE KEY-----\n" + "A" * 80}).status_code == 422
    assert ok(client.get(f"{B}/certificates/overview", params=Q, headers=AUD_H))["summary"]["valid"] == 1
    a = ok(client.post(f"{B}/trust-anchors", params=Q, headers=LEAD_H, json={"name": "root", "pem": make_ca(time.time())}), 201)
    assert len(ok(client.get(f"{B}/trust-anchors", params=Q, headers=AUD_H))["items"]) == 2
    assert all("pem" not in x for x in ok(client.get(f"{B}/trust-anchors", params=Q, headers=AUD_H))["items"])
    assert ok(client.delete(f"{B}/trust-anchors/{a['anchor_id']}", params=Q, headers=LEAD_H))["status"] == "removed"
    v = ok(client.post(f"{B}/certificates/validate-chain", params=Q, headers=AUD_H, json={"pem": pem}))
    assert v["valid"] is False


def test_gateway_rate_limits_and_openapi(client):
    r = None
    for i in range(35):
        r = client.post(f"{B}/gateway/heartbeat", json={"agent_id": "x", "ts": 1.0, "report": {}, "signature": "A" * 20})
        if r.status_code == 429:
            break
    assert r.status_code == 429 and "Retry-After" in r.headers
    paths = client.get("/openapi.json").json()["paths"]
    expected = ["/controllers", "/controllers/{cid}", "/controllers/{cid}/health", "/controllers/{cid}/deactivate", "/controllers/{cid}/revoke", "/endpoints", "/endpoints/{eid}", "/endpoints/{eid}/health",
                "/endpoints/{eid}/deactivate", "/endpoints/{eid}/revoke", "/enrollment/requests", "/enrollment/requests/{eid}", "/enrollment/requests/{eid}/revoke", "/agents", "/agents/{aid}", "/agents/{aid}/health",
                "/agents/{aid}/certificates", "/agents/{aid}/revoke", "/agents/{aid}/sessions", "/sessions", "/sessions/{sid}", "/sessions/{sid}/terminate", "/operations/audit", "/operations/overview",
                "/agents/{aid}/tasks", "/tasks", "/tasks/{tid}", "/tasks/{tid}/cancel"]
    for e in expected:
        assert B + e in paths, e
    assert not [p for p in paths if any(w in p.lower() for w in ("exec", "shell")) and "tasks" not in p.lower()]


def test_operator_role_can_run_a_campaign_but_not_revoke_or_manage_trust(client):
    cid = seed(client)                                                   # 'op' is an operator member of this campaign
    ctl = ok(client.post(f"{B}/controllers", params=Q, headers=OP_H, json={"campaign_id": cid, "controller_name": "op-ctl", "controller_type": "internal", "deployment_environment": "lab"}), 201)
    ctl = ok(client.post(f"{B}/controllers/{ctl['controller_id']}/start", params=Q, headers=OP_H))
    assert ctl["status"] == "READY"
    ep = ok(client.post(f"{B}/endpoints", params=Q, headers=OP_H, json={"controller_id": ctl["controller_id"], "endpoint_name": "op-ep", "protocol": "https", "hostname": "op.example.com", "port": 443}), 201)
    assert client.post(f"{B}/endpoints/{ep['endpoint_id']}/activate", params=Q, headers=OP_H).status_code == 403            # commissioning needs the campaign LEAD role, not just the platform permission
    assert client.post(f"{B}/controllers/{ctl['controller_id']}/maintenance", params=Q, headers=OP_H, json={"on": True}).status_code == 403
    ok(client.post(f"{B}/endpoints/{ep['endpoint_id']}/activate", params=Q, headers=LEAD_H))
    enr = ok(client.post(f"{B}/enrollment/requests", params=Q, headers=OP_H, json={"campaign_id": cid, "controller_id": ctl["controller_id"], "asset_id": "a1", "agent_name": "op-agent"}), 201)
    ok(client.post(f"{B}/controllers/{ctl['controller_id']}/health-check", params=Q, headers=OP_H))
    # ... but containment and trust decisions stay with admins
    for path, body in ((f"controllers/{ctl['controller_id']}/revoke", {"reason": "r"}), (f"controllers/{ctl['controller_id']}/deactivate", {"reason": "r"}), (f"enrollment/requests/{enr['enrollment_id']}/revoke", {"reason": "r"}),
                       (f"agents/{enr['agent_id']}/revoke", {"reason": "r"})):
        assert client.post(f"{B}/{path}", params=Q, headers=OP_H, json=body).status_code == 403, path
    assert client.post(f"{B}/trust-anchors", params=Q, headers=OP_H, json={"name": "x", "pem": "A" * 80}).status_code == 403
    assert client.post(f"{B}/certificates", params=Q, headers=OP_H, json={"purpose": "other", "pem": "A" * 80}).status_code == 403
    # campaign role still applies: an operator of ANOTHER campaign cannot touch this one
    other = {"X-Test-Role": "operator", "X-Test-User": "op3"}
    assert client.post(f"{B}/controllers", params=Q, headers=other, json={"campaign_id": cid, "controller_name": "x", "controller_type": "internal", "deployment_environment": "lab"}).status_code == 403
