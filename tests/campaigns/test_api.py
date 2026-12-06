"""HTTP tests for /api/v1/campaigns and the agent gateway: real RBAC and workspace enforcement; only authentication is substituted (plus, in the last tests, real JWTs)."""
import base64
import hashlib
import json
import time

import pytest

try:
    import siorf.api.routers.campaigns  # noqa: F401
except ImportError as _e:
    pytest.skip(f"needs the API stack: {_e}", allow_module_level=True)
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI, Header, HTTPException
from fastapi.testclient import TestClient

from siorf.api.auth import dependencies as auth_deps
from siorf.api.auth.rbac import ROLE_PERMISSIONS, Role
from siorf.api.dependencies import get_database
from siorf.api.routers import campaigns as cr
from siorf.campaigns import agents as ag
from siorf.campaigns.agents import AgentCA
from siorf.campaigns.service import CampaignService
from siorf.campaigns.store import LocalStore, Signer
from siorf.reasoning.service import ReasoningService
from siorf.storage.database import Database
from tests.intelligence.helpers import AuditSink, add_workspace, make_sources

B = "/api/v1/campaigns"
Q = {"workspace_id": "w1"}
OP = {"X-Test-Role": "operator", "X-Test-User": "op1"}
OP2 = {"X-Test-Role": "operator", "X-Test-User": "op2"}
OP3 = {"X-Test-Role": "operator", "X-Test-User": "op3"}
AUD = {"X-Test-Role": "auditor", "X-Test-User": "aud1"}
ADM = {"X-Test-Role": "admin", "X-Test-User": "adm1"}
VIEW = {"X-Test-Role": "viewer", "X-Test-User": "v1"}
ROE = {"allowed_actions": ["web_scan", "recon", "network_discovery", "scanner_module", "purple_team", "validation", "agent_diagnostics"], "forbidden_actions": ["dos"], "required_approvals": 1}


def build_app(tmp_path, template_db, real_auth=False):
    import shutil
    holder = {}

    async def fake_user(x_test_role: str = Header(None), x_test_user: str = Header(None)):
        if not x_test_role:
            raise HTTPException(401, "Not authenticated")
        return {"user_id": x_test_user, "role": x_test_role, "permissions": [p.value for p in ROLE_PERMISSIONS[Role(x_test_role)]]}

    async def fake_db():
        if "db" not in holder:
            p = str(tmp_path / "cgapi.db")
            shutil.copy(template_db, p)
            d = Database(p)
            await d.connect()
            for ws, u, r in (("w1", "op1", "operator"), ("w1", "aud1", "auditor"), ("w1", "adm1", "admin"), ("w1", "v1", "viewer"), ("w1", "op3", "operator"), ("w2", "op2", "operator")):
                await d.execute("INSERT OR IGNORE INTO workspace_members VALUES (?,?,?,1.0)", (ws, u, r))
            for u, r in (("op1", "operator"), ("op2", "operator"), ("adm1", "admin"), ("aud1", "auditor"), ("v1", "viewer"), ("op3", "operator")):
                await d.execute("INSERT OR IGNORE INTO users (user_id,username,password_hash,role,active,metadata,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?)", (u, u, "x", r, 1, "{}", 1.0, 1.0))
            holder["db"] = d
            cr._services[id(d)] = CampaignService(d, store=LocalStore(str(tmp_path / "blobs")), signer=Signer(Ed25519PrivateKey.generate()), ca=AgentCA.load(str(tmp_path / "ca")), audit=AuditSink())
        return holder["db"]

    cr._services.clear()
    cr._hits.clear()
    app = FastAPI()
    app.include_router(cr.router)
    app.include_router(cr.gateway)
    if not real_auth:
        app.dependency_overrides[auth_deps.get_current_user_dependency] = fake_user
    app.dependency_overrides[get_database] = fake_db
    return app, fake_db


@pytest.fixture
def client(tmp_path, template_db):
    app, fake_db = build_app(tmp_path, template_db)
    with TestClient(app) as c:
        c.portal.call(fake_db)
        c.app_ = app
        yield c


def ok(r, code=200):
    assert r.status_code == code, (r.status_code, r.text[:400])
    return r.json()


def active_campaign(client):
    """op1 leads; adm1 (platform admin) is the approver; activated; returns campaign id."""
    c = ok(client.post(B, params=Q, json={"name": "api", "objectives": ["o"], "expires_at": time.time() + 86400}, headers=OP), 201)
    cid = c["campaign_id"]
    ok(client.post(f"{B}/{cid}/members", params=Q, json={"user_id": "adm1", "op_role": "approver"}, headers=OP))
    ok(client.post(f"{B}/{cid}/scope", params=Q, json={"add": [{"kind": "include", "target_type": "domain", "value": "example.com"}, {"kind": "exclude", "target_type": "domain", "value": "pay.example.com"}]}, headers=OP))
    ok(client.post(f"{B}/{cid}/roe", params=Q, json={"rules": ROE}, headers=OP))
    req = ok(client.post(f"{B}/{cid}/request-activation", params=Q, headers=OP))
    ok(client.post(f"{B}/approvals/{req['approval_id']}/vote", params=Q, json={"decision": "approve"}, headers=ADM))
    assert ok(client.post(f"{B}/{cid}/activate", params=Q, headers=OP))["status"] == "active"
    return cid


def test_authentication_permissions_and_workspace_enforcement(client):
    assert client.get(B, params=Q).status_code == 401
    assert client.get(B, params=Q, headers=VIEW).status_code == 200                       # viewers may read campaigns
    assert client.post(B, params=Q, json={"name": "x", "objectives": ["o"], "expires_at": time.time() + 99}, headers=VIEW).status_code == 403
    assert client.post(B, params=Q, json={"name": "x", "objectives": ["o"], "expires_at": time.time() + 99}, headers=AUD).status_code == 403
    assert client.get(B, params={}, headers=OP).status_code == 422                        # workspace required
    assert client.get(B, params={"workspace_id": "w2"}, headers=OP).status_code == 403    # op1 is not in w2
    assert client.get(f"{B}/evidence", params=Q, headers=VIEW).status_code == 403         # viewers have no evidence access
    assert client.get(f"{B}/evidence", params=Q, headers=AUD).json() == {"items": []}     # and /evidence is not swallowed by GET /{cid}
    assert client.get(f"{B}/agents", params=Q, headers=OP).json() == {"items": []}
    assert client.get(f"{B}/identity/policy", headers=OP).status_code == 403              # admin-only
    assert client.get(f"{B}/identity/policy", headers=ADM).status_code == 200
    assert client.post(f"{B}/integrity/run", params=Q, headers=OP).status_code == 403
    assert client.post(f"{B}/agents", params=Q, json={"name": "a"}, headers=OP).status_code == 403
    assert client.get(f"{B}/identity/capabilities", headers=VIEW).json()["saml"]["configured"] is False


def test_campaign_lifecycle_evidence_custody_replay_and_reports_over_http(client):
    cid = active_campaign(client)
    up = ok(client.post(f"{B}/evidence/upload", params=Q, files={"file": ("shot.png", b"\x89PNG-bytes", "image/png")}, data={"kind": "screenshot", "campaign_id": cid, "source": "tester"},
                        headers={**OP, "X-Correlation-ID": "corr-abc-12345"}), 201)
    aid, sha = up["artifact_id"], hashlib.sha256(b"\x89PNG-bytes").hexdigest()
    assert up["versions"][0]["sha256"] == sha and up["links"][0] == {"entity_kind": "campaign", "entity_id": cid}
    r = client.get(f"{B}/evidence/{aid}/content", params=Q, headers=AUD)
    assert r.content == b"\x89PNG-bytes" and r.headers["X-Content-SHA256"] == sha and r.headers["X-Content-Type-Options"] == "nosniff"
    ok(client.post(f"{B}/evidence/{aid}/versions", params=Q, files={"file": ("shot2.png", b"v2", "image/png")}, headers=OP), 201)
    trail = ok(client.get(f"{B}/custody/trail", params={**Q, "artifact_id": aid}, headers=AUD))
    assert trail["integrity"]["ok"] and [e["action"] for e in trail["events"]][:4] == ["created", "collected", "ingested", "verified"]
    assert {e["correlation_id"] for e in trail["events"][:4]} == {"corr-abc-12345"}
    assert any(e["action"] == "accessed" and e["actor"] == "aud1" for e in trail["events"])
    exp = client.get(f"{B}/custody/export", params=Q, headers=AUD)
    assert json.loads(exp.content)["integrity"]["ok"] and "attachment" in exp.headers["content-disposition"]
    assert client.get(f"{B}/custody/export", params=Q, headers=VIEW).status_code == 403
    z = client.post(f"{B}/evidence/export", params=Q, json={"campaign_id": cid}, headers=AUD)
    assert z.status_code == 200 and z.headers["content-type"] == "application/zip"
    assert ok(client.post(f"{B}/evidence/verify-bundle", files={"file": ("e.zip", z.content, "application/zip")}, headers=AUD))["valid"]
    assert client.post(f"{B}/evidence/verify-bundle", files={"file": ("e.zip", b"junk", "application/zip")}, headers=AUD).status_code == 422
    rep = ok(client.get(f"{B}/{cid}/report", params=Q, headers=AUD))
    assert rep["campaign"]["campaign_id"] == cid and rep["evidence"]["artifacts"][0]["artifact_id"] == aid
    pdf = client.get(f"{B}/{cid}/report", params={**Q, "format": "pdf"}, headers=AUD)
    assert pdf.content[:5] == b"%PDF-" and pdf.headers["X-Report-Digest"]
    assert client.get(f"{B}/{cid}/report", params=Q, headers=VIEW).status_code == 403
    # emergency suspension: effective immediately for every later write
    s = ok(client.post(f"{B}/{cid}/suspend", params=Q, json={"reason": "customer incident"}, headers=ADM))
    assert s["status"] == "suspended" and s["suspended_by"] == "adm1"
    assert client.post(f"{B}/evidence/upload", params=Q, files={"file": ("x.txt", b"late", "text/plain")}, data={"kind": "log", "campaign_id": cid}, headers=OP).status_code == 409
    assert client.post(f"{B}/{cid}/events", params=Q, json={"type": "op.note", "payload": {}}, headers=OP).status_code == 409
    for path, extra in ((f"{B}/{cid}", {}), (f"{B}/{cid}/replay", {}), (f"{B}/{cid}/audit-trail", {}), (f"{B}/{cid}/snapshot", {"seq": 1}), (f"{B}/{cid}/compare", {"seq_a": 1, "seq_b": 2})):
        for outsider in (VIEW, OP3):                                                              # in the workspace, but not on this campaign
            assert client.get(path, params={**Q, **extra}, headers=outsider).status_code == 403, path
        for reader in (OP, AUD, ADM):                                                             # member, auditor, admin
            assert client.get(path, params={**Q, **extra}, headers=reader).status_code == 200, path
    ok(client.post(f"{B}/{cid}/members", params=Q, json={"user_id": "v1", "op_role": "observer"}, headers=ADM))
    r = ok(client.get(f"{B}/{cid}/replay", params=Q, headers=VIEW))
    assert r["valid"] and r["state"]["status"] == "suspended" and r["consistent_with_live"]
    assert ok(client.get(f"{B}/{cid}/compare", params={**Q, "seq_a": 1, "seq_b": r["events_total"]}, headers=VIEW))["differences"]
    assert ok(client.get(f"{B}/{cid}/snapshot", params={**Q, "seq": 1}, headers=VIEW))["state"]["status"] == "draft"
    assert ok(client.get(f"{B}/{cid}/audit-trail", params=Q, headers=AUD))["integrity"]["ok"]


def test_campaign_rbac_enforced_server_side(client):
    cid = active_campaign(client)
    assert client.post(f"{B}/{cid}/suspend", params=Q, json={"reason": "x"}, headers=OP2).status_code in (403, 404)   # other workspace member / other tenant
    assert client.post(f"{B}/{cid}/scope", params=Q, json={"add": [{"kind": "include", "target_type": "ip", "value": "10.9.9.9"}]}, headers=AUD).status_code == 403
    assert client.post(f"{B}/{cid}/events", params=Q, json={"type": "status.changed", "payload": {}}, headers=OP).status_code == 422   # forged governance event
    assert client.post(f"{B}/{cid}/complete", params=Q, headers=ADM).status_code == 200                                              # admin may close it
    assert client.post(f"{B}/{cid}/events", params=Q, json={"type": "op.late", "payload": {}}, headers=OP).status_code == 409


def test_tenant_isolation_over_http(client):
    cid = active_campaign(client)
    up = ok(client.post(f"{B}/evidence/upload", params=Q, files={"file": ("a.txt", b"tenant one", "text/plain")}, data={"kind": "log", "campaign_id": cid}, headers=OP), 201)
    aid = up["artifact_id"]
    W2 = {"workspace_id": "w2"}
    assert client.get(f"{B}/{cid}", params=Q, headers=OP2).status_code == 403                  # not a member of w1
    for path in (f"{B}/{cid}", f"{B}/{cid}/replay", f"{B}/{cid}/audit-trail", f"{B}/evidence/{aid}", f"{B}/evidence/{aid}/content"):
        assert client.get(path, params=W2, headers=OP2).status_code == 404, path              # asking for it inside w2 finds nothing
    assert client.post(f"{B}/{cid}/suspend", params=W2, json={"reason": "x"}, headers=OP2).status_code == 404
    assert ok(client.get(B, params=W2, headers=OP2))["items"] == []
    assert ok(client.get(f"{B}/custody/trail", params=W2, headers=ADM))["count"] == 0         # even a platform admin sees only the requested workspace
    assert client.get(f"{B}/{cid}", params=Q, headers=ADM).status_code == 200


def test_agent_gateway_is_enroll_and_heartbeat_only(client):
    created = ok(client.post(f"{B}/agents", params=Q, json={"name": "edge-api"}, headers=ADM), 201)
    key = ec.generate_private_key(ec.SECP256R1())
    csr = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "x")])).sign(key, hashes.SHA256())
    enr = ok(client.post("/api/v1/agent-gateway/enroll", json={"token": created["enrollment_token"], "csr_pem": csr.public_bytes(serialization.Encoding.PEM).decode(), "hostname": "h"}))
    assert client.post("/api/v1/agent-gateway/enroll", json={"token": created["enrollment_token"], "csr_pem": csr.public_bytes(serialization.Encoding.PEM).decode()}).status_code == 401
    ts, rep = time.time(), {"version": "2.0"}
    sig = base64.b64encode(key.sign(ag.heartbeat_message(created["agent_id"], ts, hashlib.sha256(json.dumps(rep, sort_keys=True).encode()).hexdigest()), ec.ECDSA(hashes.SHA256()))).decode()
    assert ok(client.post("/api/v1/agent-gateway/heartbeat", json={"agent_id": created["agent_id"], "ts": ts, "report": rep, "signature": sig}))["ok"]
    assert client.post("/api/v1/agent-gateway/heartbeat", json={"agent_id": created["agent_id"], "ts": ts, "report": rep, "signature": sig}).status_code == 401      # replay
    assert client.post("/api/v1/agent-gateway/heartbeat", json={"agent_id": "ghost", "ts": ts, "report": {}, "signature": "x" * 20}).status_code == 401
    a = ok(client.get(f"{B}/agents/{created['agent_id']}", params=Q, headers=OP))
    assert a["health"]["state"] == "online" and a["sessions"] and a["certificates"][0]["serial"] == enr["serial"]
    assert client.get(f"{B}/agents/{created['agent_id']}", params={"workspace_id": "w2"}, headers=OP2).status_code == 404
    ok(client.post(f"{B}/agents/{created['agent_id']}/revoke", params=Q, json={"reason": "retired"}, headers=ADM))
    assert ok(client.get(f"{B}/agents/revocation-list", params=Q, headers=AUD))["items"][0]["serial"] == enr["serial"]
    gateway_routes = {(r.path, tuple(sorted(r.methods))) for r in client.app_.routes if r.path.startswith("/api/v1/agent-gateway")}
    assert gateway_routes == {("/api/v1/agent-gateway/enroll", ("POST",)), ("/api/v1/agent-gateway/heartbeat", ("POST",))}
    forbidden = ("task", "command", "exec", "shell", "run-", "dispatch", "persist", "payload")
    assert not [r.path for r in client.app_.routes if "/agents" in r.path and any(w in r.path for w in forbidden)]


def test_identity_admin_routes_and_session_revocation_over_http(client):
    p = ok(client.put(f"{B}/identity/policy", json={"require_mfa": True, "mfa_amr": ["mfa"], "groups_claim": "groups"}, headers=ADM))
    assert p["require_mfa"] is True
    assert client.put(f"{B}/identity/group-maps", json={"idp_group": "g", "platform_role": "admin"}, headers=ADM).status_code == 409
    ok(client.put(f"{B}/identity/group-maps", json={"idp_group": "g", "platform_role": "operator", "workspace_id": "w1", "workspace_role": "analyst"}, headers=ADM))
    assert ok(client.get(f"{B}/identity/policy", headers=ADM))["group_maps"][0]["idp_group"] == "g"
    assert client.put(f"{B}/identity/policy", json={"require_mfa": False}, headers=OP).status_code == 403
    assert client.post(f"{B}/identity/users/op1/revoke-sessions", json={"reason": "x"}, headers=OP).status_code == 403
    assert ok(client.post(f"{B}/identity/users/op1/revoke-sessions", json={"reason": "lost laptop"}, headers=ADM))["user_id"] == "op1"
    assert client.post(f"{B}/identity/users/ghost/revoke-sessions", json={"reason": "x"}, headers=ADM).status_code == 404
    assert ok(client.delete(f"{B}/identity/group-maps", params={"idp_group": "g"}, headers=ADM))["deleted"] == "g"


def _fake_scan_service(monkeypatch, paused):
    from siorf.api.routers import scans as sr

    class Orch:
        async def pause_scan(self, sid):
            paused.append(sid)

    class FakeScan:
        orchestrator = Orch()
        calls = 0

        async def create_scan(self, **kw):
            FakeScan.calls += 1
            return None, False                                   # the router turns this into a 500 AFTER the gate: proves the gate let the request through

    monkeypatch.setattr(sr, "scan_service", FakeScan(), raising=False)
    return sr, FakeScan


def test_suspend_pauses_running_campaign_scans_over_http(client, monkeypatch):
    paused = []
    _fake_scan_service(monkeypatch, paused)
    cid = active_campaign(client)
    db = next(iter(cr._services.values())).db
    for jid, cfg in (("j-mine", {"campaign_id": cid, "_workspace_id": "w1"}), ("j-other", {"campaign_id": "other", "_workspace_id": "w1"}), ("j-plain", {})):
        client.portal.call(db.execute, "INSERT INTO scan_jobs (job_id,target,state,config,progress,stats,findings,report,created_at,updated_at,workspace_id) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                           (jid, "t", "running", json.dumps(cfg), "{}", "{}", "[]", "{}", 1.0, 1.0, "w1"))
    r = ok(client.post(f"{B}/{cid}/suspend", params=Q, json={"reason": "incident"}, headers=ADM))
    assert paused == ["j-mine"] and r["scans_paused"] == [{"job_id": "j-mine", "campaign_id": cid, "paused": True, "error": None}]


def test_scan_creation_is_gated_by_the_campaign_over_http(client, monkeypatch):
    sr, Fake = _fake_scan_service(monkeypatch, [])
    client.app_.include_router(sr.router)
    cid = active_campaign(client)
    H = {**OP, "X-Workspace-Id": "w1"}
    r = client.post("/api/v1/scans", json={"target": "https://evil.com", "config": {"campaign_id": cid}}, headers=H)
    assert r.status_code == 403 and "refuses" in r.json()["detail"] and Fake.calls == 0
    r = client.post("/api/v1/scans", json={"target": "https://pay.example.com", "config": {"campaign_id": cid}}, headers=H)
    assert r.status_code == 403 and Fake.calls == 0                                                    # excluded host
    r = client.post("/api/v1/scans", json={"target": "https://shop.example.com", "config": {"campaign_id": cid}}, headers=H)
    assert r.status_code == 500 and "returned None" in r.json()["detail"] and Fake.calls == 1          # gate passed, reached job creation
    assert client.post("/api/v1/scans", json={"target": "https://shop.example.com", "config": {"campaign_id": cid}}, headers={**AUD, "X-Workspace-Id": "w1"}).status_code == 403   # auditor cannot create scans
    r = client.post("/api/v1/scans", json={"target": "https://shop.example.com", "config": {"campaign_id": cid}}, headers={**OP2, "X-Workspace-Id": "w1"})
    assert r.status_code == 403                                                                        # a w2-only operator cannot borrow the w1 campaign
    r = client.post("/api/v1/scans", json={"target": "https://shop.example.com", "config": {"campaign_id": cid}}, headers={**OP2, "X-Workspace-Id": "w2"})
    assert r.status_code == 404                                                                        # ...nor reach it through their own workspace
    ok(client.post(f"{B}/{cid}/suspend", params=Q, json={"reason": "stop"}, headers=ADM))
    r = client.post("/api/v1/scans", json={"target": "https://shop.example.com", "config": {"campaign_id": cid}}, headers=H)
    assert r.status_code == 409 and "suspended" in r.json()["detail"] and Fake.calls == 1
    monkeypatch.setenv("CAMPAIGN_REQUIRED_FOR_SCANS", "true")
    r = client.post("/api/v1/scans", json={"target": "https://shop.example.com", "config": {}}, headers=H)
    assert r.status_code == 422 and "campaign_id" in r.json()["detail"]


def test_evidence_acl_over_http(client):
    cid = active_campaign(client)
    up = ok(client.post(f"{B}/evidence/upload", params=Q, files={"file": ("a.txt", b"members only", "text/plain")}, data={"kind": "log", "campaign_id": cid}, headers=OP), 201)
    aid = up["artifact_id"]
    free = ok(client.post(f"{B}/evidence/upload", params=Q, files={"file": ("b.txt", b"workspace wide", "text/plain")}, data={"kind": "log"}, headers=ADM), 201)["artifact_id"]
    for h in (OP, AUD, ADM):                                                                      # member, auditor, admin
        assert client.get(f"{B}/evidence/{aid}/content", params=Q, headers=h).status_code == 200
    # op3 is a w1 operator with evidence permissions but is NOT a member of this campaign
    assert client.get(f"{B}/evidence/{aid}/content", params=Q, headers=OP3).status_code == 403
    assert client.get(f"{B}/evidence/{aid}", params=Q, headers=OP3).status_code == 403
    assert client.post(f"{B}/evidence/{aid}/verify", params=Q, headers=OP3).status_code == 403
    assert client.post(f"{B}/evidence/export", params=Q, json={"campaign_id": cid}, headers=OP3).status_code == 403
    assert client.get(f"{B}/{cid}/report", params=Q, headers=OP3).status_code == 403
    assert [i["artifact_id"] for i in ok(client.get(f"{B}/evidence", params=Q, headers=OP3))["items"]] == [free]
    trail = ok(client.get(f"{B}/custody/trail", params=Q, headers=OP3))
    assert trail["integrity"]["ok"] and aid not in {e["artifact_id"] for e in trail["events"]} and free in {e["artifact_id"] for e in trail["events"]}
    assert client.get(f"{B}/evidence/{free}/content", params=Q, headers=OP3).status_code == 200  # campaign-less evidence is workspace-readable
    ok(client.post(f"{B}/{cid}/members", params=Q, json={"user_id": "op3", "op_role": "observer"}, headers=OP))
    assert client.get(f"{B}/evidence/{aid}/content", params=Q, headers=OP3).status_code == 200    # becoming a member grants access

def test_real_jwt_is_rejected_after_session_revocation(tmp_path, template_db, monkeypatch):
    from siorf.api.auth import jwt_handler
    monkeypatch.setattr(jwt_handler, "JWT_SECRET_KEY", "k" * 48, raising=False)
    app, fake_db = build_app(tmp_path, template_db, real_auth=True)
    monkeypatch.setattr("siorf.api.dependencies.get_database", fake_db)           # the auth dependency resolves the DB directly (not through FastAPI DI)
    with TestClient(app) as c:
        c.portal.call(fake_db)
        tok = jwt_handler.create_access_token({"sub": "op1", "username": "op1", "role": "operator"})
        h = {"Authorization": f"Bearer {tok}"}
        assert c.get(B, params=Q, headers=h).status_code == 200
        adm = jwt_handler.create_access_token({"sub": "adm1", "username": "adm1", "role": "admin"})
        time.sleep(1.1)                                                                  # iat has 1 s resolution
        assert c.post(f"{B}/identity/users/op1/revoke-sessions", json={"reason": "stolen"}, headers={"Authorization": f"Bearer {adm}"}).status_code == 200
        r = c.get(B, params=Q, headers=h)
        assert r.status_code == 401 and "revoked" in r.json()["detail"].lower()
        assert c.get(B, params=Q, headers={"Authorization": f"Bearer {adm}"}).status_code == 200      # other users unaffected
        time.sleep(1.1)
        fresh = jwt_handler.create_access_token({"sub": "op1", "username": "op1", "role": "operator"})
        assert c.get(B, params=Q, headers={"Authorization": f"Bearer {fresh}"}).status_code == 200    # a new login after revocation works
