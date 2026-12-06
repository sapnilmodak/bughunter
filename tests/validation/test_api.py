"""HTTP tests for /api/v1/redteam/validation: real RBAC permissions, workspace membership, tenant isolation, error mapping and the whole flow over HTTP (only authentication is a header-driven fake)."""
import shutil

import pytest

try:
    import siorf.api.routers.validation  # noqa: F401
except ImportError as _e:
    pytest.skip(f"needs the API stack: {_e}", allow_module_level=True)
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI, Header, HTTPException
from fastapi.testclient import TestClient

from siorf.api.auth import dependencies as auth_deps
from siorf.api.auth.rbac import ROLE_PERMISSIONS, Role
from siorf.api.dependencies import get_database
from siorf.api.routers import campaigns as cr
from siorf.api.routers import validation as vr
from siorf.campaigns.agents import AgentCA
from siorf.campaigns.governance import Actor
from siorf.campaigns.service import CampaignService
from siorf.campaigns.store import LocalStore, Signer
from siorf.redteam_ops.service import OpsService
from siorf.storage.database import Database
from siorf.validation import manifest as mf
from siorf.validation import service as vsvc
from tests.intelligence.helpers import AuditSink
from tests.reasoning.conftest import put_asset
from tests.validation.conftest import build_manifest, sign, version_module

B = "/api/v1/redteam/validation"
Q = {"workspace_id": "w1"}
H = lambda role, user: {"X-Test-Role": role, "X-Test-User": user}            # noqa: E731
REG_H, REV_H, APR_H = H("admin", "reg"), H("admin", "rev"), H("admin", "apr")
LEAD_H, OP_H, AUD_H, VIEW_H, W2_H = H("admin", "lead"), H("operator", "op"), H("auditor", "aud"), H("viewer", "obs"), H("operator", "w2user")
KEY = Ed25519PrivateKey.generate()


def build_app(tmp_path, template_db):
    holder = {}

    async def fake_user(x_test_role: str = Header(None), x_test_user: str = Header(None)):
        if not x_test_role:
            raise HTTPException(401, "Not authenticated")
        return {"user_id": x_test_user, "role": x_test_role, "permissions": [p.value for p in ROLE_PERMISSIONS[Role(x_test_role)]]}

    async def fake_db():
        if "db" not in holder:
            p = str(tmp_path / "vapi.db")
            shutil.copy(template_db, p)
            d = Database(p)
            await d.connect()
            for ws, u, r in (("w1", "lead", "admin"), ("w1", "reg", "admin"), ("w1", "rev", "admin"), ("w1", "apr", "admin"), ("w1", "op", "operator"), ("w1", "aud", "auditor"), ("w1", "obs", "viewer"), ("w2", "w2user", "operator")):
                await d.execute("INSERT OR IGNORE INTO workspace_members VALUES (?,?,?,1.0)", (ws, u, r))
            for u, r in (("lead", "admin"), ("reg", "admin"), ("rev", "admin"), ("apr", "admin"), ("op", "operator"), ("aud", "auditor"), ("obs", "viewer"), ("w2user", "operator")):
                await d.execute("INSERT OR IGNORE INTO users (user_id,username,password_hash,role,active,metadata,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?)", (u, u, "x", r, 1, "{}", 1.0, 1.0))
            cg = CampaignService(d, store=LocalStore(str(tmp_path / "blobs")), signer=Signer(Ed25519PrivateKey.generate()), ca=AgentCA.load(str(tmp_path / "ca")), audit=AuditSink())
            cr._services[id(d)] = cg
            await OpsService(cg).ensure_schema()
            vsvc._cache[id(d)] = vsvc.ValidationService(cg)
            holder["db"] = d
        return holder["db"]

    cr._services.clear()
    cr._hits.clear()
    vsvc._cache.clear()
    app = FastAPI()
    app.include_router(vr.router)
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
    cg = cr._services[id(client.db)]
    lead, appr = Actor("lead", True, frozenset({"system:admin"})), Actor("aud", False, frozenset())

    async def go():
        c = await cg.create_campaign("w1", lead, "api campaign", ["o"], None, None, cg._now() + 86400 * 30)
        cid = c["campaign_id"]
        await cg.add_member("w1", lead, cid, "op", "operator")
        await cg.add_member("w1", lead, cid, "aud", "approver")
        await cg.add_member("w1", lead, cid, "apr", "approver")
        await cg.change_scope("w1", lead, cid, [{"kind": "include", "target_type": "domain", "value": "example.com"}], [], None)
        await cg.propose_roe("w1", lead, cid, {"allowed_actions": ["web_scan", "recon", "network_discovery", "scanner_module", "purple_team", "validation", "agent_diagnostics"], "forbidden_actions": [], "required_approvals": 1})
        req = await cg.request_activation("w1", lead, cid)
        await cg.vote("w1", appr, req["approval_id"], "approve", "ok")
        await cg.activate("w1", lead, cid)
        await put_asset(client.db, "w1", "a1", "host", "app1.example.com", "app1.example.com", None, '{"software": {"nginx": "1.18.0"}}')
        return cid

    return client.portal.call(go)


def publish_over_http(client, m):
    ok(client.post(f"{B}/publishers", params=Q, headers=LEAD_H, json={"name": "Acme Security", "public_key_pem": mf.public_pem(KEY)}), 201)
    sig, art = sign(m, KEY)
    ok(client.post(f"{B}/modules", params=Q, headers=REG_H, json={"manifest": m, "signature": sig, "artifact": art}), 201)
    mid, v = m["module_id"], m["version"]
    ok(client.post(f"{B}/modules/{mid}/review", params=Q, headers=REV_H, json={"version": v, "verdict": "approve", "comment": "ok"}))
    ok(client.post(f"{B}/modules/{mid}/approve", params=Q, headers=APR_H, json={"version": v, "comment": "ok"}))
    ok(client.post(f"{B}/modules/{mid}/lifecycle", params=Q, headers=APR_H, json={"version": v, "action": "activate"}))


def test_rbac_and_workspace_enforcement(client):
    assert client.get(f"{B}/overview", params=Q).status_code == 401
    for path in ("overview", "publishers", "modules", "plans", "results"):
        ok(client.get(f"{B}/{path}", params=Q, headers=AUD_H))                                           # auditors read
        ok(client.get(f"{B}/{path}", params=Q, headers=OP_H))                                            # operators read
        assert client.get(f"{B}/{path}", params=Q, headers=VIEW_H).status_code == 403, path               # viewers have no validation:read
        assert client.get(f"{B}/{path}", headers=AUD_H).status_code == 422, path                          # workspace_id mandatory
        assert client.get(f"{B}/{path}", params={"workspace_id": "w2"}, headers=AUD_H).status_code == 403, path
    for path in ("audit", "audit/verify"):
        ok(client.get(f"{B}/{path}", params=Q, headers=LEAD_H))
        assert client.get(f"{B}/{path}", params=Q, headers=VIEW_H).status_code == 403
    # only validation:review (admin) manages publishers / reviews; operators and auditors cannot
    body = {"name": "Evil", "public_key_pem": mf.public_pem(KEY)}
    for h in (OP_H, AUD_H, VIEW_H):
        assert client.post(f"{B}/publishers", params=Q, headers=h, json=body).status_code == 403
    m = build_manifest()
    sig, art = sign(m, KEY)
    assert client.post(f"{B}/modules", params=Q, headers=AUD_H, json={"manifest": m, "signature": sig, "artifact": art}).status_code == 403


def test_untrusted_or_forged_module_is_rejected_over_http(client):
    m = build_manifest()
    sig, art = sign(m, KEY)
    r = client.post(f"{B}/modules", params=Q, headers=REG_H, json={"manifest": m, "signature": sig, "artifact": art})
    assert r.status_code in (403, 409, 422) and "untrusted" in r.text.lower() or "publisher" in r.text.lower() or r.status_code >= 400
    assert ok(client.get(f"{B}/modules", params=Q, headers=AUD_H))["total"] == 0


def test_full_flow_over_http_and_segregation(client):
    cid = seed(client)
    m = version_module()
    publish_over_http(client, m)
    # the registrant cannot approve their own module / the reviewer cannot approve
    m2 = version_module(module_id="other-version", version="1.0.0")
    sig, art = sign(m2, KEY)
    ok(client.post(f"{B}/modules", params=Q, headers=REG_H, json={"manifest": m2, "signature": sig, "artifact": art}), 201)
    assert client.post(f"{B}/modules/other-version/review", params=Q, headers=REG_H, json={"version": "1.0.0", "verdict": "approve"}).status_code == 403
    comp = ok(client.post(f"{B}/compatibility", params=Q, headers=OP_H, json={"asset_id": "a1", "campaign_id": cid}))
    assert any(i["module_id"] == "nginx-version" for i in comp["items"])
    vi = ok(client.post(f"{B}/validate-input", params=Q, headers=OP_H, json={"module_id": "nginx-version", "input": {"asset_id": "a1", "extra": 1}}))
    assert vi["valid"] is False
    plan = ok(client.post(f"{B}/plans", params=Q, headers=LEAD_H, json={"campaign_id": cid, "name": "p", "environment": "lab", "items": [{"asset_id": "a1", "module_id": "nginx-version", "input": {"asset_id": "a1"}}]}), 201)
    pid = plan["plan_id"]
    assert client.post(f"{B}/plans/{pid}/execute", params=Q, headers=OP_H).status_code == 409           # not approved
    assert ok(client.post(f"{B}/plans/{pid}/validate", params=Q, headers=LEAD_H))["ok"] is True
    ok(client.post(f"{B}/plans/{pid}/submit", params=Q, headers=LEAD_H))
    assert client.post(f"{B}/plans/{pid}/decide", params=Q, headers=LEAD_H, json={"approve": True, "comment": "self"}).status_code == 403    # creator cannot approve
    assert client.post(f"{B}/plans/{pid}/decide", params=Q, headers=APR_H, json={"approve": True, "comment": "ok"}).status_code == 200
    out = ok(client.post(f"{B}/plans/{pid}/execute", params=Q, headers=OP_H))
    assert out["results"][0]["status"] == "INCONCLUSIVE" and out["results"][0]["verification_level"] == "potentially_vulnerable"
    rid = out["results"][0]["result_id"]
    assert ok(client.get(f"{B}/results/{rid}", params=Q, headers=AUD_H))["result_id"] == rid
    ok(client.get(f"{B}/results/{rid}/evidence", params=Q, headers=AUD_H))
    assert ok(client.get(f"{B}/audit/verify", params=Q, headers=LEAD_H))["ok"] is True
    # tenant isolation: the other workspace sees nothing and cannot fetch by id
    assert client.get(f"{B}/results/{rid}", params={"workspace_id": "w2"}, headers=W2_H).status_code in (403, 404)
    assert client.get(f"{B}/plans/{pid}", params={"workspace_id": "w2"}, headers=W2_H).status_code in (403, 404)


def test_validation_of_request_bodies(client):
    assert client.post(f"{B}/plans", params=Q, headers=LEAD_H, json={"campaign_id": "x", "name": "p", "environment": "moon", "items": []}).status_code == 422
    assert client.post(f"{B}/modules/x/lifecycle", params=Q, headers=LEAD_H, json={"version": "1.0.0", "action": "run"}).status_code == 422
    assert client.get(f"{B}/plans", params={**Q, "limit": 100000}, headers=AUD_H).status_code == 422
    assert client.get(f"{B}/modules/unknown", params=Q, headers=AUD_H).status_code == 404


