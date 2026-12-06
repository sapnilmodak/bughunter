"""HTTP tests for /api/v1/evidence, /api/v1/attack-graph/*/evidence and /api/v1/redteam replay: real RBAC permissions, workspace membership, tenant isolation, error mapping, the full
ingest -> verify -> export -> offline verification flow, and replay endpoints (only authentication is a header-driven fake)."""
import io
import json
import shutil
import time
import uuid

import pytest

try:
    import siorf.api.routers.evidence_intel  # noqa: F401
except ImportError as _e:
    pytest.skip(f"needs the API stack: {_e}", allow_module_level=True)
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI, Header, HTTPException
from fastapi.testclient import TestClient

from siorf.api.auth import dependencies as auth_deps
from siorf.api.auth.rbac import ROLE_PERMISSIONS, Role
from siorf.api.dependencies import get_database
from siorf.api.routers import campaigns as cr
from siorf.api.routers import evidence_intel as er
from siorf.campaigns.agents import AgentCA
from siorf.campaigns.governance import Actor
from siorf.campaigns.service import CampaignService
from siorf.campaigns.store import LocalStore, Signer
from siorf.evidence_intel import service as eisvc
from siorf.evidence_intel.anchor import DirAnchor
from siorf.evidence_intel.exports import verify_package
from siorf.redteam_ops.service import OpsService
from siorf.storage.database import Database
from siorf.validation.service import ValidationService
from tests.intelligence.helpers import AuditSink
from tests.reasoning.conftest import put_asset

Q = {"workspace_id": "w1"}
H = lambda role, user: {"X-Test-Role": role, "X-Test-User": user}            # noqa: E731
ADM_H, OP_H, AUD_H, VIEW_H, W2_H = H("admin", "lead"), H("operator", "op"), H("auditor", "aud"), H("viewer", "obs"), H("operator", "w2user")
E = "/api/v1/evidence"
G = "/api/v1/attack-graph"
R = "/api/v1/redteam"


def build_app(tmp_path, template_db):
    holder = {}

    async def fake_user(x_test_role: str = Header(None), x_test_user: str = Header(None)):
        if not x_test_role:
            raise HTTPException(401, "Not authenticated")
        return {"user_id": x_test_user, "role": x_test_role, "permissions": [p.value for p in ROLE_PERMISSIONS[Role(x_test_role)]]}

    async def fake_db():
        if "db" not in holder:
            p = str(tmp_path / "eiapi.db")
            shutil.copy(template_db, p)
            d = Database(p)
            await d.connect()
            for ws, u, r in (("w1", "lead", "admin"), ("w1", "op", "operator"), ("w1", "aud", "auditor"), ("w1", "obs", "viewer"), ("w2", "w2user", "operator")):
                await d.execute("INSERT OR IGNORE INTO workspace_members VALUES (?,?,?,1.0)", (ws, u, r))
            for u, r in (("lead", "admin"), ("op", "operator"), ("aud", "auditor"), ("obs", "viewer"), ("w2user", "operator")):
                await d.execute("INSERT OR IGNORE INTO users (user_id,username,password_hash,role,active,metadata,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?)", (u, u, "x", r, 1, "{}", 1.0, 1.0))
            cg = CampaignService(d, store=LocalStore(str(tmp_path / "blobs")), signer=Signer(Ed25519PrivateKey.generate()), ca=AgentCA.load(str(tmp_path / "ca")), audit=AuditSink())
            cr._services[id(d)] = cg
            await OpsService(cg).ensure_schema()
            await ValidationService(cg).ensure_schema()
            eisvc._cache[id(d)] = eisvc.EvidenceIntelService(cg, DirAnchor(str(tmp_path / "anchor")))
            holder["db"] = d
        return holder["db"]

    cr._services.clear()
    cr._hits.clear()
    eisvc._cache.clear()
    app = FastAPI()
    app.include_router(er.router)
    app.include_router(er.graph_router)
    app.include_router(er.replay_router)
    app.dependency_overrides[auth_deps.get_current_user_dependency] = fake_user
    app.dependency_overrides[get_database] = fake_db
    return app, fake_db


@pytest.fixture
def client(tmp_path, template_db, monkeypatch):
    monkeypatch.setenv("EVIDENCE_EXPORT_DIR", str(tmp_path / "exports"))
    app, fake_db = build_app(tmp_path, template_db)
    with TestClient(app) as c:
        c.db = c.portal.call(fake_db)
        c.ei = eisvc._cache[id(c.db)]
        yield c


def ok(r, code=200):
    assert r.status_code == code, (r.status_code, r.text[:500])
    return r.json()


def seed_campaign(client):
    cg = cr._services[id(client.db)]
    lead, appr = Actor("lead", True, frozenset({"system:admin"})), Actor("aud", False, frozenset())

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
        return cid
    return client.portal.call(go)


def upload(client, headers=ADM_H, data=b"proof of exposure " * 20, name="proof.txt", ws="w1", **form):
    return client.post(f"{E}/artifacts", params={"workspace_id": ws}, headers=headers, files={"file": (name, data, "text/plain")}, data={"kind": "log", **form})


def test_rbac_and_workspace_enforcement(client):
    assert client.get(f"{E}/overview", params=Q).status_code == 401
    for path in ("overview", "artifacts", "custody/summary", "integrity/summary", "retention/policies", "checkpoints", "checkpoints/verify", "keys"):
        ok(client.get(f"{E}/{path}", params=Q, headers=AUD_H))                                            # auditors read
        ok(client.get(f"{E}/{path}", params=Q, headers=OP_H))
        assert client.get(f"{E}/{path}", params=Q, headers=VIEW_H).status_code == 403, path               # viewers have no evidence:read
        assert client.get(f"{E}/{path}", headers=AUD_H).status_code == 422, path                          # workspace_id mandatory
        assert client.get(f"{E}/{path}", params={"workspace_id": "w2"}, headers=AUD_H).status_code == 403, path   # not a member of w2
    # write / admin boundaries
    assert upload(client, AUD_H).status_code == 403                                                       # auditors cannot ingest
    assert upload(client, VIEW_H).status_code == 403
    for method, path, body in (("post", f"{E}/retention/policies", {"name": "p", "retain_days": 10}), ("post", f"{E}/checkpoints", None), ("post", f"{E}/reconcile", None), ("post", f"{E}/integrity/verify-all", None)):
        for h in (OP_H, AUD_H, VIEW_H):
            r = getattr(client, method)(path, params=Q, headers=h, **({"json": body} if body else {}))
            assert r.status_code == 403, (path, h["X-Test-Role"])
    for h in (VIEW_H,):
        assert client.post(f"{E}/exports", params=Q, headers=h, json={"artifact_ids": ["x"]}).status_code == 403


def test_ingest_verify_manifest_custody_and_content_roundtrip(client):
    a = ok(upload(client, OP_H, source="scanner", method="http-capture"), 201)
    aid = a["artifact_id"]
    assert a["versions"][0]["sha256"] and a["state"]["status"] == "active" and "storage_key" not in json.dumps(a)
    lst = ok(client.get(f"{E}/artifacts", params=Q, headers=AUD_H))
    assert lst["total"] == 1 and lst["items"][0]["integrity_status"] == "NEVER_VERIFIED" and lst["items"][0]["retention_state"] == "retained"
    man = ok(client.get(f"{E}/artifacts/{aid}/manifest", params=Q, headers=AUD_H))
    assert man["signature_valid"] is True and man["at_ingestion"] is True and man["manifest"]["source_system"] == "scanner"
    v = ok(client.post(f"{E}/artifacts/{aid}/verify", params=Q, headers=AUD_H))
    assert v["status"] == "STORAGE_POLICY_UNVERIFIED" and v["checks"]["digest"]["ok"] is True                # local backend: honest, never "VERIFIED"
    h = ok(client.get(f"{E}/artifacts/{aid}/integrity", params=Q, headers=AUD_H))
    assert h["items"][0]["status"] == "STORAGE_POLICY_UNVERIFIED"
    assert ok(client.get(f"{E}/artifacts", params={**Q, "integrity": "STORAGE_POLICY_UNVERIFIED"}, headers=AUD_H))["total"] == 1
    assert ok(client.get(f"{E}/artifacts", params={**Q, "integrity": "VERIFIED"}, headers=AUD_H))["total"] == 0
    assert ok(client.get(f"{E}/artifacts", params={**Q, "q": "nomatch"}, headers=AUD_H))["total"] == 0
    cust = ok(client.get(f"{E}/artifacts/{aid}/custody", params=Q, headers=AUD_H))
    assert cust["integrity"]["ok"] and {"created", "collected", "ingested", "verified"} <= {e["action"] for e in cust["events"]}
    det = ok(client.get(f"{E}/artifacts/{aid}", params=Q, headers=AUD_H))
    assert det["last_verification"]["status"] == "STORAGE_POLICY_UNVERIFIED" and det["manifests"][0]["at_ingestion"] == 1 and det["storage"]["immutability_enforced"] is False
    c = client.get(f"{E}/artifacts/{aid}/content", params=Q, headers=AUD_H)
    assert c.status_code == 200 and c.content == b"proof of exposure " * 20 and c.headers["x-content-sha256"] == a["versions"][0]["sha256"] and c.headers["cache-control"] == "no-store"
    assert client.get(f"{E}/artifacts/{uuid.uuid4()}", params=Q, headers=AUD_H).status_code == 404


def test_derived_artifact_and_input_validation(client):
    orig = ok(upload(client, OP_H), 201)
    red = ok(upload(client, OP_H, data=b"redacted copy", name="redacted.txt", derived_from=orig["artifact_id"]), 201)
    assert {"entity_kind": "derived_from", "entity_id": orig["artifact_id"]} in ok(client.get(f"{E}/artifacts/{red['artifact_id']}", params=Q, headers=AUD_H))["links"]
    assert upload(client, OP_H, kind="not-a-kind").status_code == 422
    assert upload(client, OP_H, derived_from="nope").status_code == 404
    assert upload(client, OP_H, data=b"").status_code == 422
    assert client.post(f"{E}/exports", params=Q, headers=OP_H, json={"campaign_id": "a", "artifact_ids": ["b"]}).status_code in (202, 422)
    assert client.post(f"{E}/exports", params=Q, headers=OP_H, json={"artifact_ids": ["x"] * 600}).status_code == 422
    assert client.post(f"{E}/exports", params=Q, headers=OP_H, json={"ttl_seconds": 5, "artifact_ids": ["x"]}).status_code == 422
    assert client.get(f"{E}/artifacts", params={**Q, "limit": 100000}, headers=AUD_H).status_code == 422
    assert client.get(f"{E}/artifacts", params={**Q, "retention": "forever"}, headers=AUD_H).status_code == 422


def test_tenant_isolation(client):
    a = ok(upload(client, OP_H), 201)
    aid = a["artifact_id"]
    assert client.get(f"{E}/artifacts/{aid}", params={"workspace_id": "w2"}, headers=W2_H).status_code == 404       # w2 member, w2 scope: the id does not exist there
    for path in (f"artifacts/{aid}", f"artifacts/{aid}/manifest", f"artifacts/{aid}/custody", f"artifacts/{aid}/integrity", f"artifacts/{aid}/content"):
        assert client.get(f"{E}/{path}", params=Q, headers=W2_H).status_code == 403, path                    # not a member of w1
        assert client.get(f"{E}/{path}", params={"workspace_id": "w2"}, headers=W2_H).status_code == 404, path
    assert client.post(f"{E}/artifacts/{aid}/verify", params={"workspace_id": "w2"}, headers=W2_H).status_code == 404
    assert ok(client.get(f"{E}/artifacts", params={"workspace_id": "w2"}, headers=W2_H))["total"] == 0
    assert upload(client, W2_H, ws="w1").status_code == 403


def test_legal_hold_release_and_retention_policy_endpoints(client):
    aid = ok(upload(client, OP_H), 201)["artifact_id"]
    h = ok(client.post(f"{E}/artifacts/{aid}/legal-hold", params=Q, headers=ADM_H, json={"reason": "litigation"}), 201)
    assert h["hold_id"] and h["artifacts_covered"] == 1
    assert ok(client.get(f"{E}/artifacts", params={**Q, "retention": "on_hold"}, headers=AUD_H))["total"] == 1
    assert client.post(f"{E}/artifacts/{aid}/legal-hold", params=Q, headers=OP_H, json={"reason": "x"}).status_code == 403
    assert client.post(f"{E}/artifacts/{aid}/release-hold", params=Q, headers=OP_H).status_code == 403              # unauthorized release
    assert client.post(f"{E}/artifacts/{aid}/release-hold", params={**Q, "hold_id": "nope"}, headers=ADM_H).status_code == 404
    own = client.post(f"{E}/artifacts/{aid}/release-hold", params=Q, headers=ADM_H)
    assert own.status_code == 403 and "someone other" in own.json()["detail"]                                      # not even an admin releases their own hold
    rel = ok(client.post(f"{E}/artifacts/{aid}/release-hold", params=Q, headers={**ADM_H, "X-Test-User": "adm2"}))
    assert len(rel["released"]) == 1
    assert client.post(f"{E}/artifacts/{aid}/release-hold", params=Q, headers=ADM_H).status_code == 404            # nothing left to release
    p = ok(client.post(f"{E}/retention/policies", params=Q, headers=ADM_H, json={"name": "7y", "retain_days": 2555}), 201)
    assert client.post(f"{E}/retention/policies", params=Q, headers=ADM_H, json={"name": "7y", "retain_days": 5}).status_code == 409
    assert client.post(f"{E}/retention/policies", params=Q, headers=ADM_H, json={"name": "bad", "retain_days": 0}).status_code == 422
    out = ok(client.post(f"{E}/artifacts/{aid}/retention-policy", params=Q, headers=ADM_H, json={"policy_id": p["policy_id"]}))
    assert out["state"]["retain_until"] > time.time() + 2500 * 86400
    pol = ok(client.get(f"{E}/retention/policies", params=Q, headers=AUD_H))
    assert [x["name"] for x in pol["items"]] == ["7y"] and pol["report"]["active"] == 1


def test_export_job_download_and_offline_verification(client):
    cid = seed_campaign(client)
    ids = [ok(upload(client, OP_H, data=f"campaign evidence {i}".encode() * 30, campaign_id=cid), 201)["artifact_id"] for i in range(2)]
    e = ok(client.post(f"{E}/exports", params=Q, headers=OP_H, json={"campaign_id": cid}), 202)
    assert e["status"] == "queued"
    assert client.get(f"{E}/exports/{e['export_id']}/download", params=Q, headers=OP_H).status_code == 409           # not built yet
    done = client.portal.call(lambda: client.ei.run_export("w1", e["export_id"]))
    assert done["status"] == "done"
    st = ok(client.get(f"{E}/exports/{e['export_id']}", params=Q, headers=OP_H))
    assert st["status"] == "done" and st["verification"]["ok"] is True
    assert ok(client.get(f"{E}/exports", params=Q, headers=OP_H))["total"] == 1
    assert ok(client.get(f"{E}/exports", params=Q, headers=AUD_H))["total"] == 1                                    # auditors (audits:read) see all exports
    d = client.get(f"{E}/exports/{e['export_id']}/download", params=Q, headers=OP_H)
    assert d.status_code == 200 and d.headers["content-type"] == "application/zip" and d.headers["x-content-sha256"] == st["file_sha256"]
    pem = client.ei.cg.signer.public_pem
    assert verify_package(d.content, pem)["ok"] is True
    # another requester cannot see or download it
    assert client.get(f"{E}/exports/{e['export_id']}", params=Q, headers=H("operator", "someone")).status_code in (403, 404)
    assert client.get(f"{E}/exports/{e['export_id']}", params={"workspace_id": "w2"}, headers=W2_H).status_code == 404
    assert client.get(f"{E}/exports/{e['export_id']}/download", params={"workspace_id": "w2"}, headers=W2_H).status_code == 404


def test_checkpoints_and_reconcile_endpoints(client):
    ok(upload(client, OP_H), 201)
    c = ok(client.post(f"{E}/checkpoints", params=Q, headers=ADM_H), 201)
    assert c["created"] and c["checkpoint"]["anchor_status"] == "anchored"
    assert ok(client.post(f"{E}/checkpoints", params=Q, headers=ADM_H), 201)["created"] is False
    v = ok(client.get(f"{E}/checkpoints/verify", params=Q, headers=AUD_H))
    assert v["status"] == "VERIFIED" and v["anchor"]["kind"] == "dir"
    assert ok(client.get(f"{E}/checkpoints", params=Q, headers=AUD_H))["total"] == 1
    keys = ok(client.get(f"{E}/keys", params=Q, headers=AUD_H))["items"]
    assert len(keys) == 1 and keys[0]["status"] == "active"
    r = ok(client.post(f"{E}/reconcile", params=Q, headers=ADM_H))
    assert "no storage-level retention" in r["skipped"]
    s = ok(client.get(f"{E}/integrity/summary", params=Q, headers=AUD_H))
    assert s["checkpoints"]["status"] == "VERIFIED" and s["live_artifacts"] == 1
    va = ok(client.post(f"{E}/integrity/verify-all", params=Q, headers=ADM_H))
    assert va["checked"] == 1 and va["by_status"] == {"STORAGE_POLICY_UNVERIFIED": 1}
    ov = ok(client.get(f"{E}/overview", params=Q, headers=AUD_H))
    assert ov["artifacts"]["active"] == 1 and ov["checkpoints"]["count"] >= 1
    cs = ok(client.get(f"{E}/custody/summary", params=Q, headers=AUD_H))
    assert cs["chain"]["ok"] and cs["by_action"]["created"] == 1


def test_replay_endpoints_and_campaign_isolation(client):
    cid = seed_campaign(client)
    ev = ok(client.get(f"{R}/campaigns/{cid}/events", params=Q, headers=OP_H))
    assert ev["total"] >= 5 and ev["trusted"] is True and {e["source"] for e in ev["items"]} == {"campaign"}
    assert ok(client.get(f"{R}/campaigns/{cid}/events", params={**Q, "event_type": "scope."}, headers=OP_H))["total"] >= 1
    assert client.get(f"{R}/campaigns/{cid}/events", params={**Q, "source": "nonsense"}, headers=OP_H).status_code == 422
    r = ok(client.post(f"{R}/campaigns/{cid}/replay", params=Q, headers=OP_H, json={"filters": {"actor": "lead", "evil": "x"}}), 201)
    rid = r["replay_id"]
    assert r["position"] == 0 and r["re_executed_nothing"] is True and r["filters"] == {"actor": "lead"}                  # unknown filter keys are dropped
    tl = ok(client.get(f"{R}/replays/{rid}/timeline", params=Q, headers=OP_H))
    assert tl["total"] >= 1 and all(i["actor"] == "lead" for i in tl["items"])
    mv = ok(client.post(f"{R}/replays/{rid}/move", params=Q, headers=OP_H, json={"step": 4}))
    assert mv["position"] == 4 and mv["current_event"]["type"]
    assert client.post(f"{R}/replays/{rid}/move", params=Q, headers=OP_H, json={"step": 1, "position": 2}).status_code == 422
    assert client.post(f"{R}/replays/{rid}/move", params=Q, headers=OP_H, json={"position": 99999}).status_code == 422
    st = ok(client.get(f"{R}/replays/{rid}/state", params=Q, headers=OP_H))
    assert st["position"] == 4 and st["deterministic"] is True and st["state"]["campaign"]["exists"] is True
    cmp = ok(client.post(f"{R}/replays/{rid}/compare", params=Q, headers=OP_H, json={"position_a": 1, "position_b": 6}))
    assert cmp["identical"] is False and cmp["events_between"]
    # isolation: another tenant, a viewer, an auditor-less outsider
    assert client.get(f"{R}/replays/{rid}", params={"workspace_id": "w2"}, headers=W2_H).status_code == 404
    assert client.get(f"{R}/replays/{rid}", params=Q, headers=VIEW_H).status_code == 404         # viewers have campaign:read but are not members: the session does not exist for them
    assert client.get(f"{R}/campaigns/{cid}/events", params=Q, headers=VIEW_H).status_code == 404
    assert client.post(f"{R}/campaigns/{cid}/replay", params={"workspace_id": "w2"}, headers=W2_H, json={}).status_code == 404
    assert client.get(f"{R}/campaigns/{cid}/events", params=Q, headers=W2_H).status_code == 403
    assert ok(client.get(f"{R}/replays/{rid}", params=Q, headers=AUD_H))["campaign_id"] == cid                          # audits:read may inspect any session
    cons = ok(client.get(f"{R}/campaigns/{cid}/consistency", params=Q, headers=AUD_H))
    assert cons["ok"] is True
    snap = ok(client.post(f"{R}/campaigns/{cid}/snapshots", params=Q, headers=ADM_H, json={}), 201)
    assert client.post(f"{R}/campaigns/{cid}/snapshots", params=Q, headers=OP_H, json={}).status_code == 403
    assert ok(client.get(f"{R}/campaigns/{cid}/snapshots", params=Q, headers=OP_H))["items"][0]["digest"] == snap["digest"]


def test_attack_graph_evidence_endpoints(client):
    ok(upload(client, OP_H), 201)
    assert client.get(f"{G}/paths/nope/evidence", params=Q, headers=AUD_H).status_code == 404
    n = ok(client.get(f"{G}/nodes/reach:a1/evidence", params=Q, headers=AUD_H))
    assert n["state"] == "HYPOTHETICAL" and n["missing_evidence"]
    e = ok(client.get(f"{G}/edges/p1~0/evidence", params=Q, headers=AUD_H))
    assert e["element_id"] == "p1#0" and e["state"] == "HYPOTHETICAL"
    assert client.get(f"{G}/paths/nope/evidence", params=Q, headers=VIEW_H).status_code == 403
    assert client.post(f"{G}/paths/p1/evidence/links", params=Q, headers=AUD_H, json={"analysis_id": "a", "element_kind": "edge", "result_id": "r", "step_index": 0}).status_code == 403
    assert client.post(f"{G}/paths/p1/evidence/links", params=Q, headers=OP_H, json={"analysis_id": "a", "element_kind": "weird", "result_id": "r"}).status_code == 422
    assert client.post(f"{G}/paths/p1/evidence/links", params=Q, headers=OP_H, json={"analysis_id": "a", "element_kind": "edge", "result_id": "r", "step_index": 0}).status_code == 404
    assert client.get(f"{G}/assets/ghost/impact", params=Q, headers=AUD_H).status_code == 404
    client.portal.call(lambda: put_asset(client.db, "w1", "as1", "host", "as1.example.com", "as1.example.com", "high"))
    imp = ok(client.get(f"{G}/assets/as1/impact", params=Q, headers=AUD_H))
    assert imp["level"] == "high" and "no monetary value" in imp["formula"] and "exposure" in imp["missing_inputs"]
    assert client.get(f"{G}/assets/as1/impact", params={"workspace_id": "w2"}, headers=W2_H).status_code == 404
