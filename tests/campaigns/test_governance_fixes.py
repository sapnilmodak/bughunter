"""Regression tests: lifecycle bypasses, URL scope matching, stale approvals, custody of links, manifests at ingestion, export rights."""
import base64

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from siorf.campaigns.agents import heartbeat_message, report_digest
from siorf.campaigns.governance import evaluate_scope
from siorf.campaigns.service import service_for
from siorf.campaigns.store import S3Store
from siorf.intelligence.errors import IntelligenceError
from tests.campaigns.conftest import ADMIN, ADMIN2, APPR1, LEAD, OP, OUT, ROE, make_active
from tests.evidence_intel.test_store_hardening import RetentionFake
from tests.reasoning.conftest import put_asset, put_finding

pytestmark = pytest.mark.asyncio


async def draft(svc, clock):
    cid = (await svc.create_campaign("w1", LEAD, "fix", ["o"], None, None, clock() + 86400))["campaign_id"]
    await svc.add_member("w1", LEAD, cid, "appr1", "approver")
    await svc.change_scope("w1", LEAD, cid, [{"kind": "include", "target_type": "domain", "value": "example.com"}], [], None)
    await svc.propose_roe("w1", LEAD, cid, ROE)
    return cid


async def resume(svc, cid):
    req = await svc.request_resume("w1", LEAD, cid, "carry on")
    await svc.vote("w1", APPR1, req["approval_id"], "approve", None)
    return await svc.get_campaign("w1", cid)


async def refused(coro, code):
    with pytest.raises(IntelligenceError) as e:
        await coro
    assert e.value.status_code == code, str(e.value)


# ---------------------------------------------------------------- suspend / resume
async def test_suspend_and_resume_cannot_skip_activation_approval(svc, clock):
    cid = await draft(svc, clock)
    req = await svc.request_activation("w1", LEAD, cid)
    s = await svc.suspend("w1", APPR1, cid, "stop")
    assert [a["status"] for a in s["approvals"]] == ["cancelled"]
    await refused(svc.vote("w1", APPR1, req["approval_id"], "approve", None), 409)
    c = await resume(svc, cid)
    assert c["status"] == "draft" and c["roe"][0]["status"] == "pending"
    await refused(svc.activate("w1", LEAD, cid), 409)
    again = await svc.request_activation("w1", LEAD, cid)                    # the normal path still works
    await svc.vote("w1", APPR1, again["approval_id"], "approve", None)
    assert (await svc.activate("w1", LEAD, cid))["status"] == "active"
    assert (await svc.replay("w1", cid))["valid"]


async def test_resume_of_an_approved_campaign_still_needs_activate(svc, clock):
    cid = await draft(svc, clock)
    req = await svc.request_activation("w1", LEAD, cid)
    await svc.vote("w1", APPR1, req["approval_id"], "approve", None)
    await svc.suspend("w1", APPR1, cid, "stop")
    assert (await resume(svc, cid))["status"] == "approved"
    assert (await svc.replay("w1", cid))["valid"]


async def test_resume_request_from_an_earlier_suspension_cannot_lift_a_new_one(svc, clock):
    cid = (await make_active(svc, clock))["campaign_id"]
    await svc.suspend("w1", APPR1, cid, "first")
    stale = await svc.request_resume("w1", LEAD, cid, "one")
    assert (await resume(svc, cid))["status"] == "active"
    await svc.suspend("w1", APPR1, cid, "second")
    await refused(svc.vote("w1", APPR1, stale["approval_id"], "approve", None), 409)
    assert (await svc.get_campaign("w1", cid))["status"] == "suspended"


async def test_complete_cancels_pending_approvals_and_no_vote_applies_afterwards(svc, clock):
    cid = (await make_active(svc, clock))["campaign_id"]
    scope = await svc.change_scope("w1", LEAD, cid, [{"kind": "include", "target_type": "domain", "value": "late.net"}], [], "x")
    c = await svc.complete("w1", LEAD, cid)
    assert next(a for a in c["approvals"] if a["approval_id"] == scope["approval_id"])["status"] == "cancelled"
    await refused(svc.vote("w1", APPR1, scope["approval_id"], "approve", None), 409)
    # a request left pending by an older version of the code cannot be applied either
    await svc.db.execute("UPDATE cg_approvals SET status='pending' WHERE approval_id=?", (scope["approval_id"],))
    await refused(svc.vote("w1", APPR1, scope["approval_id"], "approve", None), 409)
    assert not any(s["value"] == "late.net" for s in (await svc.get_campaign("w1", cid))["scope"])


async def test_last_lead_cannot_be_demoted_and_extension_is_bounded(svc, clock, monkeypatch):
    cid = (await make_active(svc, clock))["campaign_id"]
    await refused(svc.add_member("w1", LEAD, cid, "lead", "observer"), 409)
    await refused(svc.remove_member("w1", LEAD, cid, "lead"), 409)
    await svc.add_member("w1", LEAD, cid, "op", "lead")
    await svc.add_member("w1", LEAD, cid, "lead", "observer")
    monkeypatch.setenv("CAMPAIGN_MAX_DAYS", "60")
    await refused(svc.request_extension("w1", OP, cid, clock() + 86400 * 61, "too long"), 422)
    assert (await svc.request_extension("w1", OP, cid, clock() + 86400 * 59, "ok"))["pending_approval"]


# ---------------------------------------------------------------- URL scope
def _rules(*items):
    return [{"scope_id": str(i), "kind": k, "target_type": "url", "value": v} for i, (k, v) in enumerate(items)]


def test_url_rules_with_uppercase_paths_query_strings_and_path_tricks():
    inc = _rules(("include", "https://a.test/App"))
    for t in ("https://a.test/App", "HTTPS://A.TEST/App/x?y=1#z", "https://a.test:443/App/", "https://a.test./App"):
        assert evaluate_scope(inc, t)["in_scope"], t
    for t in ("https://a.test/app", "https://a.test/Application", "https://a.test/App/../admin", "https://a.test/App/%2e%2e/admin", "https://a.test/App/..%2fadmin",
              "https://a.test/App\\..\\admin", "http://a.test/App", "https://a.test:8443/App", "https://evil.test/App", "a.test/App"):
        assert not evaluate_scope(inc, t)["in_scope"], t
    exc = _rules(("include", "https://a.test"), ("exclude", "https://a.test/Admin"))
    for t in ("https://a.test/Admin", "https://a.test/admin", "https://a.test/Admin?x=1", "https://a.test/Admin/users?x=1", "https://a.test//Admin", "https://a.test/x/../Admin",
              "https://a.test/%41dmin", "https://a.test:443/Admin", "https://user@a.test/Admin", "https://a.test./Admin", "https://a.test/Admin;jsessionid=1"):
        assert not evaluate_scope(exc, t)["in_scope"], t
    for t in ("https://a.test/", "https://a.test/administrator", "https://a.test/public?next=/Admin"):
        assert evaluate_scope(exc, t)["in_scope"], t
    dom = [{"scope_id": "1", "kind": "include", "target_type": "domain", "value": "example.com"}, {"scope_id": "2", "kind": "exclude", "target_type": "domain", "value": "pay.example.com"}]
    assert not evaluate_scope(dom, "https://pay.example.com./x")["in_scope"]
    assert not evaluate_scope(dom, "http://[broken")["in_scope"]


# ---------------------------------------------------------------- evidence
async def test_link_is_a_custody_event_and_needs_read_access(svc, db, clock):
    cid = (await make_active(svc, clock))["campaign_id"]
    aid = (await svc.store_artifact("w1", OP, "e", "log", b"x", campaign_id=cid))["artifact_id"]
    await put_asset(db, "w1", "a1", "server", "web1", "web1")
    await put_finding(db, "w1", "f1", "a1", "finding", "CWE-79")
    await refused(svc.link_artifact("w1", OUT, aid, "finding", "f1"), 403)
    for _ in range(2):                                                            # repeating a link records nothing new
        await svc.link_artifact("w1", OP, aid, "finding", "f1", "corr-link-0001")
    ev = [e for e in (await svc.custody_trail("w1", aid))["events"] if e["action"] == "linked"]
    assert len(ev) == 1 and ev[0]["correlation_id"] == "corr-link-0001" and ev[0]["detail"]["entity_id"] == "f1"
    assert (await svc.custody_trail("w1"))["integrity"]["ok"]


async def test_admin_cannot_release_their_own_legal_hold_and_new_versions_are_held_at_once(svc):
    fake = RetentionFake()
    svc._store = S3Store(fake, "bkt", "COMPLIANCE")
    aid = (await svc.store_artifact("w1", ADMIN, "e", "log", b"v1"))["artifact_id"]
    hold = await svc.place_hold("w1", ADMIN, "case", artifact_id=aid)
    await svc.store_artifact("w1", ADMIN, "e", "log", b"v2", artifact_id=aid)
    assert len(fake.holds) == 2 and set(fake.holds.values()) == {"ON"}
    await refused(svc.release_hold("w1", ADMIN, hold["hold_id"]), 403)
    await svc.release_hold("w1", ADMIN2, hold["hold_id"])
    assert set(fake.holds.values()) == {"OFF"}


async def test_export_custody_is_not_cut_by_the_viewer_limit(svc):
    aid = (await svc.store_artifact("w1", ADMIN, "e", "log", b"x"))["artifact_id"]
    assert len((await svc.custody_trail("w1", limit=1))["events"]) == 1
    assert len((await svc.custody_trail("w1", limit=1, artifact_ids={aid}))["events"]) == 4


async def test_shared_service_signs_a_manifest_at_ingestion(db, tmp_path, monkeypatch):
    monkeypatch.setenv("EVIDENCE_STORE", "local")
    monkeypatch.setenv("EVIDENCE_STORE_DIR", str(tmp_path / "shared-blobs"))
    monkeypatch.setenv("EVIDENCE_SIGNING_KEY_FILE", str(tmp_path / "shared.pem"))
    s = service_for(db)                                                           # what the campaigns router uses; no evidence-intelligence call has been made
    aid = (await s.store_artifact("w1", ADMIN, "e", "log", b"x"))["artifact_id"]
    m = await db.fetchone("SELECT at_ingestion FROM ei_manifests WHERE artifact_id=?", (aid,))
    assert m and m["at_ingestion"] == 1


# ---------------------------------------------------------------- identity / agents
async def test_idp_granted_role_is_withdrawn_and_manual_membership_is_never_taken_over(svc, db):
    await db.execute("INSERT INTO users (user_id,username,password_hash,role,active,metadata,created_at,updated_at) VALUES ('o2','o2','x','viewer',1,'{\"auth_provider\": \"oidc\"}',1.0,1.0)")
    await db.execute("INSERT INTO workspace_members (workspace_id,user_id,role,joined_at) VALUES ('w1','o2','analyst',1.0)")       # added by hand
    await svc.set_group_map(ADMIN, "ops", "operator", "w1", "analyst")

    async def login(groups):
        claims = {"sub": "S", "groups": groups}
        await svc.apply_oidc_login(await db.fetchone("SELECT * FROM users WHERE user_id='o2'"), await svc.evaluate_oidc_login(claims), claims)
        return (await db.fetchone("SELECT role FROM users WHERE user_id='o2'"))["role"]

    assert await login(["ops"]) == "operator"
    assert await login([]) == "viewer"
    assert await db.fetchone("SELECT 1 AS x FROM workspace_members WHERE workspace_id='w1' AND user_id='o2'")
    await db.execute("UPDATE users SET role='auditor' WHERE user_id='o2'")        # a role no mapping granted is left alone
    assert await login([]) == "auditor"


async def test_heartbeat_digest_matches_the_shipped_agent(svc):
    import importlib.util
    import os
    path = os.path.join(os.getcwd(), "agent", "anaveshak_agent", "protocol.py")
    if not os.path.exists(path):
        pytest.skip("agent/ sources are not available here")
    spec = importlib.util.spec_from_file_location("agent_protocol", path)
    proto = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(proto)
    rep = {"version": "1.0", "cpu": 1.5, "name": "é", "nested": {"b": 1, "a": [1, 2]}}
    assert proto.heartbeat_message("a", 12.5, rep) == heartbeat_message("a", 12.5, report_digest(rep))
    created = await svc.create_agent("w1", ADMIN, "agent-x")
    key = ec.generate_private_key(ec.SECP256R1())
    csr = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "x")])).sign(key, hashes.SHA256())
    await svc.enroll(created["enrollment_token"], csr.public_bytes(serialization.Encoding.PEM).decode(), "h", "linux", "1", None)
    ts = svc._now()
    sig = base64.b64encode(key.sign(proto.heartbeat_message(created["agent_id"], ts, rep), ec.ECDSA(hashes.SHA256()))).decode()
    assert (await svc.heartbeat(created["agent_id"], ts, rep, sig, None))["ok"]
