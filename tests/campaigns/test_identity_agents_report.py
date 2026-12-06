import base64
import datetime as dt
import json

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from siorf.campaigns import agents as ag
from siorf.campaigns.identity import evaluate_login, is_revoked
from siorf.campaigns.reporting import render_pdf
from siorf.intelligence.errors import IntelligenceError
from tests.campaigns.conftest import ADMIN, LEAD, OP, make_active
from tests.reasoning.conftest import put_asset, put_finding

pytestmark = pytest.mark.asyncio

POLICY = {"require_mfa": True, "mfa_amr": ["mfa", "otp", "hwk"], "mfa_acr": ["urn:mfa"], "groups_claim": "groups", "allow_admin_mapping": False}
MAPS = [{"idp_group": "sec-ops", "platform_role": "operator", "workspace_id": "w1", "workspace_role": "analyst"}, {"idp_group": "sec-audit", "platform_role": "auditor", "workspace_id": None, "workspace_role": None},
        {"idp_group": "idp-admins", "platform_role": "admin", "workspace_id": None, "workspace_role": None}]


# ---------------------------------------------------------------- identity
def test_mfa_enforcement_and_group_mapping():
    d = evaluate_login({"sub": "u", "groups": ["sec-ops"], "amr": ["pwd"]}, POLICY, MAPS)
    assert not d["allowed"] and "MFA" in d["reason"]
    d = evaluate_login({"sub": "u", "groups": ["sec-ops", "sec-audit"], "amr": ["pwd", "otp"]}, POLICY, MAPS)
    assert d["allowed"] and d["platform_role"] == "operator" and d["memberships"] == [{"workspace_id": "w1", "role": "analyst", "via_group": "sec-ops"}]
    assert evaluate_login({"groups": "sec-audit", "acr": "urn:mfa"}, POLICY, MAPS)["platform_role"] == "auditor"      # space separated claim + acr path
    d = evaluate_login({"groups": ["idp-admins"], "amr": ["mfa"]}, POLICY, MAPS)
    assert d["platform_role"] is None and d["ignored_admin_mapping"]                                                # admin never granted unless explicitly enabled
    assert evaluate_login({"groups": ["idp-admins"], "amr": ["mfa"]}, {**POLICY, "allow_admin_mapping": True}, MAPS)["platform_role"] == "admin"
    assert evaluate_login({"groups": ["unknown"]}, {**POLICY, "require_mfa": False}, MAPS)["platform_role"] is None  # unmapped groups grant nothing
    assert evaluate_login({"groups": ["sec-ops"], "amr": ["pwd"]}, {**POLICY, "require_mfa": False}, MAPS)["allowed"]


async def test_policy_and_mapping_admin_guards(svc):
    assert (await svc.get_policy())["require_mfa"] is False
    with pytest.raises(IntelligenceError):
        await svc.set_policy(ADMIN, True, [], [], "groups", False)
    p = await svc.set_policy(ADMIN, True, ["mfa"], [], "roles", False)
    assert p["require_mfa"] and p["groups_claim"] == "roles"
    with pytest.raises(IntelligenceError, match="allow_admin_mapping"):
        await svc.set_group_map(ADMIN, "g", "admin", None, None)
    await svc.set_group_map(ADMIN, "g", "operator", "w1", "analyst")
    with pytest.raises(IntelligenceError):
        await svc.set_group_map(ADMIN, "g2", "root", None, None)
    assert [m["idp_group"] for m in await svc.list_group_maps()] == ["g"]
    d = await svc.evaluate_oidc_login({"sub": "s", "roles": ["g"], "amr": ["mfa"]})
    assert d["allowed"] and d["platform_role"] == "operator"
    assert not (await svc.evaluate_oidc_login({"sub": "s", "roles": ["g"]}))["allowed"]


async def test_apply_login_attribution_roles_and_local_account_protection(svc, db):
    await db.execute("INSERT INTO users (user_id,username,password_hash,role,active,metadata,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?)",
                     ("oidc_1", "ida", "x", "viewer", 1, json.dumps({"auth_provider": "oidc", "oidc_sub": "S1"}), 1.0, 1.0))
    await svc.set_group_map(ADMIN, "sec-ops", "operator", "w1", "analyst")
    claims = {"sub": "S1", "groups": ["sec-ops"], "amr": ["otp"]}
    user = await db.fetchone("SELECT * FROM users WHERE user_id='oidc_1'")
    out = await svc.apply_oidc_login(user, await svc.evaluate_oidc_login(claims), claims)
    assert out["role_applied"] == "operator" and out["workspaces_granted"] == ["w1"]
    u = await db.fetchone("SELECT * FROM users WHERE user_id='oidc_1'")
    assert u["role"] == "operator" and json.loads(u["metadata"])["idp_groups"] == ["sec-ops"]
    assert await db.fetchone("SELECT 1 AS x FROM workspace_members WHERE workspace_id='w1' AND user_id='oidc_1'")
    # operator attribution flows into governance events
    camp = await svc.create_campaign("w1", type(LEAD)("oidc_1", False, frozenset(), "ida"), "attr", ["o"], None, None, svc.clock() + 99)
    ev = (await svc.audit_trail("w1", camp["campaign_id"]))["events"][0]["payload"]["_actor"]
    assert ev["auth_provider"] == "oidc" and ev["idp_sub"] == "S1" and ev["username"] == "ida"
    # group removed at IdP -> workspace access removed
    claims2 = {"sub": "S1", "groups": [], "amr": ["otp"]}
    await svc.apply_oidc_login(await db.fetchone("SELECT * FROM users WHERE user_id='oidc_1'"), await svc.evaluate_oidc_login(claims2), claims2)
    assert not await db.fetchone("SELECT 1 AS x FROM workspace_members WHERE workspace_id='w1' AND user_id='oidc_1'")
    # a LOCAL password account that merely shares a username keeps its role
    local = await db.fetchone("SELECT * FROM users WHERE user_id='op'")
    o = await svc.apply_oidc_login(local, await svc.evaluate_oidc_login({"sub": "evil", "groups": ["sec-ops"]}), {"sub": "evil"})
    assert o["role_applied"] is None and (await db.fetchone("SELECT role FROM users WHERE user_id='op'"))["role"] == "operator"


async def test_session_revocation(svc, db):
    await db.execute("INSERT INTO refresh_tokens VALUES ('r1','op',9999999999,1)")
    await db.execute("INSERT INTO refresh_tokens VALUES ('r2','op',9999999999,1)")
    await db.execute("INSERT INTO refresh_tokens VALUES ('r3','lead',9999999999,1)")
    await db.execute("INSERT INTO user_sessions VALUES ('s1','op','1.1.1.1','ua',1,1,9999999999)")
    assert not await is_revoked(db, "op", 100.0)
    out = await svc.revoke_user_sessions(ADMIN, "op", "laptop stolen")
    assert out["refresh_tokens_deleted"] == 2
    assert not await db.fetchone("SELECT 1 AS x FROM refresh_tokens WHERE user_id='op'") and not await db.fetchone("SELECT 1 AS x FROM user_sessions WHERE user_id='op'")
    assert await db.fetchone("SELECT 1 AS x FROM refresh_tokens WHERE user_id='lead'")                  # other users untouched
    assert await is_revoked(db, "op", out["revoked_at"] - 5) and await is_revoked(db, "op", None)
    assert not await is_revoked(db, "op", out["revoked_at"] + 5)                                         # a fresh login afterwards works
    assert not await is_revoked(db, "lead", 1.0)
    with pytest.raises(IntelligenceError):
        await svc.revoke_user_sessions(ADMIN, "ghost", "x")
    assert any(a[1] == "identity.sessions_revoked" for a in svc._audit.entries)


async def test_is_revoked_fails_closed_on_database_errors():
    class Broken:
        async def fetchone(self, *a):
            raise RuntimeError("connection lost")

    with pytest.raises(RuntimeError):
        await is_revoked(Broken(), "u", 1.0)

    class NoTable:
        async def fetchone(self, *a):
            raise RuntimeError("no such table: cg_user_revocations")

    assert not await is_revoked(NoTable(), "u", 1.0)


def test_capabilities_are_honest_about_saml(monkeypatch):
    from siorf.api.auth import saml
    from siorf.campaigns.service import CampaignService
    monkeypatch.delenv("SIORF_SAML_ENABLED", raising=False)
    c = CampaignService.capabilities()
    assert c["saml"]["configured"] is False and c["saml"]["single_logout"] is False and c["oidc"]["supported"]
    assert "untested" in c["saml"]["tested_with"]

    def missing():
        raise saml.SamlError("no library")

    monkeypatch.setattr(saml, "_library", missing)
    c = CampaignService.capabilities()
    assert c["saml"]["supported"] is False and "not installed" in c["saml"]["note"]


# ---------------------------------------------------------------- agents
def make_agent_key():
    key = ec.generate_private_key(ec.SECP256R1())
    csr = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "attacker-chosen")])).sign(key, hashes.SHA256())
    return key, csr.public_bytes(serialization.Encoding.PEM).decode()


def sign_hb(key, agent_id, ts, report):
    digest = __import__("hashlib").sha256(json.dumps(report, sort_keys=True, default=str).encode()).hexdigest()
    return base64.b64encode(key.sign(ag.heartbeat_message(agent_id, ts, digest), ec.ECDSA(hashes.SHA256()))).decode()


async def test_agent_enrollment_heartbeat_inventory_and_revocation(svc, clock):
    created = await svc.create_agent("w1", ADMIN, "edge-1")
    aid, tok = created["agent_id"], created["enrollment_token"]
    assert (await svc.list_agents("w1"))[0]["health"]["state"] == "awaiting_enrollment"
    row = await svc.db.fetchone("SELECT token_hash FROM cg_agent_tokens WHERE agent_id=?", (aid,))
    assert tok not in row["token_hash"] and len(row["token_hash"]) == 64                                  # only a hash is stored
    key, csr = make_agent_key()
    enr = await svc.enroll(tok, csr, "host1", "linux", "1.0", "10.0.0.8")
    cert = x509.load_pem_x509_certificate(enr["certificate_pem"].encode())
    assert cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)[0].value == aid            # subject set by the server, not the CSR
    with pytest.raises(IntelligenceError) as e:
        await svc.enroll(tok, csr, "host1", "linux", "1.0", None)                                         # one-time
    assert e.value.status_code == 401
    ts = clock()
    rep = {"version": "1.0", "cpu": 3}
    assert (await svc.heartbeat(aid, ts, rep, sign_hb(key, aid, ts, rep), "10.0.0.8"))["ok"]
    a = (await svc.list_agents("w1"))[0]
    assert a["health"]["state"] == "online" and a["status"] == "enrolled" and a["certificate"]["serial"] == enr["serial"]
    other_key = make_agent_key()[0]
    cases = [("replay", ts, rep, key), ("wrong key", ts + 1, rep, other_key), ("stale", ts - 4000, rep, key), ("tampered report", ts + 2, {"version": "1.0", "cpu": 99}, key)]
    for name, t, sent, signer in cases:
        with pytest.raises(IntelligenceError) as e:
            await svc.heartbeat(aid, t, sent, sign_hb(signer, aid, t, rep), None)       # the signature always covers the ORIGINAL report
        assert e.value.status_code == 401, name
    clock.advance(300)
    assert (await svc.list_agents("w1"))[0]["health"]["state"] == "stale"
    clock.advance(1000)
    assert (await svc.list_agents("w1"))[0]["health"]["state"] == "offline"
    detail = await svc.get_agent("w1", aid)
    assert detail["sessions"][0]["remote_addr"] == "10.0.0.8" and {e["action"] for e in detail["events"]} >= {"registered", "enrolled", "session_started"}
    await svc.revoke_agent("w1", ADMIN, aid, "decommissioned")
    ts2 = clock()
    with pytest.raises(IntelligenceError):
        await svc.heartbeat(aid, ts2, rep, sign_hb(key, aid, ts2, rep), None)
    assert (await svc.revocation_list("w1"))[0]["serial"] == enr["serial"]
    assert (await svc.get_agent("w1", aid))["sessions"][0]["end_reason"] == "revoked"
    with pytest.raises(IntelligenceError):
        await svc.issue_renewal_token("w1", ADMIN, aid)


async def test_certificate_renewal_supersedes_and_individual_revocation(svc, clock):
    c = await svc.create_agent("w1", ADMIN, "edge-2")
    k1, csr1 = make_agent_key()
    e1 = await svc.enroll(c["enrollment_token"], csr1, None, None, None, None)
    t2 = await svc.issue_renewal_token("w1", ADMIN, c["agent_id"])
    k2, csr2 = make_agent_key()
    e2 = await svc.enroll(t2["enrollment_token"], csr2, None, None, None, None)
    certs = {x["serial"]: x["status"] for x in (await svc.get_agent("w1", c["agent_id"]))["certificates"]}
    assert certs[e1["serial"]] == "superseded" and certs[e2["serial"]] == "active"
    ts = clock()
    with pytest.raises(IntelligenceError):                                                                 # old key no longer accepted
        await svc.heartbeat(c["agent_id"], ts, {}, sign_hb(k1, c["agent_id"], ts, {}), None)
    assert (await svc.heartbeat(c["agent_id"], ts, {}, sign_hb(k2, c["agent_id"], ts, {}), None))["ok"]
    await svc.revoke_certificate("w1", ADMIN, e2["serial"], "key compromise")
    ts = clock()
    with pytest.raises(IntelligenceError):
        await svc.heartbeat(c["agent_id"], ts, {}, sign_hb(k2, c["agent_id"], ts, {}), None)


async def test_agent_enrollment_rejects_bad_input_and_expired_tokens(svc, clock):
    c = await svc.create_agent("w1", ADMIN, "edge-3", ttl_seconds=60)
    with pytest.raises(IntelligenceError, match="CSR"):
        await svc.enroll(c["enrollment_token"], "not a csr", None, None, None, None)
    k, csr = make_agent_key()
    clock.advance(120)
    with pytest.raises(IntelligenceError) as e:
        await svc.enroll(c["enrollment_token"], csr, None, None, None, None)
    assert e.value.status_code == 401
    with pytest.raises(IntelligenceError):
        await svc.create_agent("w1", ADMIN, "edge-3")                                                      # duplicate name
    with pytest.raises(IntelligenceError):
        await svc.create_agent("w1", ADMIN, "x", ttl_seconds=10 ** 7)


async def test_agent_tenant_isolation_and_no_tasking_surface(svc):
    c = await svc.create_agent("w1", ADMIN, "edge-4")
    for coro in (svc.get_agent("w2", c["agent_id"]), svc.revoke_agent("w2", ADMIN, c["agent_id"], "x"), svc.issue_renewal_token("w2", ADMIN, c["agent_id"])):
        with pytest.raises(IntelligenceError) as e:
            await coro
        assert e.value.status_code == 404
    assert await svc.list_agents("w2") == []
    from siorf.campaigns.agents import AgentMixin
    public = [n for n in dir(AgentMixin) if not n.startswith("_")]
    assert not [n for n in public if any(w in n for w in ("task", "exec", "command", "run", "shell", "dispatch", "persist", "schedule"))], public
    tables = [r["name"] for r in await svc.db.fetchall("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'cg_agent%'")]
    assert sorted(t for t in tables if t != "cg_agents") == ["cg_agent_certs", "cg_agent_events", "cg_agent_sessions", "cg_agent_tokens"]   # no task/command queue table exists


# ---------------------------------------------------------------- executive report
async def test_executive_report_uses_only_real_linked_data(svc, db, clock, monkeypatch):
    await put_asset(db, "w1", "a1", "server", "web1", "web1", crit="critical")
    await put_asset(db, "w1", "a2", "server", "cache1", "cache1")
    await put_finding(db, "w1", "f1", "a1", "RCE in app", 94, verification="confirmed")
    await put_finding(db, "w1", "f2", "a2", "Weak TLS", 326, verification="unverified", sev="medium")
    await put_finding(db, "w1", "f3", "a1", "Not in campaign", 79, verification="confirmed")
    c = await make_active(svc, clock)
    cid = c["campaign_id"]
    await svc.link_finding("w1", OP, cid, "f1")
    await svc.link_finding("w1", OP, cid, "f2")
    ev = await svc.store_artifact("w1", OP, "rce-proof", "http_capture", b"HTTP/1.1 200 uid=0", "text/plain", campaign_id=cid, finding_ids=["f1"])
    await svc.check_scope("w1", OP, cid, "https://evil.com")
    rep = await svc.executive_report("w1", cid, LEAD)
    assert [f["finding_id"] for f in rep["validated_findings"]] == ["f1"] and [f["finding_id"] for f in rep["other_linked_findings"]] == ["f2"]
    assert rep["validated_findings"][0]["evidence"][0]["sha256"] == ev["versions"][0]["sha256"] and rep["validated_findings"][0]["evidence"][0]["integrity_verified_now"]
    assert rep["risk_distribution"]["validated_by_severity"]["high"] == 1 and rep["risk_distribution"]["linked_total"] == 2
    assert rep["business_impact"]["affected_critical_or_high_assets"] == ["web1"]
    assert rep["campaign"]["objectives"] == ["find exposed admin panels"] and {s["value"] for s in rep["scope"]["items"]} == {"example.com", "pay.example.com"}
    assert rep["scope"]["rules_of_engagement"]["status"] == "approved"
    kinds = {o["kind"] for o in rep["outstanding_risks"]}
    assert {"open_validated_finding", "unvalidated_finding"} <= kinds
    h = rep["approval_and_execution_history"]
    assert h["approvals"][0]["kind"] == "activation" and h["approvals"][0]["status"] == "approved" and h["event_chain_integrity"]["ok"]
    assert h["scope_checks"] == {"in_scope": 0, "out_of_scope": 1}
    assert rep["attack_path_analysis"]["available"] is False                                               # no analysis exists -> stated, not invented
    assert rep["remediation_recommendations"]["prioritised_open_validated_findings"][0]["finding_id"] == "f1"
    assert rep["approval_and_execution_history"]["events_total"] + 1 == (await svc.executive_report("w1", cid, LEAD))["approval_and_execution_history"]["events_total"]   # generating a report is itself logged
    await svc.complete("w1", LEAD, cid)                                                                       # terminal campaign: no event is appended, so the report is reproducible
    r1, r2 = await svc.executive_report("w1", cid, LEAD), await svc.executive_report("w1", cid, LEAD)
    assert r1["digest_sha256"] == r2["digest_sha256"] and r1["digest_sha256"] != rep["digest_sha256"]
    from reportlab import rl_config
    monkeypatch.setattr(rl_config, "pageCompression", 0)                                                      # uncompressed streams so the text can be asserted without a PDF parser
    pdf = render_pdf(r1)
    text = pdf.decode("latin-1")
    assert pdf[:5] == b"%PDF-" and len(pdf) > 2000
    for needle in ("Campaign Executive Report", "Validated findings", "RCE in app", "rce-proof", "Outstanding risks", "Weak TLS", "no remediation guidance", "Limitations"):
        assert needle in text or needle.replace(" ", "") in text, needle
    assert "Not in campaign" not in text                                                                      # a finding that was never linked to the campaign must not appear


async def test_report_flags_failed_evidence_integrity(svc, db, clock):
    import os, stat
    await put_asset(db, "w1", "a1", "server", "web1", "web1")
    await put_finding(db, "w1", "f1", "a1", "RCE", 94, verification="confirmed")
    cid = (await make_active(svc, clock))["campaign_id"]
    await svc.link_finding("w1", OP, cid, "f1")
    ev = await svc.store_artifact("w1", OP, "p", "log", b"proof", campaign_id=cid, finding_ids=["f1"])
    from siorf.campaigns.store import scope_tag
    p = svc.store._path(f"{scope_tag('w1')}:{ev['versions'][0]['sha256']}")
    os.chmod(p, stat.S_IWUSR | stat.S_IRUSR)
    open(p, "wb").write(b"forged")
    rep = await svc.executive_report("w1", cid, LEAD)
    assert any(o["kind"] == "evidence_integrity" for o in rep["outstanding_risks"])
    assert rep["validated_findings"][0]["evidence"][0]["integrity_verified_now"] is False
