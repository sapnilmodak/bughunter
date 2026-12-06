"""End-to-end acceptance (spec section 39) over the HTTP API against REAL systems: the official ATT&CK bundle, PostgreSQL, and an OpenSearch cluster with TLS and authentication. The connector uses a
read-only OpenSearch user. Skipped unless E2E_OPENSEARCH_URL, E2E_OPENSEARCH_CA, INTELLIGENCE_TEST_PG_URL and ATTACK_TEST_DIR are set.

What is synthetic: the events themselves. The test indexes them into OpenSearch the way a log shipper would, standing in for the activity of the analyst's manual validation step. Authentication to
ANAVESHAK is a header-driven fake; permissions, membership and campaign governance are real."""
import asyncio
import base64
import json
import os
import ssl
import time
import urllib.error
import urllib.request
import uuid

import pytest

OS_URL, CA, PG, ATTACK = (os.getenv(k) for k in ("E2E_OPENSEARCH_URL", "E2E_OPENSEARCH_CA", "INTELLIGENCE_TEST_PG_URL", "ATTACK_TEST_DIR"))
if not (OS_URL and CA and PG and ATTACK):
    pytest.skip("set E2E_OPENSEARCH_URL, E2E_OPENSEARCH_CA, INTELLIGENCE_TEST_PG_URL and ATTACK_TEST_DIR", allow_module_level=True)

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI, Header, HTTPException
from fastapi.testclient import TestClient

from siorf.api.auth import dependencies as auth_deps
from siorf.api.auth.rbac import ROLE_PERMISSIONS, Role
from siorf.api.dependencies import get_database
from siorf.api.routers import attack_reference as ar
from siorf.api.routers import campaigns as cr
from siorf.api.routers import purple_ops as po
from siorf.campaigns.agents import AgentCA
from siorf.campaigns.service import CampaignService
from siorf.campaigns.store import LocalStore, Signer
from siorf.purpleops.attack.service import AttackIntelligenceService
from siorf.purpleops.attack.source import DirectorySource
from siorf.purpleops.mapping import MappingService
from siorf.purpleops.threats import ThreatProfileService
from siorf.storage.postgres import PostgreSQLDatabase

RUN = uuid.uuid4().hex[:8]
WS = f"e2e-{RUN}"
INDEX = f"e2e-logs-{RUN}"
READER, READER_PW = f"anv_reader_{RUN}", "Reader-Pw-9x!" + RUN
HDR = lambda role, user: {"X-Test-Role": role, "X-Test-User": user}            # noqa: E731
ADMIN, LEAD, ANALYST, APPROVER = HDR("admin", f"adm{RUN}"), HDR("admin", f"lead{RUN}"), HDR("operator", f"op{RUN}"), HDR("operator", f"appr{RUN}")
Q = {"workspace_id": WS}
P, C, A = "/api/v1/purple-team", "/api/v1/campaigns", "/api/v1/attack-intelligence"
SIGMA = f"""title: E2E failed service logon {RUN}
logsource:
  category: authentication
detection:
  sel:
    event.outcome: failure
    user.name|startswith: svc_
  condition: sel
tags:
  - attack.t1110
"""


def os_call(method, path, body=None):
    ctx = ssl.create_default_context(cafile=CA)
    req = urllib.request.Request(OS_URL + path, method=method, data=None if body is None else json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json", "Authorization": "Basic " + base64.b64encode(f"admin:{os.getenv('E2E_OPENSEARCH_PASSWORD', 'admin')}".encode()).decode()})
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=30) as r:
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"null")


def iso(t):
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + f".{int((t % 1) * 1000):03d}Z"


def ship(doc):
    status, out = os_call("POST", f"/{INDEX}/_doc?refresh=true", doc)
    assert status == 201, out


def auth_event(user, **extra):
    return {"@timestamp": iso(time.time()), "event": {"category": ["authentication"], "outcome": "failure", "id": str(uuid.uuid4())}, "host": {"name": "web01"}, "user": {"name": user}, **extra}


@pytest.fixture(scope="module")
def cluster():
    props = {"@timestamp": {"type": "date"}, "event": {"properties": {"category": {"type": "keyword"}, "outcome": {"type": "keyword"}, "id": {"type": "keyword"}, "kind": {"type": "keyword"}}},
             "host": {"properties": {"name": {"type": "keyword"}}}, "user": {"properties": {"name": {"type": "keyword"}}}, "rule": {"properties": {"id": {"type": "keyword"}}}}
    assert os_call("PUT", f"/{INDEX}", {"mappings": {"properties": props}})[0] == 200
    perms = {"index_permissions": [{"index_patterns": [INDEX], "allowed_actions": ["read", "indices:admin/mappings/get", "indices:admin/validate/query", "indices:data/read/field_caps*"]}], "cluster_permissions": ["cluster:monitor/main"]}
    for path, body in ((f"roles/{READER}", perms), (f"internalusers/{READER}", {"password": READER_PW}), (f"rolesmapping/{READER}", {"users": [READER]})):
        status, out = os_call("PUT", f"/_plugins/_security/api/{path}", body)
        assert status in (200, 201), out
    yield
    os_call("DELETE", f"/{INDEX}")
    for path in (f"rolesmapping/{READER}", f"internalusers/{READER}", f"roles/{READER}"):
        os_call("DELETE", f"/_plugins/_security/api/{path}")


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("e2e")
    holder = {}

    async def fake_user(x_test_role: str = Header(None), x_test_user: str = Header(None)):
        if not x_test_role:
            raise HTTPException(401, "Not authenticated")
        return {"user_id": x_test_user, "username": x_test_user, "role": x_test_role, "permissions": [p.value for p in ROLE_PERMISSIONS[Role(x_test_role)]]}

    async def fake_db():
        if "db" not in holder:
            d = PostgreSQLDatabase(PG, min_pool_size=2, max_pool_size=10)
            await d.connect()
            await d.execute("INSERT INTO workspaces (workspace_id, name, description, created_by, created_at) VALUES (?,?,?,?,?) ON CONFLICT DO NOTHING", (WS, WS, "", "e2e", time.time()))
            for h in (ADMIN, LEAD, ANALYST, APPROVER):
                u, r = h["X-Test-User"], h["X-Test-Role"]
                await d.execute("INSERT INTO users (user_id, username, password_hash, role, active, metadata, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING", (u, u, "x", r, 1, "{}", 1.0, 1.0))
                await d.execute("INSERT INTO workspace_members (workspace_id, user_id, role, joined_at) VALUES (?,?,?,?) ON CONFLICT DO NOTHING", (WS, u, "analyst", 1.0))
            from siorf.reasoning.service import ReasoningService
            await ReasoningService(d).ensure_schema()
            cg = CampaignService(d, store=LocalStore(str(tmp / "blobs")), signer=Signer(Ed25519PrivateKey.generate()), ca=AgentCA.load(str(tmp / "ca")))
            await cg.ensure_schema()
            cr._services[id(d)] = cg
            attack = AttackIntelligenceService(d, source=DirectorySource(ATTACK))
            ar._cache[id(d)] = (attack, MappingService(d, attack), ThreatProfileService(d, attack))
            po._cache[id(d)] = po.PurplePlatform(d, campaigns=cg, attack=attack)
            holder["db"] = d
        return holder["db"]

    cr._hits.clear()
    app = FastAPI()
    for router in (ar.router, ar.tenant, cr.router, po.router, po.ingest):
        app.include_router(router)
    app.dependency_overrides[auth_deps.get_current_user_dependency] = fake_user
    app.dependency_overrides[get_database] = fake_db
    with TestClient(app) as c:
        c.portal.call(fake_db)
        yield c


def test_acceptance_workflow(cluster, client, monkeypatch):
    monkeypatch.setenv("CREDENTIAL_ENCRYPTION_KEY", "t0FyR0xq3l1xJ9n8c0m5m2k8w3c1n7y4Q2b6s8d0f1A=")
    monkeypatch.delenv("OUTBOUND_ALLOWED_PRIVATE_NETWORKS", raising=False)

    def ok(r, code=200):
        assert r.status_code == code, f"{r.request.method} {r.request.url.path}: {r.status_code} {r.text[:600]}"
        return r.json()

    def post(path, body=None, h=ANALYST, code=200, params=Q):  # code: the exact expected status
        return ok(client.post(path, json=body or {}, headers=h, params=params), code)

    def fetch(path, h=ANALYST, **params):
        return ok(client.get(path, headers=h, params={**Q, **params}))

    # 1 official ATT&CK
    synced = ok(client.post(f"{A}/sync", json={"domain": "enterprise-attack", "version": "20.1"}, headers=ADMIN))
    assert synced["outcome"] in ("imported", "unchanged", "reactivated")
    # 2 control
    control = post(f"{P}/controls", {"name": "opensearch", "category": "siem", "vendor": "OpenSearch Project", "product": "OpenSearch"}, code=201)["control_id"]
    # 3 connector: private address refused until allowed; real TLS and credentials; read-only user
    body = {"name": "os", "kind": "opensearch", "control_id": control, "record_format": "ecs", "config": {"base_url": OS_URL, "index": INDEX, "ca_pem": open(CA).read()},
            "secrets": {"username": READER, "password": READER_PW}}
    conn = post(f"{P}/connectors", body, h=ADMIN, code=201)
    cid_c = conn["connector_id"]
    assert READER_PW not in json.dumps(conn) and conn["secrets_set"] == ["password", "username"] and conn["health_status"] == "unknown"
    assert client.post(f"{P}/connectors", json=body, headers=ANALYST, params=Q).status_code == 403
    blocked = client.post(f"{P}/connectors/{cid_c}/test", headers=ANALYST, params=Q)
    assert blocked.status_code == 422 and "not allowed" in blocked.text
    monkeypatch.setenv("OUTBOUND_ALLOWED_PRIVATE_NETWORKS", "172.16.0.0/12,10.0.0.0/8,192.168.0.0/16")
    bad = post(f"{P}/connectors", {**body, "name": "bad", "control_id": None, "secrets": {"username": READER, "password": "wrong"}}, h=ADMIN, code=201)
    r = client.post(f"{P}/connectors/{bad['connector_id']}/test", headers=ANALYST, params=Q)
    assert r.status_code == 502 and "401" in r.text and "wrong" not in r.text
    nocafile = post(f"{P}/connectors", {**body, "name": "noca", "control_id": None, "config": {"base_url": OS_URL, "index": INDEX}}, h=ADMIN, code=201)
    assert client.post(f"{P}/connectors/{nocafile['connector_id']}/test", headers=ANALYST, params=Q).status_code == 502, "an untrusted certificate is refused"
    tested = post(f"{P}/connectors/{cid_c}/test")
    assert tested["health"] == "healthy" and tested["version"] == "2.11.1", tested
    f = post(f"{P}/connectors/{cid_c}/fields", {"fields": ["user.name", "nope"]})
    assert "user.name" in f["available"] and f["missing"] == ["nope"]
    # 4-7 rule: import, validate, conversion proven against the real cluster, positive/negative tests, approval by another person
    rule = post(f"{P}/rules", {"name": f"svc logon {RUN}", "format": "sigma", "content": SIGMA}, code=201)["rule_id"]
    val = post(f"{P}/rules/{rule}/validate")
    assert val["valid"] and val["conversion"]["supported"], val
    query = val["conversion"]["queries"][0]
    assert post(f"{P}/connectors/{cid_c}/validate-query", {"query": query})["valid"]
    assert post(f"{P}/connectors/{cid_c}/validate-query", {"query": "user.name:(unclosed"})["valid"] is False
    pos = [{"event": {"outcome": "failure"}, "user": {"name": "svc_backup"}}]
    neg = [{"event": {"outcome": "success"}, "user": {"name": "svc_backup"}}, {"event": {"outcome": "failure"}, "user": {"name": "alice"}}]
    post(f"{P}/rules/{rule}/cases", {"name": "p", "expect": "match", "kind": "events", "data": pos}, code=201)
    post(f"{P}/rules/{rule}/cases", {"name": "n", "expect": "no_match", "kind": "events", "data": neg}, code=201)
    assert client.post(f"{P}/rules/{rule}/review", json={"decision": "approve"}, headers=ANALYST, params=Q).status_code == 403
    assert post(f"{P}/rules/{rule}/review", {"decision": "approve"}, h=APPROVER)["lifecycle"] == "approved"
    assert post(f"{P}/rules/{rule}/test")["lifecycle"] == "tested"
    # the same sample set evaluated by the real cluster agrees with the local evaluator
    control_index = f"e2e-cases-{RUN}"
    os_call("PUT", f"/{control_index}", {"mappings": {"properties": {"event": {"properties": {"outcome": {"type": "keyword"}}}, "user": {"properties": {"name": {"type": "keyword"}}}}}})
    try:
        for n, d in enumerate(pos + neg):
            os_call("PUT", f"/{control_index}/_doc/{n}?refresh=true", d)
        _, found = os_call("POST", f"/{control_index}/_search", {"query": {"query_string": {"query": query}}})
        assert sorted(h["_id"] for h in found["hits"]["hits"]) == ["0"], (query, found)
    finally:
        os_call("DELETE", f"/{control_index}")
    deployed = post(f"{P}/rules/{rule}/approve-deployment", {"control_id": control}, h=ADMIN)
    dep = deployed["deployments"][0]["deployment_id"]
    ext = f"alert-{RUN}"
    post(f"{P}/rules/{rule}/deployments/{dep}/attest", {"external_rule_id": ext, "note": "monitor created by the SIEM owner"})
    # 8-11 campaign, scope, approval, scenario, expected outcomes
    camp = post(C, {"name": f"E2E {RUN}", "objectives": ["validate failed logon detection"], "expires_at": time.time() + 86400}, h=LEAD, code=201)["campaign_id"]
    def governed(path, body=None, h=LEAD):
        r = client.post(f"{C}/{path}", json=body, headers=h, params=Q)
        assert r.status_code < 300, f"{path}: {r.status_code} {r.text[:400]}"
        return r.json()
    for h, role in ((ANALYST, "operator"), (APPROVER, "approver")):
        governed(f"{camp}/members", {"user_id": h["X-Test-User"], "op_role": role})
    governed(f"{camp}/scope", {"add": [{"kind": "include", "target_type": "domain", "value": "example.com"}]})
    governed(f"{camp}/roe", {"rules": {"allowed_actions": ["web_scan", "recon", "network_discovery", "scanner_module", "purple_team", "validation", "agent_diagnostics"], "forbidden_actions": ["denial_of_service"], "required_approvals": 1}})
    request = governed(f"{camp}/request-activation")
    governed(f"approvals/{request['approval_id']}/vote", {"decision": "approve"}, h=APPROVER)
    governed(f"{camp}/activate")
    assert ok(client.get(f"{C}/{camp}", headers=LEAD, params=Q))["status"] == "active"
    definition = {"attack_techniques": ["T1110"], "non_destructive": True, "timeout_s": 300, "required_control_categories": ["siem"],
                  "method": {"kind": "manual_action", "instructions": "Enter a wrong password once for the test service account on web01."},
                  "expected": {"events": [{"id": "logon", "category": "authentication", "match": {"outcome": "failure"}}], "detections": [{"id": "alert", "rule_id": rule}], "max_detection_latency_s": 120}}
    s = post(f"{P}/validation-scenarios", {"key": f"svc-{RUN}", "name": "Failed service logon", "category": "authentication_telemetry", "objective": "logged and alerted", "definition": definition}, h=LEAD, code=201)["scenario_id"]
    post(f"{P}/validation-scenarios/{s}/decision", {"decision": "approve"}, h=APPROVER)
    post(f"{P}/campaigns", {"campaign_id": camp, "campaign_type": "detection_validation", "config": {"objective": "validate", "control_ids": [control], "scenario_ids": [s]}}, h=LEAD, code=201)

    def validation_run(alert: bool, validation=None):
        v = validation or post(f"{P}/validations", {"campaign_id": camp, "scenario_id": s, "target": "example.com", "control_ids": [control], "context": {"host": "web01", "user_name": f"svc_{RUN}"}}, code=201)
        # 12-14 controlled validation: the events land in OpenSearch, the connector collects them
        post(f"{P}/validations/{v['validation_id']}/start")
        time.sleep(1.1)
        ship(auth_event(f"svc_{RUN}"))
        ship(auth_event("unrelated_user", host={"name": "other"}))
        if alert:
            hits = os_call("POST", f"/{INDEX}/_search", {"query": {"query_string": {"query": "event.outcome:failure AND user.name:svc_*"}}})[1]["hits"]["total"]["value"]
            assert hits >= 1
            ship({"@timestamp": iso(time.time()), "event": {"category": ["intrusion_detection"], "kind": "alert", "id": str(uuid.uuid4())}, "rule": {"id": ext}, "host": {"name": "web01"}, "user": {"name": f"svc_{RUN}"}})
        out = post(f"{P}/connectors/{cid_c}/sync", {"since": time.time() - 600})
        assert out["complete"] and out["rejected"] == 0, out
        again = post(f"{P}/connectors/{cid_c}/sync", {"since": time.time() - 600})
        assert again["accepted"] == 0 and again["duplicates"] == again["received"] > 0, again
        # 15-16 correlation and evidence
        return post(f"{P}/validations/{v['validation_id']}/evaluate", {"close_window": True})

    first = validation_run(alert=False)
    assert (first["telemetry_status"], first["detection_status"]) == ("OBSERVED", "NOT_DETECTED"), first["result"]
    evidence = fetch(f"{P}/validations/{first['validation_id']}/evidence", h=LEAD)
    assert evidence["artifact"] and evidence["source_events"]
    checked = client.post(f"{C}/evidence/{first['evidence_artifact_id']}/verify", headers=LEAD, params=Q)
    assert checked.status_code == 200, checked.text
    # 17-18 coverage and confirmed gap
    cov = fetch(f"{P}/coverage/techniques/T1110")
    assert cov["status"] == "VALIDATION_FAILED"
    gap = next(g for g in fetch(f"{P}/gaps")["items"] if g["category"] == "rule_mismatch")
    assert gap["status"] == "open"
    gid = gap["gap_id"]
    # 19-21 remediation, retest, verification
    post(f"{P}/gaps/{gid}/transition", {"status": "triaged"})
    post(f"{P}/gaps/{gid}/assign", {"owner": ANALYST["X-Test-User"]})
    post(f"{P}/gaps/{gid}/remediation", {"note": "enabling the monitor"})
    post(f"{P}/gaps/{gid}/remediation", {"note": "monitor enabled (CHG-7)", "ready_for_retest": True, "rule_id": rule, "change_reference": "CHG-7"})
    time.sleep(6)                                   # beyond the clock uncertainty of the first run
    retest = post(f"{P}/gaps/{gid}/retest", code=201)
    fixed = validation_run(alert=True, validation=retest)
    assert fixed["detection_status"] == "DETECTED", fixed["result"]
    assert fixed["result"]["latency"]["detection"]["seconds"] >= 0
    after = fetch(f"{P}/gaps/{gid}")
    assert after["status"] == "verified_fixed", after
    assert fetch(f"{P}/coverage/techniques/T1110")["status"] == "DETECTION_VALIDATED"
    dep = fetch(f"{P}/rules/{rule}")["deployments"][0]["deployment_id"]
    assert post(f"{P}/rules/{rule}/deployments/{dep}/verify")["verified"] is True
    # 22 report
    rep = post(f"{P}/reports", {"kind": "technical", "title": "E2E acceptance", "campaign_id": camp}, code=201)
    assert rep["data"]["attack"]["dataset_version"] == "20.1" and rep["data"]["outcomes"]["validations_completed"] == 2
    pdf = client.get(f"{P}/reports/{rep['report_id']}/export", params={**Q, "format": "pdf"}, headers=ANALYST)
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF")
    overview = fetch(f"{P}/overview")
    assert overview["completed_validations"] == 2 and overview["connector_health"].get("healthy") == 1
    # read-only: the connector's own credentials cannot write
    ctx = ssl.create_default_context(cafile=CA)
    req = urllib.request.Request(f"{OS_URL}/{INDEX}/_doc", method="POST", data=b"{}", headers={"Content-Type": "application/json", "Authorization": "Basic " + base64.b64encode(f"{READER}:{READER_PW}".encode()).decode()})
    with pytest.raises(urllib.error.HTTPError) as denied:
        urllib.request.urlopen(req, context=ctx, timeout=30)
    assert denied.value.code == 403
