"""HTTP security tests for the Phase 6 routes: authentication, RBAC, tenant isolation, ingestion gateway, connector secrets and SSRF, rate limits, input validation. Real permissions and membership;
only user authentication is a header-driven fake. The REST connector runs against a local test HTTP server."""
import json
import shutil
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

try:
    from siorf.api.routers import purple_ops as po
except ImportError as _e:
    pytest.skip(f"needs the API stack: {_e}", allow_module_level=True)
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI, Header, HTTPException
from fastapi.testclient import TestClient

from siorf.api.auth import dependencies as auth_deps
from siorf.api.auth.rbac import ROLE_PERMISSIONS, Role
from siorf.api.dependencies import get_database
from siorf.api.routers import campaigns as cr
from siorf.api.routers import purple_team as legacy
from siorf.api.routers.payloads import router as payloads_router
from siorf.campaigns.agents import AgentCA
from siorf.campaigns.service import CampaignService
from siorf.campaigns.store import LocalStore, Signer
from siorf.storage.database import Database

H = lambda role, user: {"X-Test-Role": role, "X-Test-User": user}            # noqa: E731
ADM, OPR, AUD, VIEW, W2, W2ADM = H("admin", "lead"), H("operator", "op"), H("auditor", "aud"), H("viewer", "obs"), H("operator", "w2user"), H("admin", "w2user")
Q, Q2, T, G = {"workspace_id": "w1"}, {"workspace_id": "w2"}, "/api/v1/purple-team", "/api/v1/purple-ingest"


@pytest.fixture
def client(tmp_path, template_db, monkeypatch):
    holder = {}
    monkeypatch.setenv("CREDENTIAL_ENCRYPTION_KEY", "t0FyR0xq3l1xJ9n8c0m5m2k8w3c1n7y4Q2b6s8d0f1A=")
    monkeypatch.delenv("OUTBOUND_ALLOWED_PRIVATE_NETWORKS", raising=False)

    async def fake_user(x_test_role: str = Header(None), x_test_user: str = Header(None)):
        if not x_test_role:
            raise HTTPException(401, "Not authenticated")
        return {"user_id": x_test_user, "role": x_test_role, "permissions": [p.value for p in ROLE_PERMISSIONS[Role(x_test_role)]]}

    async def fake_db():
        if "db" not in holder:
            p = str(tmp_path / "ops.db")
            shutil.copy(template_db, p)
            d = Database(p)
            await d.connect()
            for ws, u, r in (("w1", "lead", "admin"), ("w1", "op", "operator"), ("w1", "aud", "auditor"), ("w1", "obs", "viewer"), ("w2", "w2user", "operator")):
                await d.execute("INSERT OR IGNORE INTO users (user_id,username,password_hash,role,active,metadata,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?)", (u, u, "x", r, 1, "{}", 1.0, 1.0))
                await d.execute("INSERT OR IGNORE INTO workspace_members VALUES (?,?,?,1.0)", (ws, u, r))
            cg = CampaignService(d, store=LocalStore(str(tmp_path / "b")), signer=Signer(Ed25519PrivateKey.generate()), ca=AgentCA.load(str(tmp_path / "ca")))
            await cg.ensure_schema()
            cr._services[id(d)] = cg
            holder["db"] = d
        return holder["db"]

    cr._hits.clear()
    po._cache.clear()
    app = FastAPI()
    app.include_router(legacy.router)
    app.include_router(po.router)
    app.include_router(payloads_router)
    app.include_router(po.ingest)
    app.dependency_overrides[auth_deps.get_current_user_dependency] = fake_user
    app.dependency_overrides[get_database] = fake_db
    with TestClient(app) as c:
        c.portal.call(fake_db)
        c.holder = holder
        yield c


def routes():
    for r in po.router.routes:
        for m in r.methods - {"HEAD", "OPTIONS"}:
            yield m, r.path


def concrete(path):
    import re
    return re.sub(r"\{[^}]+\}", "00000000-0000-0000-0000-000000000000", path)


def test_every_route_requires_authentication_and_viewers_are_refused(client):
    n = 0
    for method, path in routes():
        n += 1
        assert client.request(method, concrete(path), params=Q, json={}).status_code == 401, (method, path)
        assert client.request(method, concrete(path), params=Q, json={}, headers=VIEW).status_code in (403, 422), (method, path)
    assert n > 90


def test_auditors_cannot_change_anything(client):
    for method, path in routes():
        if method == "GET":
            continue
        r = client.request(method, concrete(path), params=Q, json={}, headers=AUD)
        assert r.status_code in (403, 422), (method, path, r.status_code, r.text[:200])


def test_admin_only_operations(client):
    for path, body in ((f"{T}/connectors", {"name": "x", "kind": "opensearch", "config": {}}), (f"{T}/telemetry/sources", {"name": "s", "format": "generic"}), (f"{T}/telemetry/retention/purge", {}),
                       (f"{T}/rules/x/approve-deployment", {"control_id": "c"}), (f"{T}/gaps/x/exception/approve", {"note": "n"}), (f"{T}/gaps/maintenance", {})):
        assert client.post(path, json=body, headers=OPR, params=Q).status_code == 403, path


def test_cross_tenant_access_is_refused_everywhere(client):
    src = client.post(f"{T}/telemetry/sources", json={"name": "s", "format": "generic"}, headers=ADM, params=Q).json()
    ctl = client.post(f"{T}/controls", json={"name": "c", "category": "siem", "vendor": "v", "product": "p"}, headers=OPR, params=Q).json()
    rule = client.post(f"{T}/rules", json={"name": "r", "format": "opensearch", "content": "a:b"}, headers=OPR, params=Q).json()
    client.post(f"{G}/{src['source_id']}", json=[{"timestamp": time.time(), "category": "dns", "host": "h"}], headers={"X-Ingest-Token": src["token"]})
    ev = client.get(f"{T}/telemetry/events", headers=OPR, params=Q).json()["items"][0]["event_id"]
    for path in (f"telemetry/events/{ev}", f"controls/{ctl['control_id']}", f"rules/{rule['rule_id']}", f"rules/{rule['rule_id']}/versions"):
        assert client.get(f"{T}/{path}", headers=W2, params=Q2).status_code == 404, path
        assert client.get(f"{T}/{path}", headers=W2, params=Q).status_code in (403, 404), "not a member of w1"
    assert client.get(f"{T}/telemetry/events", headers=W2, params=Q2).json()["total"] == 0
    assert client.post(f"{T}/telemetry/sources/{src['source_id']}/import", json={"records": [{}]}, headers=W2, params=Q2).status_code == 404
    assert client.post(f"{T}/telemetry/sources/{src['source_id']}/rotate-token", headers=W2ADM, params=Q2).status_code == 404


def test_cve_detection_mappings_record_link_and_unlink(client):
    rule = client.post(f"{T}/rules", json={"name": "CVE mapping example", "format": "opensearch", "content": "event.kind:alert"},
                       headers=OPR, params=Q).json()
    cve = "CVE-2024-1234"
    path = f"{T}/rules/{rule['rule_id']}/cve-mappings"
    mappings = f"{T}/intelligence/detection-mappings"
    assert client.post(path, json={"cve_id": cve}, headers=VIEW, params=Q).status_code == 403
    assert client.post(path, json={"cve_id": cve}, headers=W2, params=Q2).status_code == 404
    for linked in (True, True, False):
        saved = client.post(path, json={"cve_id": cve, "linked": linked}, headers=OPR, params=Q)
        assert saved.status_code == 200, saved.text
        data = client.get(mappings, headers=OPR, params={**Q, "cve_id": cve}).json()["items"]
        assert [entry["rule_id"] for entry in data] == ([rule["rule_id"]] if linked else [])
    other = client.get(mappings, headers=W2, params={**Q2, "cve_id": cve})
    assert other.status_code == 200
    assert other.json()["items"] == []
    detail = client.get(f"{T}/rules/{rule['rule_id']}", headers=OPR, params=Q).json()
    assert {e["action"] for e in detail["history"]} >= {"cve_linked", "cve_unlinked"}


def test_generated_evidence_flows_into_sigma_cases_and_matches(client):
    rule = client.post(f"{T}/rules", json={
        "name": "Synthetic marker test", "format": "sigma",
        "content": "title: Synthetic marker test\nlogsource: {category: test}\ndetection:\n  sel: {marker: ANAVESHAK_SYNTHETIC_MATCH}\n  condition: sel\n",
    }, headers=ADM, params=Q)
    assert rule.status_code == 201, rule.text
    rid = rule.json()["rule_id"]
    endpoint = f"{T}/rules/{rid}"
    for kind, expected in (("detection_positive", "match"), ("detection_negative", "no_match")):
        fixture = client.post("/api/v1/security-artifacts/validation-fixtures/generate",
                              json={"kind": kind, "objective": "Check the marker rule", "expected_detection": expected},
                              headers=ADM, params=Q)
        assert fixture.status_code == 201, fixture.text
        evidence = fixture.json()
        body = {"evidence_id": evidence["evidence_id"]}
        assert client.post(f"{endpoint}/fixture-cases", json=body, headers=W2, params=Q).status_code == 403
        case = client.post(f"{endpoint}/fixture-cases", json=body, headers=ADM, params=Q)
        assert case.status_code == 201, case.text
        assert case.json()["expect"] == expected
        assert case.json()["evidence_sha256"] == evidence["sha256"]
    validation = client.post(f"{endpoint}/validate", json={}, headers=ADM, params=Q)
    assert validation.status_code == 200 and validation.json()["valid"], validation.text
    run = client.post(f"{endpoint}/test", headers=ADM, params=Q)
    assert run.status_code == 200 and run.json()["passed"], run.text


def test_ingestion_gateway(client):
    src = client.post(f"{T}/telemetry/sources", json={"name": "s", "format": "generic", "rate_per_min": 5}, headers=ADM, params=Q).json()
    url, tok = f"{G}/{src['source_id']}", {"X-Ingest-Token": src["token"]}
    rec = {"timestamp": time.time(), "category": "authentication", "source_event_id": "1", "password": "hunter2"}
    assert client.post(url, json=[rec]).status_code == 401
    assert client.post(url, json=[rec], headers={"X-Ingest-Token": "nope"}).status_code == 401
    assert client.post(url, json=[rec], headers={**ADM}).status_code == 401, "a user session is not an ingest credential"
    r = client.post(url, json={"records": [rec]}, headers=tok)
    assert r.status_code == 200 and r.json()["accepted"] == 1, r.text
    assert client.post(url, json=[rec], headers=tok).json()["duplicates"] == 1, "replay"
    assert client.post(url, content=b"{bad", headers=tok).status_code == 422
    assert client.post(url, content=b"[" + b" " * (6 * 1024 * 1024) + b"]", headers=tok).status_code == 413
    assert client.post(url, json=[rec] * 6, headers=tok).status_code == 429
    assert "hunter2" not in client.get(f"{T}/telemetry/events", headers=OPR, params=Q).text
    listed = client.get(f"{T}/telemetry/sources", headers=OPR, params=Q).text
    assert src["token"] not in listed and "token_hash" not in listed
    sys = client.post(f"{T}/telemetry/sources", json={"name": "sys", "format": "syslog"}, headers=ADM, params=Q).json()
    body = "<38>Jan 10 10:00:00 gw sshd[1]: Failed password for bob from 192.0.2.5 port 22\n\nnot syslog\n"
    r = client.post(f"{G}/{sys['source_id']}", content=body.encode(), headers={"X-Ingest-Token": sys["token"], "Content-Type": "text/plain"})
    assert r.status_code == 200 and (r.json()["accepted"], r.json()["rejected"]) == (1, 1), r.text


class Api(BaseHTTPRequestHandler):
    calls: list = []
    limit_once: list = []

    def log_message(self, *a):
        pass

    def do_GET(self):
        Api.calls.append((self.path, self.headers.get("Authorization")))
        if self.headers.get("Authorization") != "Bearer good-token":
            return self._send(401, {"detail": "secret internal detail"})
        if Api.limit_once:
            Api.limit_once.pop()
            return self._send(429, {}, {"Retry-After": "0.1"})
        if self.path.startswith("/redirect"):
            return self._send(302, {}, {"Location": "http://169.254.169.254/"})
        page = 2 if "cursor=p2" in self.path else 1
        now = time.time()
        self._send(200, {"data": {"items": [{"timestamp": now, "category": "dns", "source_event_id": f"{page}-{i}", "api_key": "leak"} for i in range(2)]}, "next": "p2" if page == 1 else None})

    def _send(self, code, body, headers=None):
        raw = json.dumps(body).encode()
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


@pytest.fixture
def server():
    s = ThreadingHTTPServer(("127.0.0.1", 0), Api)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    Api.calls, Api.limit_once = [], []
    yield f"http://127.0.0.1:{s.server_address[1]}"
    s.shutdown()


def test_rest_connector_secrets_ssrf_rate_limit_pagination_and_rotation(client, server, monkeypatch):
    body = {"name": "rest", "kind": "generic_rest", "record_format": "generic", "config": {"base_url": server, "path": "/events", "records_path": "data.items", "cursor_param": "cursor", "cursor_path": "next"},
            "secrets": {"bearer_token": "good-token"}}
    r = client.post(f"{T}/connectors", json=body, headers=ADM, params=Q)
    assert r.status_code == 201 and "good-token" not in r.text, r.text
    cid, version = r.json()["connector_id"], r.json()["row_version"]
    base = f"{T}/connectors/{cid}"
    blocked = client.post(f"{base}/test", headers=OPR, params=Q)
    assert blocked.status_code == 422 and not Api.calls, "no request reaches a private address that is not allowed"
    monkeypatch.setenv("OUTBOUND_ALLOWED_PRIVATE_NETWORKS", "127.0.0.0/8")
    Api.limit_once.append(1)
    t = client.post(f"{base}/test", headers=OPR, params=Q)
    assert t.status_code == 200 and t.json()["health"] == "healthy" and len(Api.calls) == 2, t.text
    s = client.post(f"{base}/sync", json={}, headers=OPR, params=Q).json()
    assert (s["accepted"], s["pages"], s["complete"]) == (4, 2, True), s
    everything = client.get(base, headers=OPR, params=Q).text + client.get(f"{T}/connectors", headers=AUD, params=Q).text + client.get(f"{T}/telemetry/events", headers=OPR, params=Q).text
    assert "good-token" not in everything and "leak" not in everything and "secrets_enc" not in everything

    async def stored():
        return (await client.holder["db"].fetchone("SELECT secrets_enc FROM px_connectors WHERE connector_id=?", (cid,)))["secrets_enc"]
    enc = client.portal.call(stored)
    assert enc.startswith("gAAAAA") and "good-token" not in enc
    moved = client.patch(base, json={"row_version": version, "config": {**body["config"], "base_url": "http://127.0.0.1:1"}}, headers=ADM, params=Q)
    assert moved.status_code == 422 and "credentials again" in moved.text, "stored credentials cannot be redirected"
    rotated = client.patch(base, json={"row_version": version, "secrets": {"bearer_token": "wrong-token"}}, headers=ADM, params=Q)
    assert rotated.status_code == 200 and rotated.json()["health_status"] == "unknown", rotated.text
    bad = client.post(f"{base}/test", headers=OPR, params=Q)
    assert bad.status_code == 502 and "401" in bad.text and "secret internal detail" not in bad.text and "wrong-token" not in bad.text
    assert client.get(f"{base}/health", headers=AUD, params=Q).json()["health_status"] == "unreachable"
    assert client.post(f"{base}/query", json={"since": 1, "until": 2, "query": "x"}, headers=OPR, params=Q).status_code in (422, 502)
    assert client.get(f"{T}/connectors/{cid}", headers=W2, params=Q2).status_code == 404
    for kind in ("wazuh_server_api", "otlp_receiver", "nonsense"):
        r = client.post(f"{T}/connectors", json={**body, "name": kind, "kind": kind}, headers=ADM, params=Q)
        assert r.status_code == 422 and "not available" in r.text
    for url in ("file:///etc/passwd", "http://user:pw@127.0.0.1/", "http://127.0.0.1/?x=1"):
        assert client.post(f"{T}/connectors", json={**body, "name": url, "config": {**body["config"], "base_url": url}}, headers=ADM, params=Q).status_code == 422
    monkeypatch.setenv("OUTBOUND_ALLOWED_PRIVATE_NETWORKS", "0.0.0.0/0")
    meta = client.post(f"{T}/connectors", json={**body, "name": "meta", "config": {**body["config"], "base_url": "http://169.254.169.254"}}, headers=ADM, params=Q).json()
    assert client.post(f"{T}/connectors/{meta['connector_id']}/test", headers=OPR, params=Q).status_code == 422, "metadata address stays blocked"


def test_input_validation_and_injection(client):
    assert client.post(f"{T}/controls", json={"name": "c", "category": "siem", "vendor": "v", "product": "p", "health_status": "healthy"}, headers=OPR, params=Q).status_code == 422
    for q in ("' OR 1=1 --", "%", "_", "\\"):
        r = client.get(f"{T}/telemetry/events", headers=OPR, params={**Q, "q": q, "host": q, "technique": q[:12]})
        assert r.status_code == 200 and r.json()["total"] == 0
    assert client.get(f"{T}/rules", headers=OPR, params={**Q, "limit": 100000}).status_code == 422
    assert client.post(f"{T}/rules", json={"name": "r", "format": "sigma", "content": "x" * 200000}, headers=OPR, params=Q).status_code == 422
    assert client.get(f"{T}/reports/x/export", headers=OPR, params={**Q, "format": "exe"}).status_code == 422
    assert client.post(f"{T}/ai/explain_gap", json={"entity_id": "x"}, headers=OPR, params=Q).status_code == 403, "AI is off by default"


def test_read_routes_work_on_an_empty_workspace_and_legacy_routes_remain(client):
    for path in ("overview", "campaigns", "controls", "effectiveness", "telemetry/sources", "telemetry/events", "telemetry/dead-letters", "connectors", "connectors/compatibility", "rules", "validation-scenarios",
                 "validations", "coverage/trends", "gaps", "schedules", "reports", "ai/status"):
        r = client.get(f"{T}/{path}", headers=AUD, params=Q)
        assert r.status_code == 200, (path, r.status_code, r.text[:300])
    assert client.get(f"{T}/coverage/matrix", headers=AUD, params=Q).status_code == 404, "no ATT&CK dataset loaded is said plainly"
    assert client.get(f"{T}/overview", headers=AUD, params=Q).json()["detection"]["rate"] is None
    assert client.get(f"{T}/scenarios", headers=OPR).status_code == 200 and client.get(f"{T}/runs", headers=OPR).status_code == 200
