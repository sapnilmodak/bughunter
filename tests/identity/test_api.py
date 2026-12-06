"""HTTP tests for /api/v1/identity: real RBAC and workspace enforcement; only the identity provider is substituted."""
import time

import pytest

try:
    import siorf.api.routers.identity  # noqa: F401
except ImportError as _e:
    pytest.skip(f"needs the API stack: {_e}", allow_module_level=True)
from fastapi import FastAPI, Header, HTTPException  # noqa: E402
from fastapi.testclient import TestClient

from siorf.api.auth import dependencies as auth_deps
from siorf.api.auth.rbac import ROLE_PERMISSIONS, Role
from siorf.api.dependencies import get_database
from siorf.api.routers import identity as ir
from siorf.platform_audit.scanner import RepoScanner
from siorf.storage.database import Database
from tests.identity.fixtures import LINUX, arn, aws_doc, k8s_doc
from tests.intelligence.helpers import add_workspace, make_sources
from pathlib import Path

B = "/api/v1/identity"
Q = {"workspace_id": "w1"}
OP = {"X-Test-Role": "operator", "X-Test-User": "op1"}
AUD = {"X-Test-Role": "auditor", "X-Test-User": "aud1"}
ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def client(tmp_path):
    holder = {}

    async def fake_user(x_test_role: str = Header(None), x_test_user: str = Header(None)):
        if not x_test_role:
            raise HTTPException(401, "Not authenticated")
        return {"user_id": x_test_user, "role": x_test_role, "permissions": [p.value for p in ROLE_PERMISSIONS[Role(x_test_role)]]}

    async def fake_db():
        if "db" not in holder:
            d = Database(str(tmp_path / "idapi.db"))
            await d.connect()
            await make_sources(d)
            for ws in ("w1", "w2"):
                await add_workspace(d, ws)
            await d.execute("INSERT OR IGNORE INTO workspace_members VALUES ('w1','op1','operator',1.0)")
            await d.execute("INSERT OR IGNORE INTO workspace_members VALUES ('w1','aud1','auditor',1.0)")
            holder["db"] = d
        return holder["db"]

    ir._services.clear()
    ir._hits.clear()
    app = FastAPI()
    app.include_router(ir.router)
    app.dependency_overrides[auth_deps.get_current_user_dependency] = fake_user
    app.dependency_overrides[get_database] = fake_db
    with TestClient(app) as c:
        yield c


def collect(client, provider, name, payload, extra=None):
    c = client.post(f"{B}/connectors", params=Q, json={"provider": provider, "name": name, "mode": "import", "config": extra or {}}, headers=OP)
    assert c.status_code == 201, c.text
    j = client.post(f"{B}/connectors/{c.json()['connector_id']}/collect", params=Q, json={"payload": payload}, headers=OP)
    assert j.status_code == 202 and j.json()["status"] == "completed", j.text
    return c.json()["connector_id"]


def test_auth_membership_and_permissions(client):
    for path in ("/overview", "/principals", "/attack-paths", "/privileges/findings", "/connectors", "/graph/snapshots", "/graph/nodes", "/providers"):
        assert client.get(B + path, params=Q).status_code == 401, path
    assert client.get(f"{B}/overview", params={"workspace_id": "w2"}, headers=OP).status_code == 403             # op1 is not a member of w2
    assert client.get(f"{B}/overview", params=Q, headers={"X-Test-Role": "viewer", "X-Test-User": "v"}).status_code == 403
    assert client.get(f"{B}/overview", params=Q, headers=AUD).status_code == 200                                 # auditor: read
    body = {"provider": "aws", "name": "x", "mode": "import"}
    assert client.post(f"{B}/connectors", params=Q, json=body, headers=AUD).status_code == 403                  # auditor cannot configure collection
    assert client.post(f"{B}/attack-paths/analyze", params=Q, json={}, headers=AUD).status_code == 403          # nor run analyses
    assert client.post(f"{B}/simulations", params=Q, json={"changes": [{"op": "disable_principal", "principal": "x"}]}, headers=AUD).status_code == 403


def test_full_flow_over_http(client):
    cid = collect(client, "aws", "aws-prod", aws_doc())
    collect(client, "kubernetes", "k8s-prod", k8s_doc(), {"cluster": "prod"})
    collect(client, "linux", "web01", LINUX)
    assert client.post(f"{B}/connectors/{cid}/validate", params=Q, headers=OP).json()["ok"] is True
    assert len(client.get(f"{B}/connectors/{cid}/jobs", params=Q, headers=OP).json()["items"]) == 1
    ov0 = client.get(f"{B}/overview", params=Q, headers=OP).json()
    assert ov0["attack_paths"] is None and ov0["identities_total"] > 5
    r = client.post(f"{B}/attack-paths/analyze", params=Q, json={}, headers=OP)
    assert r.status_code == 200 and r.json()["paths"] > 0
    snap = r.json()["snapshot_id"]
    paths = client.get(f"{B}/attack-paths", params={**Q, "classification": "VERIFIED_CONFIGURATION_PATH"}, headers=AUD).json()
    assert paths["total"] >= 1
    p = client.get(f"{B}/attack-paths/{paths['items'][0]['path_id']}", params=Q, headers=AUD).json()
    assert p["steps"] and p["assumptions"] and p["remediation"]
    ev = client.post(f"{B}/permissions/evaluate", params=Q, json={"principal": arn("user", "frank"), "action": "s3:GetObject", "resource": "arn:aws:s3:::b/k"}, headers=OP).json()
    assert ev["result"] == "CONDITIONAL" and client.get(f"{B}/permissions/evaluations/{ev['evaluation_id']}", params=Q, headers=AUD).json()["conditions"]
    assert client.get(f"{B}/principals", params={**Q, "provider": "aws", "kind": "role"}, headers=AUD).json()["total"] == 5
    d = client.get(f"{B}/principals/detail", params={**Q, "key": arn("user", "alice")}, headers=AUD).json()
    assert d["groups"] and client.get(f"{B}/principals/permissions", params={**Q, "key": arn("user", "alice")}, headers=AUD).status_code == 200
    assert client.get(f"{B}/principals/risk", params={**Q, "key": arn("user", "alice")}, headers=AUD).json()["paths"]["total"] >= 1
    bl = client.post(f"{B}/blast-radius/analyze", params=Q, json={"start": arn("user", "alice"), "snapshot_id": snap}, headers=OP).json()
    assert client.get(f"{B}/blast-radius/{bl['blast_id']}", params=Q, headers=AUD).json()["counts"]
    sim = client.post(f"{B}/simulations", params=Q, json={"snapshot_id": snap, "changes": [{"op": "remove_membership", "member": arn("user", "alice"), "group": arn("group", "Developers")}]}, headers=OP)
    assert sim.status_code == 201 and sim.json()["live_systems_modified"] is False
    cmp_ = client.get(f"{B}/simulations/{sim.json()['sim_id']}/comparison", params=Q, headers=AUD).json()
    assert cmp_["eliminated"] and cmp_["before_paths"] > cmp_["after_paths"]
    assert cmp_["comparison_incomplete"] is sim.json()["comparison_incomplete"] and cmp_["warning"] == sim.json()["warning"]
    gq = client.post(f"{B}/graph/query", params=Q, json={"start": arn("user", "alice"), "depth": 2, "include_derived": True}, headers=AUD).json()
    assert gq["nodes"] and gq["limits"]["depth"] == 2
    assert client.post(f"{B}/graph/query", params=Q, json={"start": "x", "depth": 9}, headers=AUD).status_code == 422          # complexity limit enforced by validation
    assert client.get(f"{B}/privileges/findings", params={**Q, "severity": "critical"}, headers=AUD).json()["total"] >= 1
    assert client.get(f"{B}/graph/snapshots", params=Q, headers=AUD).json()["items"]
    for path in ("/overview", "/principals", "/attack-paths", "/privileges/findings", "/graph/nodes", "/connectors"):
        data = client.get(B + path, params={"workspace_id": "w2"}, headers={"X-Test-Role": "admin", "X-Test-User": "root"}).json()
        assert data.get("total", data.get("identities_total", len(data.get("items", [])))) in (0,), path                 # an admin in w2 sees none of w1's data


def test_secret_in_connector_config_is_refused_and_bad_payload_fails_cleanly(client):
    r = client.post(f"{B}/connectors", params=Q, json={"provider": "aws", "name": "s", "config": {"secret_key": "x"}}, headers=OP)
    assert r.status_code == 422 and "secrets" in r.text
    c = client.post(f"{B}/connectors", params=Q, json={"provider": "kubernetes", "name": "k"}, headers=OP).json()
    j = client.post(f"{B}/connectors/{c['connector_id']}/collect", params=Q, json={"payload": {"kind": "List", "items": []}}, headers=OP).json()
    assert j["status"] == "failed" and j["error"]
    assert client.post(f"{B}/connectors/{c['connector_id']}/collect", params={"workspace_id": "w2"}, json={"payload": {}}, headers={"X-Test-Role": "admin", "X-Test-User": "root"}).status_code == 404


class FakeProvider:
    name, model = "fake-local", "fake-1"

    def __init__(self):
        self.prompts = []

    async def available(self):
        return None

    async def generate(self, prompt, max_tokens):
        self.prompts.append(prompt)
        return "Alice reaches DeployRole through one assume-role step; the step is configuration only."


def test_ai_explanation_is_gated_grounded_labelled_and_tenant_scoped(client):
    collect(client, "aws", "aws-prod", aws_doc())
    client.post(f"{B}/attack-paths/analyze", params=Q, json={}, headers=OP)
    path = client.get(f"{B}/attack-paths", params={**Q, "classification": "VERIFIED_CONFIGURATION_PATH"}, headers=OP).json()["items"][0]
    fk = client.get(f"{B}/privileges/findings", params=Q, headers=OP).json()["items"][0]["finding_key"]
    body = {"purpose": "explain_attack_path", "entity_id": path["path_id"]}
    off = client.post(f"{B}/ai/explain", params=Q, json=body, headers=OP)
    assert off.status_code == 403                                                              # AI is off by default for the workspace
    svc = list(ir._services.values())[0]
    client.portal.call(svc.intel.set_setting, "w1", "ai_enabled", True, "op1")
    prov = FakeProvider()
    ir._gateway(svc)._provider = prov
    ok = client.post(f"{B}/ai/explain", params=Q, json=body, headers=OP).json()
    assert ok["kind"] == "ai_generated" and ok["verified"] is False and ok["context_ids"] == [path["path_id"]] and "configuration only" in ok["answer"]
    assert "get-account-authorization-details" not in prov.prompts[0] and path["steps"][0]["mechanism"][:30] in prov.prompts[0]   # facts from the stored path only; no raw collector document
    assert client.post(f"{B}/ai/explain", params=Q, json={"purpose": "explain_privilege_finding", "entity_id": fk}, headers=OP).status_code == 200
    assert client.post(f"{B}/ai/explain", params=Q, json={"purpose": "explain_attack_path", "entity_id": "nope"}, headers=OP).status_code == 404
    assert client.post(f"{B}/ai/explain", params=Q, json=body, headers=AUD).status_code == 403   # auditor: read-only role cannot invoke it
    assert client.get(f"{B}/attack-paths/{path['path_id']}", params=Q, headers=OP).json()["steps"]    # and nothing about the path changed
    # another tenant cannot explain w1's path even with the id
    other = client.post(f"{B}/ai/explain", params={"workspace_id": "w2"}, json=body, headers={"X-Test-Role": "admin", "X-Test-User": "root"})
    assert other.status_code in (403, 404)


def wait_task(client, tid, headers=None):
    for _ in range(200):
        t = client.get(f"{B}/tasks/{tid}", params=Q, headers=headers or OP).json()
        if t["status"] in ("completed", "failed", "cancelled", "dead"):
            return t
        time.sleep(0.05)
    raise AssertionError("task did not finish")


def test_background_tasks_over_http_with_rbac_tenancy_and_validation(client):
    c = client.post(f"{B}/connectors", params=Q, json={"provider": "aws", "name": "a", "mode": "import"}, headers=OP).json()["connector_id"]
    t = client.post(f"{B}/tasks", params=Q, json={"kind": "collect", "connector_id": c, "payload": aws_doc()}, headers=OP)
    assert t.status_code == 202 and "payload" not in t.json()["params"]
    assert wait_task(client, t.json()["task_id"])["status"] == "completed"
    a = client.post(f"{B}/tasks", params=Q, json={"kind": "analyze", "idempotency_key": "x1"}, headers=OP).json()
    assert client.post(f"{B}/tasks", params=Q, json={"kind": "analyze", "idempotency_key": "x1"}, headers=OP).json()["replayed"] is True
    assert wait_task(client, a["task_id"])["result"]["paths"] > 0
    assert client.get(f"{B}/tasks", params=Q, headers=AUD).json()["items"]                                                          # auditor can read tasks
    assert client.post(f"{B}/tasks", params=Q, json={"kind": "analyze"}, headers=AUD).status_code == 403                             # but not submit
    assert client.post(f"{B}/tasks/{a['task_id']}/cancel", params=Q, headers=AUD).status_code == 403
    assert client.post(f"{B}/tasks/{a['task_id']}/cancel", params=Q, headers=OP).status_code == 409                                   # already finished
    for bad in ({"kind": "collect"}, {"kind": "blast"}, {"kind": "simulate"}, {"kind": "reboot"}):
        assert client.post(f"{B}/tasks", params=Q, json=bad, headers=OP).status_code == 422, bad
    assert client.post(f"{B}/tasks", params={"workspace_id": "w2"}, json={"kind": "analyze"}, headers=OP).status_code == 403          # op1 is not in w2
    other = client.get(f"{B}/tasks/{a['task_id']}", params={"workspace_id": "w2"}, headers={"X-Test-Role": "admin", "X-Test-User": "root"})
    assert other.status_code == 404                                                                                                  # an admin in w2 cannot read w1's task


def test_expensive_calls_are_rate_limited_per_user_but_reads_are_not(client, monkeypatch):
    monkeypatch.setenv("IDENTITY_EXPENSIVE_PER_MIN", "3")
    ir._hits.clear()
    codes = [client.post(f"{B}/connectors", params=Q, json={"provider": "linux", "name": f"l{i}", "mode": "import"}, headers=OP).status_code for i in range(5)]
    assert codes[:3] == [201, 201, 201] and codes[3:] == [429, 429]
    r = client.post(f"{B}/connectors", params=Q, json={"provider": "linux", "name": "l9", "mode": "import"}, headers=OP)
    assert r.status_code == 429 and int(r.headers["Retry-After"]) >= 1
    assert all(client.get(f"{B}/overview", params=Q, headers=OP).status_code == 200 for _ in range(10))                              # reads unaffected
    other = client.post(f"{B}/connectors", params=Q, json={"provider": "linux", "name": "l8", "mode": "import"}, headers={"X-Test-Role": "admin", "X-Test-User": "someone-else"})
    assert other.status_code == 201                                                                                                  # the limit is per user: another user is unaffected


def test_every_identity_route_declares_auth():
    eps = [e for e in RepoScanner(ROOT).api_endpoints() if e["path"].startswith(B)]
    assert len(eps) >= 37
    assert [f"{e['method']} {e['path']}" for e in eps if not e["auth_required"]] == []
