"""HTTP tests: real RBAC (`require_permission`) and real workspace enforcement (`enforce_workspace` + workspace_members);
only the identity provider is substituted. Runs against the real audit sink (AuditService), not a stub."""
import time
from pathlib import Path

import pytest

try:
    import siorf.api.routers.intelligence  # noqa: F401
except ImportError as _e:                   # e.g. native DLLs blocked on a locked-down workstation: run in the project container
    pytest.skip(f"needs the API stack: {_e}", allow_module_level=True)
from fastapi import FastAPI, Header, HTTPException  # noqa: E402
from fastapi.testclient import TestClient

from siorf.api.auth import dependencies as auth_deps
from siorf.api.auth.rbac import ROLE_PERMISSIONS, Role
from siorf.api.dependencies import get_database
from siorf.api.routers import intelligence as ir
from siorf.platform_audit.scanner import RepoScanner
from siorf.storage.database import Database
from tests.intelligence.helpers import add_asm, add_dast, add_job, add_workspace, make_sources, sqli

ROOT = Path(__file__).resolve().parents[2]
B = "/api/v1/intelligence"


def H(role, user=None):
    return {"X-Test-Role": role, "X-Test-User": user or f"u-{role}"}


@pytest.fixture
def client(tmp_path):
    holder = {}

    async def fake_user(x_test_role: str = Header(None), x_test_user: str = Header(None)):
        if not x_test_role:
            raise HTTPException(401, "Not authenticated")
        return {"user_id": x_test_user, "role": x_test_role, "permissions": [p.value for p in ROLE_PERMISSIONS[Role(x_test_role)]]}

    async def fake_db():
        if "db" not in holder:                                   # created lazily so it lives on the TestClient's event loop
            d = Database(str(tmp_path / "api.db"))
            await d.connect()
            await make_sources(d)
            await d.execute("CREATE TABLE IF NOT EXISTS workspace_members (workspace_id TEXT, user_id TEXT, role TEXT, joined_at REAL)")
            for ws in ("w1", "w2"):
                await add_workspace(d, ws)
            await d.execute("INSERT INTO workspace_members VALUES ('w1','op1','operator',1.0)")      # op1 belongs to w1 ONLY
            await d.execute("INSERT INTO workspace_members VALUES ('w1','aud1','auditor',1.0)")      # aud1: read-only member of w1
            await add_job(d, "j1", "w1")
            await add_job(d, "j2", "w2")
            await add_dast(d, "j1", sqli(), created=100.0)
            await add_dast(d, "j2", sqli(vulnerability="XSS", parameter="q"), created=100.0)
            await add_asm(d, "domain", "example.com")
            holder["db"] = d
        return holder["db"]

    ir._services.clear()
    app = FastAPI()
    app.include_router(ir.router)
    app.dependency_overrides[auth_deps.get_current_user_dependency] = fake_user
    app.dependency_overrides[get_database] = fake_db
    with TestClient(app) as c:
        yield c


def wait_batch(client, ws, batch_id, headers):
    for _ in range(150):
        b = client.get(f"{B}/ingestion/jobs/{batch_id}", params={"workspace_id": ws}, headers=headers).json()
        if b["status"] != "running":
            return b
        time.sleep(0.1)
    raise AssertionError("batch did not finish")


def ingest_dast(client, ws="w1", who=None):
    who = who or H("operator", "op1")
    r = client.post(f"{B}/ingestion/run", json={"adapter_id": "dast-findings", "workspace_id": ws}, headers=who)
    assert r.status_code == 202, r.text
    return wait_batch(client, ws, r.json()["batch_id"], who)


def test_unauthenticated_everywhere_and_viewer_has_no_access(client):
    for method, path in [("get", "/overview"), ("get", "/assets"), ("get", "/findings"), ("get", "/evidence"), ("get", "/graph/relationships"), ("get", "/events"),
                         ("post", "/ingestion/run"), ("get", "/ingestion/adapters")]:
        assert getattr(client, method)(B + path, params={"workspace_id": "w1"}).status_code == 401, path
    assert client.get(f"{B}/overview", params={"workspace_id": "w1"}, headers=H("viewer")).status_code == 403


def test_role_boundaries(client):
    q = {"workspace_id": "w1"}
    aud = H("auditor", "aud1")
    assert client.get(f"{B}/overview", params=q, headers=aud).status_code == 200                           # read-only role + membership reads
    assert client.get(f"{B}/overview", params=q, headers=H("auditor", "not-a-member")).status_code == 403  # RBAC alone is not enough: membership is required too
    body = {"adapter_id": "dast-findings", "workspace_id": "w1"}
    assert client.post(f"{B}/ingestion/run", json=body, headers=aud).status_code == 403                    # ... but cannot ingest
    assert client.patch(f"{B}/findings/x/status", params=q, json={"status": "triaged"}, headers=aud).status_code == 403
    assert client.post(f"{B}/events/x/replay", params=q, headers=aud).status_code == 403


def test_workspace_membership_is_enforced_and_required(client):
    op = H("operator", "op1")
    assert client.get(f"{B}/assets", params={"workspace_id": "w1"}, headers=op).status_code == 200
    r = client.get(f"{B}/assets", params={"workspace_id": "w2"}, headers=op)
    assert r.status_code == 403 and "member" in r.json()["detail"].lower()                                 # not a member of w2
    assert client.get(f"{B}/assets", params={"workspace_id": "w2"}, headers=H("admin")).status_code == 200  # platform admin bypass (existing semantics)
    assert client.get(f"{B}/assets", headers=op).status_code == 422                                         # scope is mandatory
    outsider = H("operator", "stranger")
    assert client.get(f"{B}/overview", params={"workspace_id": "w1"}, headers=outsider).status_code == 403
    r = client.post(f"{B}/ingestion/run", json={"adapter_id": "dast-findings", "workspace_id": "w2"}, headers=op)
    assert r.status_code == 403                                                                             # cannot ingest INTO another tenant


def test_end_to_end_ingest_browse_triage_evidence_and_graph(client):
    op = H("operator", "op1")
    b = ingest_dast(client)
    assert b["status"] == "completed" and b["counts"]["findings_created"] == 1                              # only w1's job was read
    q = {"workspace_id": "w1"}
    f = client.get(f"{B}/findings", params=q, headers=op).json()
    assert f["total"] == 1 and f["items"][0]["severity"] == "high"
    fid = f["items"][0]["finding_id"]
    d = client.get(f"{B}/findings/{fid}", params=q, headers=op).json()
    assert d["occurrences"][0]["source_table"] == "findings" and d["allowed_transitions"] == ["accepted_risk", "confirmed", "false_positive", "triaged"]
    # another tenant cannot read it even with the exact id
    assert client.get(f"{B}/findings/{fid}", params={"workspace_id": "w2"}, headers=H("admin")).status_code == 404
    # triage workflow + validation
    assert client.patch(f"{B}/findings/{fid}/status", params=q, json={"status": "closed"}, headers=op).status_code == 409
    assert client.patch(f"{B}/findings/{fid}/status", params=q, json={"status": "accepted_risk"}, headers=op).status_code == 422
    assert client.patch(f"{B}/findings/{fid}/status", params=q, json={"status": "bogus"}, headers=op).status_code == 422
    ok = client.patch(f"{B}/findings/{fid}/status", params=q, json={"status": "triaged", "expected_version": d["version"]}, headers=op)
    assert ok.status_code == 200 and ok.json()["lifecycle_status"] == "triaged"
    assert client.patch(f"{B}/findings/{fid}/status", params=q, json={"status": "confirmed", "expected_version": d["version"]}, headers=op).status_code == 409   # stale
    # evidence is redacted over the wire, and integrity is verifiable
    ev = client.get(f"{B}/findings/{fid}/evidence", params=q, headers=op).json()[0]
    content = client.get(f"{B}/evidence/{ev['evidence_id']}", params=q, headers=op).json()["content"]
    assert "abcdefghijkl1234" not in content and "[REDACTED]" in content
    assert client.get(f"{B}/evidence/{ev['evidence_id']}/integrity", params=q, headers=op).json()["integrity_status"] == "verified"
    # graph: asset -> finding edge, bounded parameters validated
    aid = d["asset_id"]
    g = client.get(f"{B}/graph/neighbors/{aid}", params={**q, "kind": "asset"}, headers=op).json()
    assert {n["kind"] for n in g["nodes"]} == {"asset", "finding"} and g["edges"][0]["rel_type"] in ("AFFECTED_BY", "BELONGS_TO")
    assert client.get(f"{B}/graph/neighbors/{aid}", params={**q, "depth": 5}, headers=op).status_code == 422
    assert client.get(f"{B}/graph/neighbors/{aid}", params={**q, "max_nodes": 9999}, headers=op).status_code == 422
    assert client.get(f"{B}/graph/neighbors/{aid}", params={**q, "kind": "weird"}, headers=op).status_code == 422
    # overview + data quality + events are populated from real rows
    o = client.get(f"{B}/overview", params=q, headers=op).json()
    assert o["assets_total"] >= 2 and o["findings_total"] == 1 and o["findings_by_status"] == {"triaged": 1} and o["ingestion_success_rate"] == 1.0
    assert client.get(f"{B}/overview", params={"workspace_id": "w2"}, headers=H("admin")).json()["findings_total"] == 0
    assert any(c["check"] == "evidence_integrity_failed" for c in client.get(f"{B}/data-quality", params=q, headers=op).json())
    assert client.get(f"{B}/events", params={**q, "event_type": "finding.created"}, headers=op).json()["total"] == 1


def test_ingestion_guards_retry_and_idempotency(client):
    op = H("operator", "op1")
    assert any(a["adapter_id"] == "asm-assets" and a["requires_assign_unscoped"] for a in client.get(f"{B}/ingestion/adapters", headers=op).json()["items"])
    assert client.post(f"{B}/ingestion/run", json={"adapter_id": "nope", "workspace_id": "w1"}, headers=op).status_code == 404
    assert client.post(f"{B}/ingestion/run", json={"adapter_id": "asm-assets", "workspace_id": "nope-ws"}, headers=H("admin")).status_code == 404
    assert client.post(f"{B}/ingestion/run", json={"adapter_id": "asm-assets", "workspace_id": "w1", "limit": 0}, headers=op).status_code == 422
    failed = client.post(f"{B}/ingestion/run", json={"adapter_id": "asm-assets", "workspace_id": "w1"}, headers=op).json()
    failed = wait_batch(client, "w1", failed["batch_id"], op)
    assert failed["status"] == "failed" and "assign_unscoped" in failed["errors"][0]["error"]                 # explicit assignment is required
    retry = client.post(f"{B}/ingestion/jobs/{failed['batch_id']}/retry", params={"workspace_id": "w1", "assign_unscoped": True}, headers=op)
    assert retry.status_code == 202 and retry.json()["batch_id"] != failed["batch_id"]
    assert wait_batch(client, "w1", retry.json()["batch_id"], op)["status"] == "completed"
    assert client.post(f"{B}/ingestion/jobs/{retry.json()['batch_id']}/retry", params={"workspace_id": "w1"}, headers=op).status_code == 409   # only failed/partial
    k = {"adapter_id": "dast-findings", "workspace_id": "w1", "idempotency_key": "same"}
    first = client.post(f"{B}/ingestion/run", json=k, headers=op).json()
    wait_batch(client, "w1", first["batch_id"], op)
    again = client.post(f"{B}/ingestion/run", json=k, headers=op).json()
    assert again["replayed"] is True and again["batch_id"] == first["batch_id"]
    jobs = client.get(f"{B}/ingestion/jobs", params={"workspace_id": "w1"}, headers=op).json()
    assert jobs["total"] == 3 and client.get(f"{B}/ingestion/jobs", params={"workspace_id": "w2"}, headers=H("admin")).json()["total"] == 0


def test_registry_endpoint_and_pagination_limits(client):
    op = H("operator", "op1")
    reg = client.get(f"{B}/graph/relationship-types", headers=op).json()
    assert reg["registry_version"] == 2 and {"HOSTS", "AFFECTED_BY", "CAN_ASSUME_ROLE", "TRUSTS", "BOUND_TO"} <= {t["rel_type"] for t in reg["types"]}   # v2 = Phase 1 types + Phase 2 identity edges and "observed" in reg["confidence_by_status"]
    assert client.get(f"{B}/assets", params={"workspace_id": "w1", "limit": 100000}, headers=op).status_code == 422
    assert client.get(f"{B}/assets", params={"workspace_id": "w1", "limit": 5, "sort": "x; DROP TABLE ic_assets"}, headers=op).status_code == 200


def test_audit_trail_uses_the_platform_audit_log(client):
    op = H("operator", "op1")
    b = ingest_dast(client)
    fid = client.get(f"{B}/findings", params={"workspace_id": "w1"}, headers=op).json()["items"][0]["finding_id"]
    client.patch(f"{B}/findings/{fid}/status", params={"workspace_id": "w1"}, json={"status": "triaged"}, headers=op)
    assert b["status"] == "completed"
    db = list(ir._services.values())[0].db
    rows = client.portal.call(db.fetchall, "SELECT actor, action, detail FROM audits ORDER BY id")          # real platform audit table, via the app's event loop
    actions = [(r["actor"], r["action"]) for r in rows]
    assert ("op1", "intelligence.ingest") in actions and ("op1", "intelligence.finding.status") in actions
    from siorf.api.services.audit_service import AuditService
    chain = client.portal.call(AuditService(db).verify_chain_integrity)
    assert chain.valid is True and chain.first_broken_at is None                                            # our entries did not break the tamper-evident chain


def wait_idle(client, ws, headers):
    """Until no adapter reports a running batch."""
    for _ in range(200):
        items = client.get(f"{B}/ingestion/readiness", params={"workspace_id": ws}, headers=headers).json()["items"]
        if not any(i["running"] for i in items):
            return {i["adapter_id"]: i for i in items}
        time.sleep(0.1)
    raise AssertionError("ingestion did not finish")


def test_first_run_guide_readiness_and_ingest_everything(client):
    op, q = H("operator", "op1"), {"workspace_id": "w1"}
    ready = client.get(f"{B}/ingestion/readiness", params=q, headers=op).json()
    r = {i["adapter_id"]: i for i in ready["items"]}
    assert r["dast-findings"]["state"] == "ready" and r["asm-assets"]["needs_assignment"] is True
    assert r["sca-scans"]["state"] == "no_source_data" and "SCA" in r["sca-scans"]["hint"]
    assert r["platform-identities"]["source_rows_available"] == 0                                          # members without a users row cannot be read, so they are not offered

    # without confirmation, sources nobody owns are NOT taken: they are skipped with the reason
    out = client.post(f"{B}/ingestion/run-all", json={"workspace_id": "w1"}, headers=op)
    assert out.status_code == 202, out.text
    body = out.json()
    started = {b["adapter_id"] for b in body["started"]}
    assert started == {"dast-findings"}
    skipped = {s["adapter_id"]: s for s in body["skipped"]}
    assert skipped["asm-assets"]["state"] == "needs_assignment" and "confirm" in skipped["asm-assets"]["reason"]
    assert skipped["sca-scans"]["state"] == "no_source_data" and "SCA" in skipped["sca-scans"]["reason"]    # says what to do, not just "nothing"
    done = wait_idle(client, "w1", op)
    assert done["dast-findings"]["state"] == "synced"
    assert done["asm-assets"]["state"] == "ready" and done["asm-assets"]["owner"] is None                  # still untouched
    assert client.get(f"{B}/findings", params=q, headers=op).json()["total"] == 1

    # with confirmation the remaining source is assigned (audited) and ingested; everything is then up to date
    again = client.post(f"{B}/ingestion/run-all", json={"workspace_id": "w1", "assign_unscoped": True}, headers=op).json()
    assert {b["adapter_id"] for b in again["started"]} == {"asm-assets"}
    done = wait_idle(client, "w1", op)
    assert done["asm-assets"]["state"] == "synced" and done["asm-assets"]["owner"] == "this_workspace"
    last = client.post(f"{B}/ingestion/run-all", json={"workspace_id": "w1", "assign_unscoped": True}, headers=op).json()
    assert last["started"] == [] and all(s["state"] in ("synced", "no_source_data", "source_missing") for s in last["skipped"])   # nothing to do: nothing started


def test_ingest_everything_respects_roles_membership_and_tenancy(client):
    aud, op = H("auditor", "aud1"), H("operator", "op1")
    assert client.get(f"{B}/ingestion/readiness", params={"workspace_id": "w1"}, headers=aud).status_code == 200      # read-only role may look
    assert client.post(f"{B}/ingestion/run-all", json={"workspace_id": "w1"}, headers=aud).status_code == 403          # ... but not ingest
    assert client.get(f"{B}/ingestion/readiness", params={"workspace_id": "w2"}, headers=op).status_code == 403        # not a member of w2
    assert client.post(f"{B}/ingestion/run-all", json={"workspace_id": "w2"}, headers=op).status_code == 403
    assert client.get(f"{B}/ingestion/readiness", params={"workspace_id": "w1"}).status_code == 401
    assert client.post(f"{B}/ingestion/run-all", json={"workspace_id": "w1"}).status_code == 401
    assert client.post(f"{B}/ingestion/run-all", json={"workspace_id": "nope-ws"}, headers=H("admin")).status_code == 404
    # w2 (admin acting) never sees w1's rows as its own: dast rows are workspace-scoped
    w2 = {i["adapter_id"]: i for i in client.get(f"{B}/ingestion/readiness", params={"workspace_id": "w2"}, headers=H("admin")).json()["items"]}
    assert w2["dast-findings"]["source_rows_available"] == 1 and w2["asm-assets"]["source_rows_available"] == 1


def test_every_intelligence_route_declares_auth_and_is_inventoried():
    """Uses the Phase 0 engine on the real repository: no intelligence route may be unauthenticated."""
    eps = [e for e in RepoScanner(ROOT).api_endpoints() if e["path"].startswith(B)]
    assert len(eps) >= 69                                  # 26 core routes + the governance/correlation/risk/graph router (constants imported across modules)
    assert any(e["path"].endswith("/risk/policies") and e["method"] == "POST" and e["permission"] == "SYSTEM_ADMIN" for e in eps)
    assert [f"{e['method']} {e['path']}" for e in eps if not e["auth_required"]] == []
