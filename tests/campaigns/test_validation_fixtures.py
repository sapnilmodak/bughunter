import hashlib
import json

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

from siorf.api.auth.dependencies import get_current_user_dependency
from siorf.api.dependencies import get_database
from siorf.api.routers.campaigns import get_service, router as campaigns_router
from siorf.api.routers.payloads import router
from siorf.api.routers.intelligence import router as intelligence_router
from siorf.storage.exploitdb_repository import ExploitDBRepository
from tests.reasoning.conftest import put_asset, put_finding


@pytest.mark.asyncio
async def test_validation_fixture_generation_and_storage(db, svc):
    app = FastAPI()
    app.include_router(router)
    app.include_router(campaigns_router)
    permissions = []
    app.dependency_overrides[get_current_user_dependency] = lambda: {
        "user_id": "op", "role": "operator", "permissions": permissions,
    }
    app.dependency_overrides[get_database] = lambda: db
    app.dependency_overrides[get_service] = lambda: svc
    path = "/api/v1/security-artifacts/validation-fixtures/generate"
    body = {"kind": "network", "objective": "Exercise the synthetic parser", "expected_detection": "match"}
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        assert (await client.post(path, params={"workspace_id": "w1"}, json=body)).status_code == 403
        permissions.append("evidence:write")
        assert (await client.post(path, params={"workspace_id": "w2"}, json=body)).status_code == 403
        assert (await client.post(path, params={"workspace_id": "w1"}, json={**body, "payload": "arbitrary"})).status_code == 422
        assert (await client.post(path, params={"workspace_id": "w1"},
                                  json={**body, "kind": "detection_negative"})).status_code == 422
        response = await client.post(path, params={"workspace_id": "w1"}, json=body)
        assert response.status_code == 201, response.text
        permissions.append("evidence:read")
        verify_path = f"/api/v1/campaigns/evidence/{response.json()['evidence_id']}/verify"
        list_path = "/api/v1/security-artifacts/validation-fixtures"
        inventory = await client.get(list_path, params={"workspace_id": "w1", "limit": 1})
        assert inventory.status_code == 200
        assert inventory.json()["items"][0]["artifact_id"] == response.json()["evidence_id"]
        assert (await client.get(list_path, params={"workspace_id": "w2"})).status_code == 403
        upload = "/api/v1/campaigns/evidence/upload"
        assert (await client.post(upload, params={"workspace_id": "w1"},
                                  data={"kind": "validation_fixture"}, files={"file": ("example.json", "{}")})).status_code == 422
        version_path = f"/api/v1/campaigns/evidence/{response.json()['evidence_id']}/versions"
        assert (await client.post(version_path, params={"workspace_id": "w1"},
                                  files={"file": ("example.json", "{}")})).status_code == 422
        verified = await client.post(verify_path, params={"workspace_id": "w1"})
        assert verified.status_code == 200
        assert verified.json()["status"] == "ok"
        assert (await client.post(verify_path, params={"workspace_id": "w2"})).status_code == 403
        lines = await client.post(path, params={"workspace_id": "w1"}, json={
            **body, "kind": "detection_negative", "expected_detection": "no_match",
            "output_format": "jsonl", "platform": "linux", "architecture": "arm64",
            "attack_technique": "T1059.001",
        })
        assert lines.status_code == 201, lines.text
        fixture = lines.json()
        assert fixture["filename"].endswith(".jsonl")
        assert fixture["artifact"].endswith("\n")
        assert json.loads(fixture["artifact"])["event"]["marker"] == "ANAVESHAK_SYNTHETIC_CONTROL"
        assert fixture["manifest"]["source_references"] == ["https://attack.mitre.org/techniques/T1059/001/"]
        assert fixture["manifest"]["architecture"] == "arm64"
        assert hashlib.sha256(fixture["artifact"].encode("ascii")).hexdigest() == fixture["sha256"]
    assert response.status_code == 201, response.text
    result = response.json()
    content = result["artifact"].encode("ascii")
    assert json.loads(content)["event"]["synthetic"] is True
    assert hashlib.sha256(content).hexdigest() == result["sha256"]
    stored = await db.fetchone("SELECT sha256, storage_key FROM cg_artifact_versions WHERE artifact_id=? AND workspace_id=?",
                               (result["evidence_id"], "w1"))
    assert stored["sha256"] == result["sha256"]
    assert svc.store.get(stored["storage_key"]) == content
    custody = await db.fetchone("SELECT action FROM cg_custody WHERE artifact_id=? AND correlation_id=? AND action=?",
                                (result["evidence_id"], result["audit_correlation_id"], "verified"))
    assert custody["action"] == "verified"


@pytest.mark.asyncio
async def test_advisory_observations_use_exact_cve_and_workspace(db):
    app = FastAPI()
    app.include_router(intelligence_router)
    app.dependency_overrides[get_current_user_dependency] = lambda: {
        "user_id": "op", "role": "operator", "permissions": ["intelligence:read"],
    }
    app.dependency_overrides[get_database] = lambda: db
    cve = "CVE-2024-1234"
    for workspace, identifier, reference in (("w1", "one", cve), ("w1", "two", cve + "5"), ("w2", "three", cve)):
        await put_asset(db, workspace, "asset-" + identifier, "host", identifier, identifier)
        await put_finding(db, workspace, identifier, "asset-" + identifier, identifier, 22)
        await db.execute("INSERT INTO ic_finding_refs (ref_id,finding_id,workspace_id,ref_type,ref_value) VALUES (?,?,?,?,?)",
                         ("cve-" + identifier, identifier, workspace, "CVE", reference))
    path = f"/api/v1/intelligence/advisories/{cve}/observations"
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        result = await client.get(path, params={"workspace_id": "w1"})
        assert result.status_code == 200
        assert [row["finding_id"] for row in result.json()["items"]] == ["one"]
        assert (await client.get(path, params={"workspace_id": "w2"})).status_code == 403


@pytest.mark.asyncio
async def test_public_reference_endpoint_returns_only_projected_metadata(db):
    repo = ExploitDBRepository(db)
    cve = "CVE-2024-1234"
    await repo.upsert_entries([
        {"edb_id": "1", "title": "Public advisory reference", "cve_ids": [cve], "script_content": "sentinel"},
        {"edb_id": "2", "title": "Different identifier", "cve_ids": [cve + "5"]},
    ])
    app = FastAPI()
    app.include_router(intelligence_router)
    permissions = []
    app.dependency_overrides[get_current_user_dependency] = lambda: {"permissions": permissions}
    app.dependency_overrides[get_database] = lambda: db
    path = f"/api/v1/intelligence/advisories/{cve}/public-references"
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        assert (await client.get(path)).status_code == 403
        permissions.append("exploitdb:read")
        response = await client.get(path)
        assert response.status_code == 200
        assert response.json()["items"] == [{
            "edb_id": "1", "title": "Public advisory reference", "platform": None, "published_date": None,
        }]
