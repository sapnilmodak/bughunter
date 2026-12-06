import json

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from siorf.api.auth.dependencies import get_current_user_dependency
from siorf.api.auth.rbac import Permission
from siorf.api.routers import feed_intel
from siorf.intel.feed_manager import FeedIntelManager, FeedIntelStore


def test_public_advisories_page_filters_and_projects(tmp_path):
    snapshot = tmp_path / "intel.json"
    kev = {"id": "CVE-2024-0001", "sources": ["cisa_kev"], "kev": True,
           "kev_added": "2025-05-01", "references": ["https://example.test"]}
    snapshot.write_text(json.dumps({"records": {
        kev["id"]: kev,
        "CVE-2024-9999": kev,
        "CVE-2024-0002": {"id": "CVE-2024-0002", "sources": ["nvd_recent"], "published": "2024-01-01"},
        "CVE-2024-0003": {"id": "CVE-2024-0003", "sources": ["cisa_kev", "custom_json"]},
    }}), encoding="utf-8")
    store = FeedIntelStore(str(snapshot))
    first = store.public_advisories(limit=1, offset=0)
    assert first["snapshot_at"] == snapshot.stat().st_mtime
    assert first["total"] == 2
    assert first["items"] == [{key: value for key, value in kev.items() if key != "references"}]
    assert store.public_advisories(1, 1)["items"][0]["id"] == "CVE-2024-0002"
    assert store.public_advisories(10, 0, kev_only=True)["total"] == 1


def test_ghsa_id_finds_the_cve_keyed_record(tmp_path):
    manager = FeedIntelManager({"root_dir": str(tmp_path)})
    records = {}
    manager._merge(records, "CVE-2024-0007", {"id": "CVE-2024-0007", "aliases": ["GHSA-AAAA-BBBB-CCCC", "CVE-2024-0007"], "sources": ["osv_all"]})
    snapshot = tmp_path / "intel.json"
    snapshot.write_text(json.dumps({"records": records}), encoding="utf-8")
    store = FeedIntelStore(str(snapshot))
    assert [r["id"] for r in store.lookup_many(["ghsa-aaaa-bbbb-cccc"])] == ["CVE-2024-0007"]
    assert len(store.lookup_many(["CVE-2024-0007", "GHSA-AAAA-BBBB-CCCC"])) == 1
    assert store.lookup_many(["GHSA-0000-0000-0000"]) == []


@pytest.mark.asyncio
async def test_source_failure_keeps_last_good_snapshot(tmp_path, monkeypatch):
    manager = FeedIntelManager({"root_dir": str(tmp_path), "sync_enabled": True})

    async def fetch_catalog(*args):
        return {"vulnerabilities": [{"cveID": "CVE-2024-0001", "dateAdded": "2025-05-01"}]}

    monkeypatch.setattr(manager, "_fetch_json", fetch_catalog)
    assert (await manager.sync())["records"] == 1
    previous = manager.normalized_path.read_bytes()

    async def fetch_invalid_catalog(*args):
        return {}

    monkeypatch.setattr(manager, "_fetch_json", fetch_invalid_catalog)
    assert "reason" in await manager.sync()
    assert manager.normalized_path.read_bytes() == previous


def test_feed_api_uses_existing_permission_and_snapshot(tmp_path, monkeypatch):
    config = {"root_dir": str(tmp_path)}
    monkeypatch.setattr(feed_intel, "_feed_config", lambda: config)
    manager = FeedIntelManager(config)
    manager.normalized_path.parent.mkdir(parents=True)
    cve = "CVE-2024-0001"
    manager.normalized_path.write_text(json.dumps({"records": {
        cve: {"id": cve, "sources": ["cisa_kev"], "kev": True},
    }}), encoding="utf-8")
    app = FastAPI()
    app.include_router(feed_intel.router)
    app.dependency_overrides[get_current_user_dependency] = lambda: {"permissions": []}
    with TestClient(app) as client:
        path = "/api/v1/feed-intel/advisories"
        assert client.get(path).status_code == 403
        app.dependency_overrides[get_current_user_dependency] = lambda: {
            "permissions": [Permission.EXPLOITDB_READ.value],
        }
        assert client.get(path, params={"limit": 51}).status_code == 422
        response = client.get(path, params={"kev_only": True})
        assert response.status_code == 200
        assert response.json()["items"][0]["id"] == cve
        lookup = client.post("/api/v1/feed-intel/lookup", json={"ids": [cve]})
        assert lookup.json()["records"][0]["id"] == cve


def test_manual_sync_rejects_unconfigured_custom_urls(monkeypatch):
    monkeypatch.setattr(feed_intel, "_feed_config", lambda: {
        "custom_json_urls": ["https://configured.example/advisories.json"],
    })
    app = FastAPI()
    app.include_router(feed_intel.router)
    app.dependency_overrides[get_current_user_dependency] = lambda: {
        "permissions": [Permission.EXPLOITDB_SYNC.value],
    }
    with TestClient(app) as client:
        response = client.post("/api/v1/feed-intel/sync", json={
            "custom_json_urls": ["https://unconfigured.example/advisories.json"],
        })
        assert response.status_code == 422


def test_advisory_range_check_requires_exact_cpe_and_respects_exclusive_bounds(tmp_path, monkeypatch):
    config = {"root_dir": str(tmp_path)}
    monkeypatch.setattr(feed_intel, "_feed_config", lambda: config)
    manager = FeedIntelManager(config)
    manager.normalized_path.parent.mkdir(parents=True)
    cve = "CVE-2024-0001"
    manager.normalized_path.write_text(json.dumps({"records": {cve: {
        "id": cve, "sources": ["nvd_recent"], "cpe_matches": [{
            "criteria": "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*",
            "vulnerable": True, "version_start_excluding": "1.0", "version_end_excluding": "2.0",
        }],
    }}}), encoding="utf-8")
    app = FastAPI()
    app.include_router(feed_intel.router)
    app.dependency_overrides[get_current_user_dependency] = lambda: {
        "permissions": [Permission.EXPLOITDB_READ.value],
    }
    with TestClient(app) as client:
        path = "/api/v1/feed-intel/advisory-range-check"
        body = {"cve_id": cve, "product_cpe": "cpe:2.3:a:vendor:product", "version": "1.5"}
        assert client.post(path, json=body).json()["status"] == "candidate"
        for version in ("1.0", "2.0"):
            assert client.post(path, json={**body, "version": version}).json()["status"] == "no_supported_match"
        different_vendor = {**body, "product_cpe": "cpe:2.3:a:other:product"}
        assert client.post(path, json=different_vendor).json()["status"] == "no_supported_match"
        assert client.post(path, json={**body, "version": "1.5-beta"}).status_code == 422
