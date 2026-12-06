"""HTTP tests for /api/v1/attack-intelligence (new reference routes beside the existing OOB routes) and /api/v1/purple-team/{mappings,threat-profiles}: real permissions, workspace membership,
tenant isolation, validation. Only authentication is a header-driven fake."""
import shutil

import pytest

try:
    import siorf.api.routers.attack_reference  # noqa: F401
except ImportError as _e:
    pytest.skip(f"needs the API stack: {_e}", allow_module_level=True)
from fastapi import FastAPI, Header, HTTPException
from fastapi.testclient import TestClient

from siorf.api.auth import dependencies as auth_deps
from siorf.api.auth.rbac import ROLE_PERMISSIONS, Role
from siorf.api.dependencies import get_database
from siorf.api.routers import attack_intelligence as oob_router
from siorf.api.routers import attack_reference as ar
from siorf.api.routers import campaigns as cr
from siorf.purpleops.attack.service import AttackIntelligenceService
from siorf.purpleops.mapping import MappingService
from siorf.purpleops.threats import ThreatProfileService
from siorf.storage.database import Database
from tests.purpleops.conftest import MemorySource

H = lambda role, user: {"X-Test-Role": role, "X-Test-User": user}            # noqa: E731
ADM, OPR, OPR2, AUD, VIEW, W2 = H("admin", "lead"), H("operator", "op"), H("operator", "op2"), H("auditor", "aud"), H("viewer", "obs"), H("operator", "w2user")
Q = {"workspace_id": "w1"}
A, T = "/api/v1/attack-intelligence", "/api/v1/purple-team"


@pytest.fixture
def client(tmp_path, template_db):
    holder = {}

    async def fake_user(x_test_role: str = Header(None), x_test_user: str = Header(None)):
        if not x_test_role:
            raise HTTPException(401, "Not authenticated")
        return {"user_id": x_test_user, "role": x_test_role, "permissions": [p.value for p in ROLE_PERMISSIONS[Role(x_test_role)]]}

    async def fake_db():
        if "db" not in holder:
            p = str(tmp_path / "pxapi.db")
            shutil.copy(template_db, p)
            d = Database(p)
            await d.connect()
            for ws, u, r in (("w1", "lead", "admin"), ("w1", "op", "operator"), ("w1", "op2", "operator"), ("w1", "aud", "auditor"), ("w1", "obs", "viewer"), ("w2", "w2user", "operator")):
                await d.execute("INSERT OR IGNORE INTO users (user_id,username,password_hash,role,active,metadata,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?)", (u, u, "x", r, 1, "{}", 1.0, 1.0))
                await d.execute("INSERT OR IGNORE INTO workspace_members VALUES (?,?,?,1.0)", (ws, u, r))
            src = MemorySource()
            src.add("1.0")
            attack = AttackIntelligenceService(d, source=src)
            ar._cache[id(d)] = (attack, MappingService(d, attack), ThreatProfileService(d, attack))
            holder["db"] = d
        return holder["db"]

    cr._hits.clear()
    ar._cache.clear()
    app = FastAPI()
    app.include_router(oob_router.router)
    app.include_router(ar.router)
    app.include_router(ar.tenant)
    app.dependency_overrides[auth_deps.get_current_user_dependency] = fake_user
    app.dependency_overrides[get_database] = fake_db
    with TestClient(app) as c:
        c.portal.call(fake_db)
        yield c


def test_permissions_and_sync_flow(client):
    assert client.get(f"{A}/techniques").status_code == 401
    assert client.get(f"{A}/techniques", headers=VIEW).status_code == 403
    assert client.get(f"{A}/techniques", headers=AUD).status_code == 404, "nothing loaded yet"
    for h in (OPR, AUD, VIEW):
        assert client.post(f"{A}/sync", json={}, headers=h).status_code == 403
    r = client.post(f"{A}/sync", json={"domain": "enterprise-attack"}, headers=ADM)
    assert r.status_code == 200 and r.json()["outcome"] == "imported" and "mapping_revalidation" in r.json(), r.text
    assert client.get(f"{A}/techniques", headers=AUD).json()["total"] == 4
    assert client.get(f"{A}/techniques/T9001", headers=OPR).json()["subtechniques"]
    for p in ("tactics", "groups", "campaigns", "datasets", "entities/G9001"):
        assert client.get(f"{A}/{p}", headers=AUD).status_code == 200, p
    assert client.get(f"{A}/diff", params={"from_version": "1.0", "to_version": "1.0"}, headers=AUD).status_code == 200
    assert client.post(f"{A}/sync", json={"version": "../../x"}, headers=ADM).status_code == 422
    assert client.post(f"{A}/sync", json={"domain": "other"}, headers=ADM).status_code == 422
    assert client.get(f"{A}/techniques", params={"limit": 100000}, headers=AUD).status_code == 422


def test_existing_oob_routes_are_untouched(client):
    assert client.get(f"{A}/oob/status", headers=OPR).status_code == 200
    assert client.get(f"{A}/ml/features", headers=OPR).status_code == 200


def test_mappings_and_profiles_are_tenant_scoped_and_review_needs_two_people(client):
    client.post(f"{A}/sync", json={}, headers=ADM)
    body = {"subject_kind": "detection_rule", "subject_id": "r1", "technique_id": "T9001"}
    assert client.post(f"{T}/mappings", json=body, headers=AUD, params=Q).status_code == 403
    r = client.post(f"{T}/mappings", json=body, headers=OPR, params=Q)
    assert r.status_code == 201, r.text
    mid = r.json()["mapping_id"]
    review = {"decision": "verify", "methodology": "read the rule", "evidence": [{"note": "rule r1"}]}
    assert client.post(f"{T}/mappings/{mid}/review", json=review, headers=OPR, params=Q).status_code == 403
    assert client.post(f"{T}/mappings/{mid}/review", json=review, headers=OPR2, params=Q).json()["status"] == "verified"
    assert client.post(f"{T}/mappings", json={**body, "technique_id": "' OR 1=1"}, headers=OPR, params=Q).status_code == 422
    p = client.post(f"{T}/threat-profiles", json={"name": "p1", "group_ids": ["G9001"]}, headers=OPR, params=Q)
    assert p.status_code == 201, p.text
    pid = p.json()["profile_id"]
    assert client.get(f"{T}/threat-profiles/{pid}/assessment", headers=AUD, params=Q).json()["technique_total"] == 2
    q2 = {"workspace_id": "w2"}
    assert client.get(f"{T}/mappings/{mid}", headers=W2, params=q2).status_code == 404
    assert client.get(f"{T}/threat-profiles/{pid}", headers=W2, params=q2).status_code == 404
    assert client.get(f"{T}/mappings", headers=W2, params=q2).json()["total"] == 0
    assert client.get(f"{T}/mappings", headers=W2, params=Q).status_code in (403, 404), "w2 user cannot read w1"
