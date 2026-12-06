import json
import textwrap

import pytest

from siorf.platform_audit import api_check
from siorf.platform_audit.scanner import RepoScanner
from siorf.platform_audit.service import PlatformAuditService


def w(root, rel, text):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(textwrap.dedent(text), encoding="utf-8")


@pytest.fixture
def repo(tmp_path):
    r = tmp_path / "repo"
    w(r, "siorf/api/routers/items.py", '''
        from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
        from pydantic import BaseModel
        from siorf.api.services.item_service import ItemService

        router = APIRouter(prefix="/api/v1/items")
        READ = Depends(require_permission(Permission.SCANS_READ))

        class ItemCreate(BaseModel):
            name: str
            qty: int = 1

        @router.get("")
        async def list_items(user=READ, limit: int = Query(10, ge=1, le=100), q: str = None): ...

        @router.post("", response_model=dict, responses={409: {"description": "dup"}})
        async def create_item(body: ItemCreate, user=READ):
            if not body.name:
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="x")

        @router.get("/{item_id}")
        async def get_item(item_id: str, request: Request, user=READ):
            raise HTTPException(status_code=404, detail="nope")

        @router.get("/untyped")
        async def untyped(a, b=1): ...
    ''')
    w(r, "siorf/api/services/item_service.py", 'SQL = "SELECT * FROM widgets WHERE id = ?"\n')
    w(r, "siorf/storage/db.py", 'S = "CREATE TABLE IF NOT EXISTS widgets (id TEXT PRIMARY KEY, name TEXT)"\n')
    w(r, "frontend/lib/api/items.ts", '''
        import { apiClient } from './client';
        export const itemsApi = {
          list: (params?: Q) => apiClient.get<Page<Item>>('/items', { params }),
          create: (d: Item) => apiClient.post<Item>('/items', d),
          get: (id: string) => apiClient.get<Item>(`/items/${id}`),
        };
    ''')
    w(r, "frontend/app/(dashboard)/items/page.tsx", "import { itemsApi } from '@/lib/api/items';\nexport default function P(){return null}\n")
    w(r, "tests/test_items.py", 'def test_x(client):\n    client.get("/api/v1/items/123")\n    client.get(f"/api/v1/other/{x}/y")\n')
    return r


def by_handler(eps):
    return {e["handler"]: e for e in eps}


def test_request_response_error_and_validation_extraction(repo):
    e = by_handler(RepoScanner(repo).api_endpoints())
    lst = e["list_items"]
    assert lst["validation"] == "constrained_params"
    assert {(p["name"], p["in"]) for p in lst["request_schema"]["params"]} == {("limit", "query"), ("q", "query")}   # 'user' (Depends alias) excluded
    cr = e["create_item"]
    assert cr["validation"] == "pydantic_body" and cr["request_schema"]["body_model"] == "ItemCreate"
    assert cr["request_schema"]["body_fields"] == ["name", "qty"]
    assert cr["response_model"] == "dict" and cr["documented_error_codes"] == [409] and cr["raised_error_codes"] == [400]
    g = e["get_item"]
    assert [(p["name"], p["in"]) for p in g["request_schema"]["params"]] == [("item_id", "path")]                    # Request excluded
    assert g["raised_error_codes"] == [404] and g["validation"] == "typed_params"
    assert e["untyped"]["validation"] == "none"


def test_frontend_call_sites_resolve_including_template_params(repo):
    sc = RepoScanner(repo)
    calls = sc.frontend_api_calls()
    assert [(c["method"], c["segments"]) for c in calls] == [("GET", ["items"]), ("POST", ["items"]), ("GET", ["items", "{}"])]
    assert all(c["client"] == "frontend/lib/api/items.ts" for c in calls)


def test_test_references_match_by_route_shape_not_substring(repo):
    sc = RepoScanner(repo)
    refs = sc.test_path_refs()
    detail = sc._segments("/api/v1/items/{item_id}")
    assert any(sc._same_route(detail, t["segments"]) for t in refs)                  # '/api/v1/items/123'
    assert not any(sc._same_route(sc._segments("/api/v1/items"), t["segments"]) for t in refs)


def test_table_usage_follows_service_imports(repo):
    sc = RepoScanner(repo)
    use = sc.table_usage({"widgets", "other"}, ["siorf/api/routers/items.py"])
    assert [(u["router_file"], u["table"], u["via"]) for u in use] == [("siorf/api/routers/items.py", "widgets", "siorf/api/services/item_service.py")]


@pytest.mark.asyncio
async def test_api_detail_links_consumers_tables_and_tests(db, repo):
    svc = PlatformAuditService(db, repo)
    run = await svc.create_run("u")
    await svc.start_run(run["run_id"], "u")
    await svc.wait(run["run_id"])
    apis = (await svc.list_apis(run["run_id"], "item_id", None, None, 5, 0, "path", False))["items"]
    d = await svc.get_api(apis[0]["api_id"])
    assert d["data"]["frontend_consumers"][0]["client"] == "frontend/lib/api/items.ts"
    assert d["frontend_modules"] == ["items"]
    assert [x["table"] for x in d["database_dependencies"]] == ["widgets"] and d["database_dependencies"][0]["basis"] == "INFERRED_RELATIONSHIP"
    assert d["data"]["test_references"]["count"] == 1 and d["data"]["raised_error_codes"] == [404]
    assert d["evidence"] and d["evidence"][0]["sha256"]


# ---- controlled API check ---------------------------------------------------
@pytest.fixture
def app():
    from fastapi import FastAPI, Header, HTTPException
    a = FastAPI()
    a.state.hits = {"GET": 0, "POST": 0}

    @a.get("/api/v1/secure")
    async def secure(authorization: str = Header(None)):
        a.state.hits["GET"] += 1
        if authorization != "Bearer good":
            raise HTTPException(401, "no")
        return {"password": "SECRET-VALUE-123", "items": [1, 2]}

    @a.get("/api/v1/open")
    async def open_():
        return {"ok": True}

    @a.post("/api/v1/mutate")
    async def mutate():
        a.state.hits["POST"] += 1
        return {}
    return a


def test_eligibility_rules():
    ok = lambda m, p: api_check.eligibility({"method": m, "path": p})[0]  # noqa: E731
    assert ok("GET", "/api/v1/things")
    assert not ok("POST", "/api/v1/things") and not ok("DELETE", "/api/v1/things") and not ok("PUT", "/api/v1/things")
    assert not ok("GET", "/api/v1/things/{id}") and not ok("GET", "/internal/things")
    assert not ok("GET", "/api/v1/platform-audit/runs") and not ok("GET", "/api/v1/reports/export") and not ok("GET", "/api/v1/x/download")


@pytest.mark.asyncio
async def test_check_reports_status_and_key_names_but_never_values(app):
    api = {"method": "GET", "path": "/api/v1/secure", "auth_required": 1, "data": {}}
    res = await api_check.run_check(app, api, {"authorization": "Bearer good", "x-evil": "dropped"})
    assert res["unauthenticated_probe"]["status"] == 401 and res["unauthenticated_probe"]["rejected"] is True
    assert res["authenticated_probe"]["status"] == 200 and res["authenticated_probe"]["json_top_level_keys"] == ["items", "password"]
    assert res["contract_ok"] is True and app.state.hits["GET"] == 2
    assert "SECRET-VALUE-123" not in json.dumps(res)                      # values never leave the probe


@pytest.mark.asyncio
async def test_check_flags_declared_auth_that_is_not_enforced(app):
    api = {"method": "GET", "path": "/api/v1/open", "auth_required": 1, "data": {}}
    res = await api_check.run_check(app, api, {})
    assert res["contract_ok"] is False and any("anonymous request returned HTTP 200" in o for o in res["observations"])
    undeclared = await api_check.run_check(app, {**api, "auth_required": 0}, {})
    assert any("intentionally public" in o for o in undeclared["observations"])


@pytest.mark.asyncio
async def test_check_never_calls_mutating_endpoints(app):
    res = await api_check.run_check(app, {"method": "POST", "path": "/api/v1/mutate", "auth_required": 0, "data": {}}, {})
    assert res["eligible"] is False and app.state.hits["POST"] == 0
