"""Tenant (workspace) isolation of SSDLC, SaaS intake, discovery jobs, mobile scans and the
command center, exercised through the real routes against SQLite."""
import asyncio
import io

import httpx
import pytest
from fastapi import FastAPI

from siorf.api.auth.dependencies import get_current_user_dependency
from siorf.api.auth.rbac import Permission, TenantScope
from siorf.api.dependencies import get_database
from siorf.api.routers import command_center as cc
from siorf.api.routers import mobile, saas_intake, saas_intake_discovery, ssdlc
from siorf.api.services import saas_intake_service
from siorf.api.services.mobile_service import MobileService, get_mobile_service
from siorf.api.services.recon_service import get_recon_service
from siorf.api.services.saas_intake_discovery_service import (
    SaaSIntakeDiscoveryService,
    get_saas_intake_discovery_service,
)
from siorf.api.services.saas_intake_service import SaaSIntakeService, get_saas_intake_service
from siorf.api.services.ssdlc_service import SSDLCNotFound, SSDLCService, get_ssdlc_service
from siorf.storage.database import Database

# Every permission, but not the admin role: only workspace membership separates these users.
PERMS = [p.value for p in Permission if p is not Permission.SYSTEM_ADMIN]


def _user(user_id, role="operator"):
    return {"user_id": user_id, "username": user_id, "role": role, "permissions": PERMS}


ALICE, BOB, CAROL, ADMIN = _user("alice"), _user("bob"), _user("carol"), _user("root", "admin")
MEMBERS = (("A", "alice"), ("A", "carol"), ("B", "bob"))


class Env:
    async def call(self, user, method, path, workspace="A", header=False, **kwargs):
        self.user = user
        params = dict(kwargs.pop("params", {}))
        headers = {}
        if workspace and header:
            headers["X-Workspace-Id"] = workspace
        elif workspace:
            params["workspace_id"] = workspace
        return await self.client.request(method, "/api/v1" + path, params=params, headers=headers, **kwargs)


def run(tmp_path, monkeypatch, body):
    async def main():
        db = Database(str(tmp_path / "tenants.db"))
        await db.connect()
        env = Env()
        env.db = db
        env.ssdlc, env.intakes = SSDLCService(db), SaaSIntakeService(db)
        env.jobs, env.mobile = SaaSIntakeDiscoveryService(db), MobileService(db)
        monkeypatch.setattr(saas_intake_service, "_saas_intake_service", env.intakes)
        app = FastAPI()
        for module in (ssdlc, saas_intake, saas_intake_discovery, mobile, cc):
            app.include_router(module.router)
        app.dependency_overrides.update({
            get_current_user_dependency: lambda: env.user,
            get_database: lambda: db,
            get_ssdlc_service: lambda: env.ssdlc,
            get_saas_intake_service: lambda: env.intakes,
            get_saas_intake_discovery_service: lambda: env.jobs,
            get_mobile_service: lambda: env.mobile,
            get_recon_service: lambda: object(),
        })
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            env.client = client
            for workspace, user_id in MEMBERS:
                await db.execute(
                    "INSERT INTO workspace_members (workspace_id, user_id, role, joined_at) VALUES (?, ?, ?, ?)",
                    (workspace, user_id, "member", 1.0))
            env.a = await _seed(env, TenantScope("A"), "a")
            env.legacy = await _seed(env, None, "legacy")
            try:
                await body(env)
            finally:
                await db.close()

    asyncio.run(main())


async def _seed(env, scope, tag):
    tenant = scope.workspace_id if scope else None
    intake = (await env.intakes.create_profile({"name": f"intake-{tag}"}, "alice", scope=scope))["id"]
    wid = (await env.ssdlc.create({"name": f"release-{tag}", "intake_id": intake}, "alice", scope))["id"]
    fid = (await env.ssdlc.finding(wid, {"title": f"finding-{tag}", "severity": "high"}, "alice"))["findings"][0]["finding_id"]
    job = f"job-{tag}"
    await env.jobs.save_job(job, intake, "codebase_zip", "x.zip", "running", created_by="alice", tenant_workspace_id=tenant)
    await env.jobs.complete_job(job, {"fields": {"domains": {"suggested": ["found.example.com"]}}})
    scan = f"scan-{tag}"
    await env.mobile.save_scan(scan, "android", "a.apk", "h", {"findings": []}, owner_id="alice", tenant_workspace_id=tenant)
    return {"wid": wid, "fid": fid, "intake": intake, "job": job, "scan": scan}


def _zip():
    return {"file": ("x.zip", io.BytesIO(b"PK\x05\x06" + b"\x00" * 18), "application/zip")}


# (router, method, route template) -> request arguments. ``ids`` names the seeded rows to use.
ID_ROUTES = {
    ("GET", "/ssdlc/compare"): lambda i: {"params": {"base": i["wid"], "head": i["wid"]}},
    ("GET", "/ssdlc/{wid}"): None,
    ("POST", "/ssdlc/{wid}/evidence"): lambda i: {"json": {"phase_id": "design", "control_id": "threat_model", "evidence_type": "doc", "reference": "r"}},
    ("POST", "/ssdlc/{wid}/findings"): lambda i: {"json": {"title": "intruder"}},
    ("PATCH", "/ssdlc/{wid}/findings/{fid}"): lambda i: {"json": {"owner": "intruder"}},
    ("GET", "/ssdlc/{wid}/compliance"): lambda i: {"params": {"format": "csv"}},
    ("GET", "/ssdlc/{wid}/trend"): None,
    ("GET", "/ssdlc/{wid}/summary"): None,
    ("POST", "/ssdlc/{wid}/scans"): lambda i: {"json": {"source": "sast", "scan_id": "s"}},
    ("GET", "/ssdlc/{wid}/release-gate"): None,
    ("POST", "/ssdlc/{wid}/ai-ml/validate"): lambda i: {"json": {"inventory": []}},
    ("POST", "/ssdlc/{wid}/ai-ml/detect-from-sca"): lambda i: {"json": {"scan_id": "s"}},
    ("POST", "/ssdlc/{wid}/ai-ml/analyze-codebase"): lambda i: {"files": _zip()},
    ("POST", "/ssdlc/{wid}/pipeline"): lambda i: {"json": {"target": "x", "modules": ["api-security"]}},
    ("POST", "/ssdlc/{wid}/approvals"): lambda i: {"json": {"decision": "rejected", "reason": "no"}},
    ("POST", "/ssdlc/{wid}/notifications"): lambda i: {"json": {"channel": "email", "destination": "a@example.com"}},
    ("GET", "/ssdlc/{wid}/report"): lambda i: {"params": {"format": "csv"}},
    ("POST", "/ssdlc/{wid}/findings/{fid}/retest/{status}"): lambda i: {"json": {}},
    ("GET", "/saas-intake/{intake_id}"): None,
    ("PUT", "/saas-intake/{intake_id}"): lambda i: {"json": {"name": "stolen"}},
    ("DELETE", "/saas-intake/{intake_id}"): None,
    ("GET", "/saas-intake-discovery/intake/{intake_id}"): None,
    ("GET", "/saas-intake-discovery/{job_id}"): None,
    ("GET", "/saas-intake-discovery/{job_id}/progress"): None,
    ("POST", "/saas-intake-discovery/{job_id}/apply"): lambda i: {"json": {"intake_id": i["intake"], "accepted_fields": {"domains": True}}},
    ("DELETE", "/saas-intake-discovery/{job_id}"): None,
    ("GET", "/mobile/{scan_id}"): None,
    ("GET", "/mobile/{scan_id}/progress"): None,
    ("GET", "/mobile/{scan_id}/export.pdf"): None,
    ("DELETE", "/mobile/{scan_id}"): None,
}
# Routes that list or create: no foreign id, but still membership-checked.
COLLECTION_ROUTES = {
    ("GET", "/ssdlc"): None,
    ("POST", "/ssdlc"): lambda i: {"json": {"name": "new release"}},
    ("GET", "/saas-intake"): None,
    ("POST", "/saas-intake"): lambda i: {"json": {"name": "new"}},
    ("POST", "/saas-intake-discovery/url"): lambda i: {"json": {"target": "example.com", "intake_id": i["intake"]}},
    ("POST", "/saas-intake-discovery/zip"): lambda i: {"files": _zip(), "data": {"intake_id": i["intake"]}},
    ("GET", "/mobile"): None,
    ("POST", "/mobile/analyze/apk"): lambda i: {"files": {"file": ("a.apk", b"x")}},
    ("POST", "/mobile/analyze/ipa"): lambda i: {"files": {"file": ("a.ipa", b"x")}},
}
ALL_ROUTES = {**ID_ROUTES, **COLLECTION_ROUTES}


def _requests(routes, ids):
    for (method, template), arguments in routes.items():
        path = template.replace("{wid}", ids["wid"]).replace("{fid}", ids["fid"]).replace("{status}", "failed")
        path = path.replace("{intake_id}", ids["intake"]).replace("{job_id}", ids["job"]).replace("{scan_id}", ids["scan"])
        yield method, path, arguments(ids) if arguments else {}


async def _snapshot(env):
    tables = ("ssdlc_workspaces", "ssdlc_evidence", "ssdlc_findings", "ssdlc_approvals", "ssdlc_finding_workflow",
              "saas_intake_profiles", "saas_intake_discovery_jobs", "mobile_scans")
    return {t: [dict(r) for r in await env.db.fetchall(f"SELECT * FROM {t}")] for t in tables}


def test_every_scoped_route_is_covered():
    """A route added without a tenant check must be added here, and then pass the tests below."""
    registered = {
        (method, route.path.removeprefix("/api/v1"))
        for module in (ssdlc, saas_intake, saas_intake_discovery, mobile)
        for route in module.router.routes
        for method in route.methods
        if "/mobile/dynamic/" not in route.path  # device actions: admin-only, no stored tenant data
    }
    assert registered == set(ALL_ROUTES)


def test_non_member_is_refused_on_every_route(tmp_path, monkeypatch):
    async def body(env):
        before = await _snapshot(env)
        for header in (False, True):  # fresh arguments each pass: upload streams are consumed
            for method, path, arguments in _requests(ALL_ROUTES, env.a):
                response = await env.call(BOB, method, path, "A", header, **arguments)
                assert response.status_code == 403, (method, path, response.status_code, response.text)
        assert await _snapshot(env) == before

    run(tmp_path, monkeypatch, body)


def test_a_workspace_must_be_named(tmp_path, monkeypatch):
    async def body(env):
        for method, path, arguments in _requests(ALL_ROUTES, env.a):
            response = await env.call(ALICE, method, path, None, **arguments)
            assert response.status_code == 422, (method, path, response.status_code, response.text)
            assert "workspace" in response.text.lower(), (method, path, response.text)

    run(tmp_path, monkeypatch, body)


def test_other_tenants_records_do_not_exist(tmp_path, monkeypatch):
    async def body(env):
        before = await _snapshot(env)
        for method, path, arguments in _requests(ID_ROUTES, env.a):
            response = await env.call(BOB, method, path, "B", **arguments)
            assert response.status_code == 404, (method, path, response.status_code, response.text)
        for path in ("/ssdlc", "/saas-intake", "/mobile"):
            assert (await env.call(BOB, "GET", path, "B")).json() == []
        assert await _snapshot(env) == before

    run(tmp_path, monkeypatch, body)


def test_legacy_rows_are_for_administrators_only(tmp_path, monkeypatch):
    async def body(env):
        for method, path, arguments in _requests(ID_ROUTES, env.legacy):
            response = await env.call(ALICE, method, path, "A", **arguments)
            assert response.status_code == 404, (method, path, response.status_code, response.text)
        for path, key, seeded in (("/ssdlc", "id", "wid"), ("/saas-intake", "id", "intake"), ("/mobile", "scan_id", "scan")):
            assert [r[key] for r in (await env.call(ALICE, "GET", path)).json()] == [env.a[seeded]]
            listed = {r[key] for r in (await env.call(ADMIN, "GET", path)).json()}
            assert listed == {env.a[seeded], env.legacy[seeded]}
            # An administrator acting in another workspace still does not see tenant A's rows there.
            assert {r[key] for r in (await env.call(ADMIN, "GET", path, "B")).json()} == {env.legacy[seeded]}
        ids = env.legacy
        for path in (f"/ssdlc/{ids['wid']}", f"/saas-intake/{ids['intake']}",
                     f"/saas-intake-discovery/{ids['job']}", f"/mobile/{ids['scan']}"):
            assert (await env.call(ADMIN, "GET", path)).status_code == 200, path

    run(tmp_path, monkeypatch, body)


def test_members_use_their_own_tenant(tmp_path, monkeypatch):
    from siorf.reporting import module_report

    # The real renderer writes a screenshots directory, which a read-only checkout cannot hold.
    monkeypatch.setattr(module_report, "build_module_report_pdf", lambda *a, **k: b"%PDF-stub")

    async def body(env):
        for method, path, arguments in _requests(
                {k: v for k, v in ID_ROUTES.items() if k[0] == "GET" and k[1] != "/ssdlc/compare"}, env.a):
            response = await env.call(ALICE, method, path, **arguments)
            assert response.status_code == 200, (method, path, response.status_code, response.text)
        created = (await env.call(BOB, "POST", "/saas-intake", "B", json={"name": "bobs"})).json()
        assert created["tenant_workspace_id"] == "B"
        release = (await env.call(BOB, "POST", "/ssdlc", "B", header=True, json={"name": "bobs", "intake_id": created["id"]})).json()
        assert release["tenant_workspace_id"] == "B"
        assert [w["id"] for w in (await env.call(BOB, "GET", "/ssdlc", "B")).json()] == [release["id"]]
        # Linking another tenant's (or a legacy) intake is refused and creates nothing.
        for intake in (env.a["intake"], env.legacy["intake"]):
            refused = await env.call(BOB, "POST", "/ssdlc", "B", json={"name": "steal", "intake_id": intake})
            assert refused.status_code == 404, refused.text
        assert len(await env.ssdlc.list()) == 3
        # Compare needs both sides inside the tenant.
        for base, head in ((release["id"], env.a["wid"]), (env.a["wid"], release["id"])):
            response = await env.call(BOB, "GET", "/ssdlc/compare", "B", params={"base": base, "head": head})
            assert response.status_code == 404

    run(tmp_path, monkeypatch, body)


def test_discovery_cannot_target_or_apply_across_tenants(tmp_path, monkeypatch):
    async def body(env):
        bobs = (await env.call(BOB, "POST", "/saas-intake", "B", json={"name": "bobs"})).json()["id"]
        for intake in (env.a["intake"], env.legacy["intake"]):
            for path, arguments in (("/saas-intake-discovery/url", {"json": {"target": "example.com", "intake_id": intake}}),
                                    ("/saas-intake-discovery/zip", {"files": _zip(), "data": {"intake_id": intake}})):
                assert (await env.call(BOB, "POST", path, "B", **arguments)).status_code == 404
        await env.jobs.save_job("unbound", None, "codebase_zip", "x.zip", "completed", tenant_workspace_id="B")
        response = await env.call(BOB, "POST", "/saas-intake-discovery/unbound/apply", "B",
                                  json={"intake_id": env.a["intake"], "accepted_fields": {}})
        assert response.status_code == 404
        started = await env.call(BOB, "POST", "/saas-intake-discovery/zip", "B", files=_zip(), data={"intake_id": bobs})
        assert started.status_code == 200, started.text
        assert (await env.jobs.get_job(started.json()["job_id"], scope=TenantScope("B")))["intake_id"] == bobs

    run(tmp_path, monkeypatch, body)


def test_mobile_sharing_never_widens_ownership(tmp_path, monkeypatch):
    async def body(env):
        path = f"/mobile/{env.a['scan']}"
        # Carol is a member of the same workspace but did not upload the scan.
        for method, suffix in (("GET", ""), ("GET", "/progress"), ("GET", "/export.pdf"), ("DELETE", "")):
            assert (await env.call(CAROL, method, path + suffix)).status_code == 404
        assert (await env.call(CAROL, "GET", "/mobile")).json() == []
        # The uploader loses access with the membership, and cannot reach it from another workspace.
        await env.db.execute("INSERT INTO workspace_members (workspace_id, user_id, role, joined_at) VALUES ('B', 'alice', 'member', 1)")
        assert (await env.call(ALICE, "GET", path, "B")).status_code == 404
        await env.db.execute("DELETE FROM workspace_members WHERE workspace_id = 'A' AND user_id = 'alice'")
        assert (await env.call(ALICE, "GET", path, "A")).status_code == 403
        assert (await env.call(ADMIN, "GET", path, "A")).status_code == 200
        uploaded = await env.call(BOB, "POST", "/mobile/analyze/apk", "B", files={"file": ("a.apk", b"x")})
        assert uploaded.status_code == 200, uploaded.text
        assert (await env.mobile.get_scan(uploaded.json()["scan_id"]))["tenant_workspace_id"] == "B"

    run(tmp_path, monkeypatch, body)


def test_linked_records_must_belong_to_the_tenant(tmp_path, monkeypatch):
    async def body(env):
        bob_scope = TenantScope("B")
        bobs = (await env.ssdlc.create({"name": "bobs"}, "bob", bob_scope))["id"]
        await env.db.execute("CREATE TABLE IF NOT EXISTS cg_campaigns (campaign_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, name TEXT, objectives TEXT, status TEXT, created_by TEXT, created_at REAL, updated_at REAL, version INTEGER)")
        await env.db.execute("INSERT INTO cg_campaigns (campaign_id, workspace_id, name, objectives, status, created_by, created_at, updated_at, version) VALUES ('c-a', 'A', 'c', '[]', 'active', 'alice', 1, 1, 1)")
        configs = {"from-release": {"ssdlc_workspace_id": env.a["wid"]}, "from-campaign": {"campaign_id": "c-a"},
                   "from-legacy": {"ssdlc_workspace_id": env.legacy["wid"]}}

        async def load(source, scan_id):
            return {"status": "completed", "module_id": "api-security", "target": "https://app.example.com", "created_at": 9e9,
                    "config": configs[scan_id], "results": {"findings": [{"title": "secret of tenant A", "severity": "high"}]}}

        monkeypatch.setattr(env.ssdlc, "_load_scan", load)
        for scan_id in configs:
            response = await env.call(BOB, "POST", f"/ssdlc/{bobs}/scans", "B", json={"source": "scanner_module", "scan_id": scan_id})
            assert response.status_code == 404, (scan_id, response.text)
        assert (await env.ssdlc.detail(bobs))["findings"] == []
        own = await env.call(ALICE, "POST", f"/ssdlc/{env.a['wid']}/scans", json={"source": "scanner_module", "scan_id": "from-campaign"})
        assert own.status_code == 200, own.text
        # A retest cannot read another tenant's run either.
        fid = (await env.ssdlc.finding(bobs, {"title": "x", "severity": "high", "mappings": {
            "source": "scanner_module", "scan_id": "gone", "target": "https://app.example.com", "module_id": "api-security"}}, "bob"))["findings"][0]["finding_id"]
        with pytest.raises(SSDLCNotFound):
            await env.ssdlc.retest(bobs, fid, "passed", "bob", "scanner_module", "from-release", bob_scope)
        # A pipeline never runs from another tenant's intake, even if a row links one.
        await env.db.execute("UPDATE ssdlc_workspaces SET intake_id = ? WHERE workspace_id = ?", (env.a["intake"], bobs))
        response = await env.call(BOB, "POST", f"/ssdlc/{bobs}/pipeline", "B", json={"target": "x", "modules": ["security-headers"]})
        assert response.status_code in (403, 409), response.text
        with pytest.raises(ValueError, match="does not belong"):
            await env.ssdlc.pipeline_plan(bobs, "x", ["security-headers"], {}, "bob", bob_scope)

    run(tmp_path, monkeypatch, body)


def test_command_center_scopes_to_caller_and_workspace(tmp_path, monkeypatch):
    seen = {}

    class Scans:
        async def list_scans(self, **kwargs):
            seen["dast"] = (kwargs["requesting_user"]["user_id"], kwargs["workspace_id"])
            return [], 0

    class Binary:
        async def list_analyses(self, **kwargs):
            seen["binary"] = kwargs.get("uploaded_by")
            return []

    class Purple:
        async def list_runs(self, **kwargs):
            seen["purple"] = kwargs.get("viewer")
            return []

    async def body(env):
        from siorf.api.routers import binary_analysis
        from siorf.api.services import purple_team_service

        async def provide(value):
            return value

        monkeypatch.setattr(cc, "_scan_service", Scans())
        monkeypatch.setattr(binary_analysis, "get_binary_analysis_service", lambda: provide(Binary()))
        monkeypatch.setattr(purple_team_service, "get_purple_team_service", lambda: provide(Purple()))
        monkeypatch.setattr(mobile, "get_mobile_service", lambda: provide(env.mobile))

        zones = (await env.call(ALICE, "GET", "/command-center/overview", "A")).json()["zones"]
        assert seen == {"dast": ("alice", "A"), "binary": "alice", "purple": "alice"}
        assert zones["mobile"]["total"] == 1
        assert (await env.call(CAROL, "GET", "/command-center/overview", "A")).json()["zones"]["mobile"]["total"] == 0
        assert (await env.call(ALICE, "GET", "/command-center/overview", None)).json()["zones"]["mobile"]["total"] == 1
        assert seen["dast"] == ("alice", None)
        assert (await env.call(BOB, "GET", "/command-center/overview", "A")).status_code == 403
        assert (await env.call(ADMIN, "GET", "/command-center/overview", None)).json()["zones"]["mobile"]["total"] == 2
        assert seen["binary"] is None and seen["purple"] is None

    run(tmp_path, monkeypatch, body)
