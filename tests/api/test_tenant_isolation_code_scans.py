"""Tenant (workspace) isolation of the stored code scans (SAST, SCA, secrets, container, CSPM, code
audit), the features that read them (scan diff, evidence pack, SSDLC, command center) and the
assignment of records created before isolation. Exercised through the real routes against SQLite."""
import asyncio
import io
import zipfile

import httpx
import pytest
from fastapi import FastAPI

import siorf.api.services.code_audit_service as code_audit_services
import siorf.api.services.container_service as container_services
import siorf.api.services.cspm_service as cspm_services
import siorf.api.services.sast_service as sast_services
import siorf.api.services.sca_service as sca_services
import siorf.api.services.scan_diff_service as scan_diff_services
import siorf.api.services.secrets_service as secrets_services
from siorf.api.auth.dependencies import get_current_user_dependency
from siorf.api.auth.rbac import Permission, TenantScope
from siorf.api.dependencies import get_database
from siorf.api.routers import audits, code_audit, command_center as cc, container, cspm, sast, sca, scan_diff
from siorf.api.routers import secrets, ssdlc, tenant_assignment
from siorf.api.services.audit_service import get_audit_service
from siorf.api.services.ssdlc_service import SSDLCNotFound, SSDLCService, get_ssdlc_service
from siorf.api.services.tenant_assignment_service import (
    TYPES,
    TenantAssignmentService,
    get_tenant_assignment_service,
)
from siorf.storage.database import Database

# Every permission, but not the admin role: only workspace membership separates these users.
PERMS = [p.value for p in Permission if p is not Permission.SYSTEM_ADMIN]


def _user(user_id, role="operator"):
    return {"user_id": user_id, "username": user_id, "role": role, "permissions": PERMS}


ALICE, BOB, NOBODY, ADMIN = _user("alice"), _user("bob"), _user("nobody"), _user("root", "admin")
MEMBERS = (("A", "alice"), ("B", "bob"))
SECRET = "tenant-a-only-finding"
FINDING = {"rule_id": SECRET, "file": "a.py", "line": 3, "severity": "high", "title": SECRET,
           "vulnerability_id": "GHSA-A", "package": "torch", "manifest_file": "requirements.txt"}

# module -> (service module, factory name, record id key, assignment type, SSDLC source, scan_mode)
MODULES = {
    "sast": (sast_services, "sast", "scan_id", "sast_scan", "sast", None),
    "sca": (sca_services, "sca", "scan_id", "sca_scan", "sca", None),
    "secrets": (secrets_services, "secrets", "scan_id", "secrets_scan", "secrets", None),
    "container": (container_services, "container", "scan_id", "container_scan", "container", "dockerfile"),
    "cspm": (cspm_services, "cspm", "scan_id", "cspm_scan", None, "terraform"),
    "code-audit": (code_audit_services, "code_audit", "audit_id", "code_audit", None, None),
}
CLASSES = {"sast": "SASTService", "sca": "SCAService", "secrets": "SecretsService",
           "container": "ContainerService", "cspm": "CSPMService", "code-audit": "CodeAuditService"}


class Env:
    async def call(self, user, method, path, workspace="A", **kwargs):
        self.user = user
        params = dict(kwargs.pop("params", {}))
        if workspace:
            params["workspace_id"] = workspace
        return await self.client.request(method, "/api/v1" + path, params=params, **kwargs)

    async def save(self, module, record_id, tenant, path="app.zip", findings=(FINDING,), status="completed"):
        service = self.services[module]
        results = {"findings": list(findings), "manifests_parsed": ["requirements.txt"]}
        if module == "container":
            results = {"dockerfile_findings": list(findings), "scan_mode": "dockerfile"}
        extra = {"scan_mode": MODULES[module][5]} if MODULES[module][5] else {}
        save = service.save_audit if module == "code-audit" else service.save_scan
        await save(**{MODULES[module][2]: record_id}, file_path=path, file_hash=f"hash-{record_id}",
                   results=results, status=status, tenant_workspace_id=tenant, **extra)
        return record_id

    async def row(self, module, record_id):
        service = self.services[module]
        get = service.get_audit if module == "code-audit" else service.get_scan
        return await get(record_id)


def run(tmp_path, monkeypatch, body):
    async def main():
        db = Database(str(tmp_path / "scans.db"))
        await db.connect()
        env = Env()
        env.db = db
        env.services = {}
        overrides = {get_current_user_dependency: lambda: env.user, get_database: lambda: db}
        for module, (services, name, *_rest) in MODULES.items():
            service = getattr(services, CLASSES[module])(db)
            env.services[module] = service
            monkeypatch.setattr(services, f"_{name}_service", service)
        env.ssdlc, env.diffs = SSDLCService(db), scan_diff_services.ScanDiffService(db)
        env.assignments = TenantAssignmentService(db)

        class Audits:
            async def list_audits(self, **_):
                from siorf.api.models import AuditListResponse
                return AuditListResponse(items=[], total=0)

            async def verify_chain_integrity(self):
                from siorf.utils.audit_chain import ChainVerificationResult
                return ChainVerificationResult(valid=True)

        overrides.update({
            get_ssdlc_service: lambda: env.ssdlc,
            scan_diff_services.get_scan_diff_service: lambda: env.diffs,
            get_tenant_assignment_service: lambda: env.assignments,
            get_audit_service: lambda: Audits(),
        })
        app = FastAPI()
        for router in (sast, sca, secrets, container, cspm, code_audit, scan_diff, audits, ssdlc,
                       tenant_assignment, cc):
            app.include_router(router.router)
        app.dependency_overrides.update(overrides)
        try:
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
                env.client = client
                for workspace in ("A", "B"):
                    await db.execute(
                        "INSERT INTO workspaces (workspace_id, name, created_by, created_at) VALUES (?, ?, ?, ?)",
                        (workspace, workspace, "seed", 1.0))
                for workspace, user_id in MEMBERS:
                    await db.execute(
                        "INSERT INTO workspace_members (workspace_id, user_id, role, joined_at) VALUES (?, ?, ?, ?)",
                        (workspace, user_id, "member", 1.0))
                for module in MODULES:
                    await env.save(module, f"{module}-a", "A")
                    await env.save(module, f"{module}-legacy", None)
                await body(env)
        finally:
            await db.close()

    asyncio.run(main())


def _zip():
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        archive.writestr("a.py", "x = 1\n")
    return data.getvalue()


# (router prefix, upload route suffix, file name)
UPLOADS = (
    ("sast", "/analyze", "a.zip"), ("sca", "/analyze", "requirements.txt"), ("secrets", "/analyze", "a.zip"),
    ("container", "/analyze/dockerfile", "Dockerfile"), ("container", "/analyze/k8s", "a.yaml"),
    ("container", "/analyze/compose", "compose.yml"), ("container", "/analyze/sshd", "sshd_config"),
    ("container", "/analyze/nginx", "nginx.conf"), ("container", "/analyze/image", "a.tar"),
    ("cspm", "/analyze/terraform", "main.tf"), ("cspm", "/analyze/cloudformation", "t.json"),
    ("cspm", "/analyze/helm", "chart.zip"), ("code-audit", "/analyze", "a.zip"),
    ("code-audit", "/import-workbook", "a.xlsx"),
)
GIT = ("sast", "secrets", "container", "cspm", "code-audit")


def _record_routes(module, record_id):
    base = f"/{module}/{record_id}"
    exports = ("pdf", "xlsx", "sarif") if module == "code-audit" else ("pdf",)
    return [("GET", base), ("GET", base + "/progress"), ("DELETE", base),
            *[("GET", f"{base}/export.{kind}") for kind in exports]]


def _requests():
    """Every record route of the six modules, with fresh request arguments."""
    for module in MODULES:
        yield "GET", f"/{module}", {}
        for method, path in _record_routes(module, f"{module}-a"):
            yield method, path, {}
    for module, suffix, name in UPLOADS:
        yield "POST", f"/{module}{suffix}", {"files": {"file": (name, _zip())}}
    for module in GIT:
        yield "POST", f"/{module}/analyze-git", {"json": {"repo_url": "https://example.com/r.git"}}
    yield "POST", "/scan-diff", {"json": {"scan_type": "sast", "baseline_scan_id": "sast-a", "current_scan_id": "sast-a"}}
    yield "GET", "/scan-diff/some-id", {}
    yield "GET", "/tenant-assignments", {}


async def _snapshot(env):
    return {t.table: [dict(r) for r in await env.db.fetchall(f"SELECT * FROM {t.table}")]
            for kind, t in TYPES.items() if kind.endswith("_scan") and kind != "mobile_scan" or kind == "code_audit"}


def test_every_route_of_the_modules_is_covered():
    """A route added without a tenant check must be added here, and then pass the tests below."""
    registered = {
        (method, route.path.removeprefix("/api/v1"))
        for module in (sast, sca, secrets, container, cspm, code_audit)
        for route in module.router.routes
        for method in route.methods
        if "/suppressions" not in route.path  # instance-wide false-positive rules, not scan records
    }
    covered = set()
    for method, path, _ in _requests():
        for module in MODULES:
            if path == f"/{module}" or path.startswith(f"/{module}/"):
                path = path.replace(f"{module}-a", "{audit_id}" if module == "code-audit" else "{scan_id}")
                covered.add((method, path))
    assert registered == covered


def test_workspace_is_required_and_membership_checked_on_every_route(tmp_path, monkeypatch):
    async def body(env):
        before = await _snapshot(env)
        for method, path, arguments in _requests():
            response = await env.call(ALICE, method, path, None, **arguments)
            assert response.status_code == 422, (method, path, response.status_code, response.text)
        for method, path, arguments in _requests():
            response = await env.call(BOB, method, path, "A", **arguments)
            assert response.status_code == 403, (method, path, response.status_code, response.text)
        assert await _snapshot(env) == before

    run(tmp_path, monkeypatch, body)


def test_other_tenants_and_legacy_records_do_not_exist(tmp_path, monkeypatch):
    async def body(env):
        before = await _snapshot(env)
        for module, (_s, _n, key, *_rest) in MODULES.items():
            # Bob in his own workspace, and a member asking for a legacy row.
            for user, workspace, record_id in ((BOB, "B", f"{module}-a"), (BOB, "B", f"{module}-legacy"),
                                               (ALICE, "A", f"{module}-legacy")):
                for method, path in _record_routes(module, record_id):
                    response = await env.call(user, method, path, workspace)
                    assert response.status_code == 404, (user["user_id"], method, path, response.status_code)
                    assert SECRET not in response.text
            assert (await env.call(BOB, "GET", f"/{module}", "B")).json() == []
            listed = (await env.call(ALICE, "GET", f"/{module}")).json()
            assert [r[key] for r in listed] == [f"{module}-a"], module
            listed = (await env.call(ADMIN, "GET", f"/{module}")).json()
            assert {r[key] for r in listed} == {f"{module}-a", f"{module}-legacy"}, module
            listed = (await env.call(ADMIN, "GET", f"/{module}", "B")).json()
            assert [r[key] for r in listed] == [f"{module}-legacy"], module
            for record_id, user in ((f"{module}-a", ALICE), (f"{module}-legacy", ADMIN)):
                for suffix in ("", "/progress"):
                    response = await env.call(user, "GET", f"/{module}/{record_id}{suffix}")
                    assert response.status_code == 200, (module, suffix, response.text)
        assert await _snapshot(env) == before
        for module in MODULES:
            assert (await env.call(ALICE, "DELETE", f"/{module}/{module}-a")).status_code == 200
            assert await env.row(module, f"{module}-a") is None

    run(tmp_path, monkeypatch, body)


def test_new_records_belong_to_the_workspace_and_keep_it(tmp_path, monkeypatch):
    class NoTasks:
        def __getattr__(self, name):
            return getattr(asyncio, name)

        @staticmethod
        def create_task(coroutine):
            coroutine.close()

    async def body(env):
        for router in (sast, sca, secrets, container, cspm, code_audit):
            monkeypatch.setattr(router, "asyncio", NoTasks())
        for module, suffix, name in UPLOADS:
            if suffix == "/import-workbook":
                continue
            response = await env.call(BOB, "POST", f"/{module}{suffix}", "B", files={"file": (name, _zip())})
            assert response.status_code == 200, (module, suffix, response.text)
            record_id = response.json()[MODULES[module][2]]
            assert (await env.row(module, record_id)).get("status") == "running"
            assert (await env.call(BOB, "GET", f"/{module}/{record_id}", "B")).status_code == 200
            assert (await env.call(ALICE, "GET", f"/{module}/{record_id}")).status_code == 404
        # A later upsert (the background completion) never moves or clears the tenant.
        for module in MODULES:
            await env.save(module, f"{module}-a", None)
            await env.save(module, f"{module}-legacy", "B")
            table = TYPES[MODULES[module][3]]
            rows = await env.db.fetchall(
                f"SELECT {table.key} AS id, tenant_workspace_id AS tenant FROM {table.table} "
                f"WHERE {table.key} IN (?, ?)", (f"{module}-a", f"{module}-legacy"))
            assert {r["id"]: r["tenant"] for r in rows} == {f"{module}-a": "A", f"{module}-legacy": None}

    run(tmp_path, monkeypatch, body)


def test_a_table_from_before_isolation_gains_the_column(tmp_path):
    async def main():
        db = Database(str(tmp_path / "old.db"))
        await db.connect()
        try:
            await db.execute(
                "INSERT INTO sast_scans (scan_id, file_path, file_hash, status, results, progress, statistics, "
                "created_at, updated_at) VALUES ('old', 'a.zip', 'h', 'completed', '{}', '{}', '{}', 1, 1)")
            service = sast_services.SASTService(db)
            assert [s["scan_id"] for s in await service.list_scans()] == ["old"]
            assert await service.list_scans(scope=TenantScope("A")) == []
            assert await service.get_scan("old", TenantScope("A")) is None
            assert (await service.get_scan("old", TenantScope("A", is_admin=True)))["tenant_workspace_id"] is None
            # A scoped delete cannot remove a record the scope does not own.
            await service.delete_scan("old", TenantScope("A"))
            assert await service.get_scan("old") is not None
        finally:
            await db.close()

    asyncio.run(main())


def test_scan_diff_and_evidence_pack_stay_inside_the_tenant(tmp_path, monkeypatch):
    from siorf.reporting import module_report

    seen = {}

    def pack(**kwargs):
        seen["summaries"] = kwargs["scan_summaries"]
        return b"%PDF-stub", "application/pdf", "pdf"

    monkeypatch.setattr(module_report, "build_compliance_evidence_pack_pdf", pack)

    async def body(env):
        await env.save("sast", "sast-a2", "A", findings=())
        await env.save("sast", "sast-b", "B")
        ref = {"scan_type": "sast", "baseline_scan_id": "sast-a", "current_scan_id": "sast-a2"}
        mine = await env.call(ALICE, "POST", "/scan-diff", json=ref)
        assert mine.status_code == 200, mine.text
        diff_id = mine.json()["diff_id"]
        assert (await env.call(ALICE, "GET", f"/scan-diff/{diff_id}")).status_code == 200
        assert (await env.call(ADMIN, "GET", f"/scan-diff/{diff_id}")).status_code == 200
        for workspace, user in (("B", BOB), ("B", ADMIN)):
            assert (await env.call(user, "GET", f"/scan-diff/{diff_id}", workspace)).status_code == 404
        for baseline, current, workspace, user in (
                ("sast-a", "sast-a2", "B", BOB), ("sast-b", "sast-a", "B", BOB),
                ("sast-a", "sast-legacy", "A", ALICE)):
            response = await env.call(user, "POST", "/scan-diff", workspace, json={
                "scan_type": "sast", "baseline_scan_id": baseline, "current_scan_id": current})
            assert response.status_code == 404 and "not found" in response.text, response.text
        # A diff that mixes in a legacy scan, and one cached before isolation: administrators only.
        mixed = await env.call(ADMIN, "POST", "/scan-diff", json={
            "scan_type": "sast", "baseline_scan_id": "sast-legacy", "current_scan_id": "sast-a"})
        assert mixed.status_code == 200, mixed.text
        assert (await env.call(ALICE, "GET", f"/scan-diff/{mixed.json()['diff_id']}")).status_code == 404
        await env.diffs.save_diff({"scan_type": "sast", "baseline_scan_id": "x", "current_scan_id": "y"})
        old = (await env.db.fetchall("SELECT diff_id FROM scan_diff_cache WHERE baseline_scan_id = 'x'"))[0]["diff_id"]
        assert (await env.call(ALICE, "GET", f"/scan-diff/{old}")).status_code == 404
        assert (await env.call(ADMIN, "GET", f"/scan-diff/{old}")).status_code == 200

        pack_body = {"target": "app", "scan_diffs": [ref]}
        assert (await env.call(ALICE, "POST", "/audits/evidence-pack", None, json=pack_body)).status_code == 422
        assert (await env.call(BOB, "POST", "/audits/evidence-pack", "A", json=pack_body)).status_code == 403
        response = await env.call(BOB, "POST", "/audits/evidence-pack", "B", json=pack_body)
        assert response.status_code == 200 and "unavailable_reason" in seen["summaries"][0]
        assert SECRET not in str(seen["summaries"])
        assert (await env.call(ALICE, "POST", "/audits/evidence-pack", json=pack_body)).status_code == 200
        assert seen["summaries"][0]["summary"]["fixed_count"] == 1
        # Without comparisons no scan is read, so no workspace is needed.
        assert (await env.call(ALICE, "POST", "/audits/evidence-pack", None, json={"target": "app"})).status_code == 200

    run(tmp_path, monkeypatch, body)


@pytest.mark.parametrize("module", ["sast", "sca", "secrets", "container"])
def test_ssdlc_only_uses_scans_of_the_releases_tenant(tmp_path, monkeypatch, module):
    async def body(env):
        source = MODULES[module][4]
        bobs = (await env.ssdlc.create({"name": "bobs"}, "bob", TenantScope("B")))["id"]
        alices = (await env.ssdlc.create({"name": "alices"}, "alice", TenantScope("A")))["id"]
        for scan_id in (f"{module}-a", f"{module}-legacy", "missing"):
            response = await env.call(BOB, "POST", f"/ssdlc/{bobs}/scans", "B",
                                      json={"source": source, "scan_id": scan_id})
            assert response.status_code == 404, (scan_id, response.text)
        assert (await env.call(ALICE, "POST", f"/ssdlc/{alices}/scans",
                               json={"source": source, "scan_id": f"{module}-legacy"})).status_code == 404
        detail = await env.ssdlc.detail(bobs)
        assert detail["findings"] == [] and detail["evidence"] == []
        own = await env.call(ALICE, "POST", f"/ssdlc/{alices}/scans", json={"source": source, "scan_id": f"{module}-a"})
        assert own.status_code == 200 and own.json()["findings"], own.text
        # An administrator may still use a record that has no workspace.
        assert (await env.call(ADMIN, "POST", f"/ssdlc/{alices}/scans",
                               json={"source": source, "scan_id": f"{module}-legacy"})).status_code == 200

        # Retest: neither the re-scan nor a caller-typed originating scan may be another tenant's.
        await env.save(module, f"{module}-b", "B", findings=())
        typed = (await env.ssdlc.finding(bobs, {"title": "typed", "severity": "high", "mappings": {
            "source": source, "scan_id": f"{module}-a", "identity": "x"}}, "bob"))["findings"][0]["finding_id"]
        for scan_id in (f"{module}-a2", f"{module}-b"):
            await env.save(module, f"{module}-a2", "A", findings=())
            response = await env.call(BOB, "POST", f"/ssdlc/{bobs}/findings/{typed}/retest/passed", "B",
                                      json={"source": source, "scan_id": scan_id})
            assert response.status_code == 404, (scan_id, response.status_code, response.text)
            assert "app.zip" not in response.text
        assert (await env.ssdlc.detail(bobs))["findings"][0]["status"] == "open"
        # The release's own tenant can still close its finding with its own re-scan.
        mine = next(f for f in own.json()["findings"] if f["mappings"]["scan_id"] == f"{module}-a")
        await env.save(module, f"{module}-a3", "A", findings=())
        closed = await env.call(ALICE, "POST", f"/ssdlc/{alices}/findings/{mine['finding_id']}/retest/passed",
                                json={"source": source, "scan_id": f"{module}-a3"})
        assert closed.status_code == 200, closed.text

    run(tmp_path, monkeypatch, body)


def test_detect_from_sca_needs_the_releases_tenant(tmp_path, monkeypatch):
    async def body(env):
        bobs = (await env.ssdlc.create({"name": "bobs"}, "bob", TenantScope("B")))["id"]
        for scan_id in ("sca-a", "sca-legacy", "missing"):
            response = await env.call(BOB, "POST", f"/ssdlc/{bobs}/ai-ml/detect-from-sca", "B", json={"scan_id": scan_id})
            assert response.status_code == 404 and "PyTorch" not in response.text, (scan_id, response.text)
        with pytest.raises(SSDLCNotFound):
            await env.ssdlc.detect_ai_from_sca(bobs, "sca-a", "bob", TenantScope("B"))
        await env.save("sca", "sca-b", "B")
        response = await env.call(BOB, "POST", f"/ssdlc/{bobs}/ai-ml/detect-from-sca", "B", json={"scan_id": "sca-b"})
        assert response.status_code == 200, response.text
        assert [f["framework"] for f in response.json()["detected"]] == ["PyTorch"]

    run(tmp_path, monkeypatch, body)


def test_command_center_counts_only_visible_scans(tmp_path, monkeypatch):
    zones = ("sast", "sca", "container", "secrets", "cspm", "codeaudit")

    async def body(env):
        for module in MODULES:
            await env.save(module, f"{module}-b1", "B")
            await env.save(module, f"{module}-b2", "B")

        # Only these zones' permissions: the others are not fetched (their services are not set up here).
        reads = [p.value for p in (Permission.SAST_READ, Permission.SCA_READ, Permission.CONTAINER_READ,
                                   Permission.SECRETS_READ, Permission.CSPM_READ, Permission.CODE_AUDIT_READ)]

        async def totals(user, workspace=None):
            user = {**user, "permissions": reads}
            response = await env.call(user, "GET", "/command-center/overview", workspace)
            assert response.status_code == 200, response.text
            found = response.json()["zones"]
            assert all(found[z]["status"] == "ok" for z in zones), found
            return {found[z]["total"] for z in zones}

        assert await totals(ALICE) == {1}
        assert await totals(BOB) == {2}
        assert await totals(NOBODY) == {0}
        assert await totals(ADMIN) == {4}
        assert await totals(ALICE, "A") == {1}
        assert await totals(ADMIN, "A") == {2}  # the workspace's own plus the legacy row
        assert (await env.call(BOB, "GET", "/command-center/overview", "A")).status_code == 403
        # With no caller at all a zone counts nothing.
        for zone in zones:
            assert (await cc.ZONE_FETCHERS[zone][0]())["total"] == 0

    run(tmp_path, monkeypatch, body)


def test_legacy_records_are_assigned_by_a_platform_administrator_only(tmp_path, monkeypatch):
    async def body(env):
        await env.db.execute("UPDATE workspace_members SET role = 'owner' WHERE user_id = 'alice'")
        refs = [{"type": kind, "id": f"{module}-legacy"} for module, (_s, _n, _k, kind, *_r) in MODULES.items()]
        listed = await env.call(ALICE, "GET", "/tenant-assignments")
        assert listed.status_code == 200 and listed.json()["records"] == []
        for ref in refs:
            assert (await env.call(ALICE, "POST", "/tenant-assignments", json={"records": [ref]})).status_code == 404
        listed = (await env.call(ADMIN, "GET", "/tenant-assignments")).json()
        assert {(r["type"], r["id"]) for r in listed["records"]} == {(r["type"], r["id"]) for r in refs}
        done = await env.call(ADMIN, "POST", "/tenant-assignments", json={"records": refs})
        assert done.status_code == 200, done.text
        assert len(await env.db.list_audits(limit=100, action="tenant.assign")) == len(refs)
        for module, (_s, _n, key, *_r) in MODULES.items():
            seen = (await env.call(ALICE, "GET", f"/{module}")).json()
            assert {r[key] for r in seen} == {f"{module}-a", f"{module}-legacy"}
        again = await env.call(ADMIN, "POST", "/tenant-assignments", "B", json={"records": refs[:1]})
        assert again.status_code == 409

    run(tmp_path, monkeypatch, body)
