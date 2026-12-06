"""Findings / reports / search workflow routes against a real database schema.

SQLite (bootstrap schema) always runs. Set SIORF_TEST_PG_URL to a disposable
PostgreSQL database to run the same flows there.
"""

import os
from types import SimpleNamespace

import pytest
import pytest_asyncio
from fastapi import FastAPI, HTTPException
from starlette.routing import Match

from siorf.api.routers import findings as findings_router
from siorf.api.routers import reports as reports_router
from siorf.api.routers import search as search_router

USER = {"user_id": "wf-analyst", "role": "admin", "permissions": ["system:admin"]}
BACKENDS = ["sqlite"] + (["postgresql"] if os.getenv("SIORF_TEST_PG_URL") else [])


class FakeScans:
    """In-memory scan service; scan 'hidden' is not visible to the caller."""

    def __init__(self):
        self.rows = {
            "scan-a": [
                {"vulnerability": f"vuln-{i}", "endpoint": "/e", "severity": "high" if i % 2 else "low"}
                for i in range(4)
            ],
            "hidden": [{"vulnerability": "secret", "endpoint": "/h", "severity": "high"}],
        }

    def _visible(self, scan_id):
        return self.rows.get(scan_id, []) if scan_id != "hidden" else []

    async def get_scan(self, scan_id, requesting_user=None):
        return SimpleNamespace(job_id=scan_id, config={}, target="t") if self._visible(scan_id) else None

    async def list_scans(self, **_kwargs):
        return [SimpleNamespace(job_id="scan-a", config={}, target="t")], 1

    async def get_findings(self, scan_id, severity=None, vuln_type=None, limit=50, offset=0, requesting_user=None):
        rows = [dict(f) for f in self._visible(scan_id)]
        if severity:
            rows = [f for f in rows if f["severity"] == severity]
        return rows[offset : offset + limit]

    async def get_finding(self, scan_id, index, requesting_user=None):
        rows = self._visible(scan_id)
        return dict(rows[index]) if 0 <= index < len(rows) else None

    async def replace_findings(self, scan_id, findings, requesting_user=None):
        self.rows[scan_id] = [dict(f) for f in findings]
        return True


@pytest_asyncio.fixture(params=BACKENDS)
async def ctx(request, tmp_path, monkeypatch):
    if request.param == "sqlite":
        from siorf.storage.database import Database

        db = Database(db_path=str(tmp_path / "wf.db"))
        # The saved filter / status tables come from Alembic 003 or storage migration 0005.
    else:
        from siorf.storage.postgres import PostgreSQLDatabase

        db = PostgreSQLDatabase(database_url=os.environ["SIORF_TEST_PG_URL"], min_pool_size=1, max_pool_size=3)
    await db.connect()
    monkeypatch.setattr("siorf.storage.database_factory.create_database", lambda: db)
    if not await db.get_user(USER["user_id"]):
        await db.execute(
            "INSERT INTO users (user_id, username, password_hash, role, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
            (USER["user_id"], USER["user_id"], "x", "admin", 1.0, 1.0),
        )
    for table in ("finding_links", "finding_remediations", "finding_assignments", "saved_filters",
                  "report_templates", "report_schedules"):
        await db.execute(f"DELETE FROM {table}")
    scans = FakeScans()
    monkeypatch.setattr(findings_router, "scan_service", scans)
    monkeypatch.setattr(search_router, "scan_service", scans)
    monkeypatch.setattr(reports_router, "scan_service", scans)
    yield SimpleNamespace(db=db, scans=scans)
    await db.close()


def _first_match(method, path):
    app = FastAPI()
    app.include_router(findings_router.router)
    scope = {"type": "http", "method": method, "path": path, "root_path": "", "headers": []}
    for route in app.router.routes:
        if route.matches(scope)[0] == Match.FULL:
            return route.endpoint.__name__
    return None


def test_literal_findings_routes_are_not_shadowed():
    assert _first_match("GET", "/api/v1/findings/status/open") == "get_findings_by_status"
    assert _first_match("GET", "/api/v1/findings/assigned") == "get_assigned_findings"
    assert _first_match("GET", "/api/v1/findings/filters") == "list_saved_filters"
    assert _first_match("GET", "/api/v1/findings/scan-a/0") == "get_finding"


@pytest.mark.asyncio
async def test_saved_filter_create_apply_delete(ctx):
    created = await findings_router.create_saved_filter(
        findings_router.SavedFilterCreate(name="high", filters={"severity": ["high"]}), current_user=USER
    )
    listed = await findings_router.list_saved_filters(current_user=USER)
    assert [f.filter_id for f in listed] == [created.filter_id]
    rows = await findings_router.apply_saved_filter(
        created.filter_id, limit=50, offset=0, x_workspace_id=None, current_user=USER, db_dependency=ctx.db
    )
    assert [r.finding_index for r in rows] == [1, 3]
    await findings_router.delete_saved_filter(created.filter_id, current_user=USER)
    with pytest.raises(HTTPException) as err:
        await findings_router.delete_saved_filter(created.filter_id, current_user=USER)
    assert err.value.status_code == 404


@pytest.mark.asyncio
async def test_assign_list_unassign(ctx):
    await findings_router.assign_finding(
        "scan-a", 2, findings_router.FindingAssignment(assigned_to=USER["user_id"]), current_user=USER
    )
    # re-assigning updates the same row
    await findings_router.assign_finding(
        "scan-a", 2, findings_router.FindingAssignment(assigned_to=USER["user_id"]), current_user=USER
    )
    mine = await findings_router.get_assigned_findings(assigned_to=None, limit=50, offset=0, current_user=USER)
    assert [r["finding_id"] for r in mine] == ["scan-a_2"]
    await findings_router.unassign_finding("scan-a", 2, current_user=USER)
    assert await findings_router.get_assigned_findings(assigned_to=None, limit=50, offset=0, current_user=USER) == []


@pytest.mark.asyncio
async def test_link_related_unlink_and_access_check(ctx):
    link = await findings_router.link_findings("scan-a", 0, "scan-a", 1, current_user=USER)
    again = await findings_router.link_findings("scan-a", 0, "scan-a", 1, current_user=USER)
    assert again["link_id"] == link["link_id"]
    related = await findings_router.get_related_findings("scan-a", 0, current_user=USER)
    assert [r["finding_index"] for r in related["related_findings"]] == [1, 2, 3]
    assert [(l["link_id"], l["finding_id"]) for l in related["links"]] == [(link["link_id"], "scan-a_1")]
    for call in (
        findings_router.link_findings("scan-a", 0, "hidden", 0, current_user=USER),
        findings_router.link_findings("hidden", 0, "scan-a", 0, current_user=USER),
        findings_router.add_remediation("hidden", 0, {"description": "x"}, current_user=USER),
        findings_router.get_remediation("hidden", 0, current_user=USER),
        findings_router.unassign_finding("hidden", 0, current_user=USER),
    ):
        with pytest.raises(HTTPException) as err:
            await call
        assert err.value.status_code == 404
    await findings_router.unlink_findings("scan-a", 0, link["link_id"], current_user=USER)
    with pytest.raises(HTTPException) as err:
        await findings_router.unlink_findings("scan-a", 0, link["link_id"], current_user=USER)
    assert err.value.status_code == 404


@pytest.mark.asyncio
async def test_remediation_add_update(ctx):
    added = await findings_router.add_remediation(
        "scan-a", 0, {"description": "patch", "steps": ["one"]}, current_user=USER
    )
    await findings_router.update_remediation(
        "scan-a", 0, added["remediation_id"], {"description": "patched", "steps": ["one", "two"]}, current_user=USER
    )
    got = await findings_router.get_remediation("scan-a", 0, current_user=USER)
    assert got["remediations"][0]["description"] == "patched"
    assert got["remediations"][0]["steps"] == ["one", "two"]
    with pytest.raises(HTTPException) as err:
        await findings_router.update_remediation("scan-a", 0, "missing", {}, current_user=USER)
    assert err.value.status_code == 404


@pytest.mark.asyncio
async def test_bulk_delete_removes_the_requested_rows(ctx):
    result = await findings_router.bulk_delete_findings(
        findings_router.BulkDeleteRequest(finding_ids=["scan-a_0", "scan-a_1"]), current_user=USER
    )
    assert result["deleted_count"] == 2
    assert [f["vulnerability"] for f in ctx.scans.rows["scan-a"]] == ["vuln-2", "vuln-3"]


@pytest.mark.asyncio
async def test_report_templates_and_schedules(ctx):
    model = reports_router.ReportTemplateCreate(name="t", format="html", template_config={"severities": ["high"]})
    template_id = (await reports_router.create_report_template(model, current_user=USER))["template_id"]
    await reports_router.update_report_template(
        template_id, reports_router.ReportTemplateCreate(name="t2", format="pdf", template_config={}), current_user=USER
    )
    assert (await reports_router.get_report_template(template_id, current_user=USER))["name"] == "t2"
    listed = await reports_router.list_report_templates(current_user=USER)
    assert [t["template_id"] for t in listed["templates"]] == [template_id]

    schedule_id = (
        await reports_router.create_report_schedule(
            reports_router.ReportScheduleCreate(scan_id="scan-a", schedule="0 9 * * 1"), current_user=USER
        )
    )["schedule_id"]
    assert (await reports_router.list_report_schedules(current_user=USER))["count"] == 1
    await reports_router.delete_report_schedule(schedule_id, current_user=USER)
    await reports_router.delete_report_template(template_id, current_user=USER)
    for call in (
        reports_router.delete_report_schedule(schedule_id, current_user=USER),
        reports_router.delete_report_template(template_id, current_user=USER),
        reports_router.update_report_template(template_id, model, current_user=USER),
    ):
        with pytest.raises(HTTPException) as err:
            await call
        assert err.value.status_code == 404


@pytest.mark.asyncio
async def test_advanced_search_reports_real_finding_index(ctx):
    out = await search_router.advanced_search(
        search_router.AdvancedSearchRequest(query="vuln-3", entity_types=["findings"]), current_user=USER
    )
    assert [(f["id"], f["finding_index"]) for f in out["results"]["findings"]] == [("scan-a_3", 3)]


def test_findings_websocket_receives_content_free_change_notice(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from siorf.api import dependencies as api_dependencies
    from siorf.api.auth.jwt_handler import create_access_token
    from siorf.api.websocket.router import router as websocket_router
    from siorf.storage.database import Database

    app = FastAPI()
    app.include_router(websocket_router)

    @app.post("/touch")
    async def touch():
        await findings_router._notify_findings_changed("status")

    async def seed():
        # The socket only accepts a token whose account exists and is active.
        db = Database(db_path=str(tmp_path / "ws.db"))
        await db.connect()
        await db.upsert_user({"user_id": "wf-analyst", "username": "wf-analyst", "role": "admin", "active": True})
        return db

    token = create_access_token(data={"sub": "wf-analyst", "role": "admin"})
    with TestClient(app) as client:
        db = client.portal.call(seed)
        monkeypatch.setattr(api_dependencies, "_db_instance", db)
        with client.websocket_connect(f"/ws/findings?token={token}") as socket:
            assert socket.receive_json()["type"] == "connected"
            client.post("/touch")
            message = socket.receive_json()
        client.portal.call(db.close)
    assert sorted(message) == ["action", "timestamp", "type"]
    assert (message["type"], message["action"]) == ("finding_updated", "status")


@pytest.mark.asyncio
@pytest.mark.parametrize("role,expected_owner", [("operator", "u1"), ("admin", None)])
async def test_advanced_search_scopes_binary_analyses(monkeypatch, role, expected_owner):
    from unittest.mock import AsyncMock

    service = SimpleNamespace(list_analyses=AsyncMock(return_value=[]))
    monkeypatch.setattr(
        "siorf.api.services.binary_analysis_service.get_binary_analysis_service",
        AsyncMock(return_value=service),
    )
    monkeypatch.setattr(search_router, "scan_service", object())
    await search_router.advanced_search(
        search_router.AdvancedSearchRequest(entity_types=["binary_analysis"]),
        current_user={"user_id": "u1", "role": role},
    )
    assert service.list_analyses.call_args.kwargs["uploaded_by"] == expected_owner
