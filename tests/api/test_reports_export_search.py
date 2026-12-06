"""Export jobs, report templates / schedules, search, analytics, charts and UI behaviour.

SQLite always runs. Set SIORF_TEST_PG_URL to a disposable PostgreSQL database to run the
persistence tests there too.
"""

import io
import json
import os
import time
import uuid

import pytest
import pytest_asyncio
from fastapi import BackgroundTasks, FastAPI, HTTPException
from fastapi.testclient import TestClient

from siorf.api.auth.dependencies import get_current_user_dependency
from siorf.api.auth.rbac import get_permissions_for_role
from siorf.api.routers import analytics, charts, dashboard, export, reports, search, ui
from siorf.api.services import export_service, report_service, search_service
from siorf.api.services.scan_service import ScanService, ScanStorageError
from siorf.api.services.schedule_service import ScheduleService
from siorf.controller.models import ScanJob, ScanState

BACKENDS = ["sqlite"] + (["postgresql"] if os.getenv("SIORF_TEST_PG_URL") else [])
NOW = time.time()


def user(user_id, role="operator"):
    return {
        "user_id": user_id,
        "username": user_id,
        "role": role,
        "permissions": [p.value for p in get_permissions_for_role(role)],
    }


ALICE, BOB, ROOT, AUDITOR = user("rx-alice"), user("rx-bob"), user("rx-root", "admin"), user("rx-aud", "auditor")


def job(job_id, owner, target, state=ScanState.COMPLETED, created=NOW, findings=None, stats=None):
    return ScanJob(
        job_id=job_id, target=target, state=state, config={"_owner_user_id": owner},
        created_at=created, updated_at=created, findings=findings or [], stats=stats or {},
    )


class FakeOrchestrator:
    def __init__(self, jobs):
        self.jobs = {j.job_id: j for j in jobs}
        self.config = {}
        self.storage = None
        self.broken = False

    def _check(self):
        if self.broken:
            raise OSError("disk on fire")

    async def get_job_status(self, job_id):
        self._check()
        return self.jobs.get(job_id)

    async def get_all_jobs(self, states=None, limit=None, offset=None, **_):
        self._check()
        rows = [j for j in self.jobs.values() if not states or j.state.value in states]
        rows = rows[offset or 0:]
        return rows[:limit] if limit is not None else rows

    async def count_jobs(self, **_):
        self._check()
        return len(self.jobs)


def make_jobs():
    def finding(vuln, severity, **extra):
        return {"vulnerability": vuln, "endpoint": f"/{vuln}", "severity": severity, "confidence": 0.9, **extra}

    return [
        job("alice-scan", "rx-alice", "https://alice.example", findings=[
            finding("marker-low", "low"),
            finding("marker-critical", "critical", payload="=HYPERLINK(\"http://evil\")"),
            finding("marker-high", "high", status="false_positive"),
        ], stats={
            "discovered_endpoints": [{"url": "/a", "method": "GET"}, {"url": "/b", "method": "GET"}],
            "tested_endpoints": [{"url": "/a", "method": "GET"}],
        }),
        job("bob-scan", "rx-bob", "https://bob.example", state=ScanState.RUNNING, created=NOW - 90 * 86400,
            findings=[finding("bob-secret", "high")]),
    ]


@pytest.fixture()
def scans(monkeypatch):
    orchestrator = FakeOrchestrator(make_jobs())
    service = ScanService(orchestrator)
    for module in (analytics, charts, dashboard, reports, search):
        monkeypatch.setattr(module, "scan_service", service)
    return service


@pytest_asyncio.fixture(params=BACKENDS)
async def db(request, tmp_path, monkeypatch):
    if request.param == "sqlite":
        from siorf.storage.database import Database

        database = Database(db_path=str(tmp_path / "rx.db"))
    else:
        from siorf.storage.postgres import PostgreSQLDatabase

        database = PostgreSQLDatabase(database_url=os.environ["SIORF_TEST_PG_URL"], min_pool_size=1, max_pool_size=3)
    await database.connect()
    monkeypatch.setattr("siorf.storage.database_factory.create_database", lambda: database)
    monkeypatch.setattr("siorf.api.services.schedule_service.shared_database", lambda: database)
    monkeypatch.setenv("SIORF_EXPORT_DIR", str(tmp_path / "exports"))
    await report_service.ensure_schema(database)
    for table in ("report_templates", "report_schedules", "report_object_owners", "report_schedule_state",
                  "report_runs", "export_jobs"):
        await database.execute(f"DELETE FROM {table}")
    for person in (ALICE, BOB, ROOT, AUDITOR):
        await database.execute("DELETE FROM users WHERE user_id = ?", (person["user_id"],))
        await database.execute(
            "INSERT INTO users (user_id, username, password_hash, role, active, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (person["user_id"], person["user_id"], "x", person["role"],
             True if request.param == "postgresql" else 1, 1.0, 1.0),
        )
    yield database
    await database.close()


async def status_of(call):
    with pytest.raises(HTTPException) as err:
        await call
    return err.value.status_code


# ---------------------------------------------------------------------------
# Export
# ---------------------------------------------------------------------------

async def make_export(current_user, **kwargs):
    tasks = BackgroundTasks()
    created = await export.create_custom_export(
        export.CustomExportRequest(**kwargs), tasks, current_user=current_user
    )
    await tasks()
    return created["export_id"]


@pytest.mark.asyncio
@pytest.mark.parametrize("entity,fmt", [
    (entity, fmt) for entity in ("scans", "findings") for fmt in export_service.FORMATS[entity]
])
async def test_export_is_processed_and_downloadable(db, scans, entity, fmt):
    export_id = await make_export(ALICE, entity_type=entity, format=fmt)
    status = await export.get_export_status(export_id, current_user=ALICE)
    assert (status["status"], status["progress"]) == ("completed", 100)
    assert status["download_url"] == f"/api/v1/export/{export_id}/download"
    response = await export.download_export(export_id, current_user=ALICE)
    assert response.status_code == 200 and len(response.body) > 20
    assert "attachment" in response.headers["content-disposition"]
    if fmt == "excel":
        import openpyxl

        sheet = openpyxl.load_workbook(io.BytesIO(response.body)).worksheets[0]
        assert not [c for row in sheet.iter_rows() for c in row if c.data_type == "f"]
    if fmt != "pdf" and fmt != "excel":
        text = response.body.decode()
        assert "alice" in text and "bob" not in text  # requester's visibility only


@pytest.mark.asyncio
async def test_export_filters_fields_and_formula_escaping(db, scans):
    export_id = await make_export(
        ALICE, entity_type="findings", format="json", filters={"severity": "critical"},
        fields=["vulnerability", "severity"], include_metadata=False,
    )
    body = json.loads((await export.download_export(export_id, current_user=ALICE)).body)
    assert body == [{"vulnerability": "marker-critical", "severity": "critical"}]
    csv_id = await make_export(ALICE, entity_type="findings", format="csv", fields=["payload"])
    text = (await export.download_export(csv_id, current_user=ALICE)).body.decode()
    assert "'=HYPERLINK" in text


@pytest.mark.asyncio
async def test_export_download_is_owner_only_and_permission_checked(db, scans):
    export_id = await make_export(ALICE, entity_type="findings", format="json")
    for other in (BOB, ROOT):
        assert await status_of(export.download_export(export_id, current_user=other)) == 404
        assert await status_of(export.get_export_status(export_id, current_user=other)) == 404
    # findings:export removed after creation
    demoted = {**ALICE, "permissions": ["scans:read"]}
    assert await status_of(export.download_export(export_id, current_user=demoted)) == 403
    # a file generated under one role is not served under another
    assert await status_of(export.download_export(export_id, current_user={**ALICE, "role": "admin"})) == 410
    # auditors read scans but may not export findings
    assert await status_of(make_export(AUDITOR, entity_type="findings", format="json")) == 403


@pytest.mark.asyncio
@pytest.mark.parametrize("bad", [
    {"entity_type": "users", "format": "json"},
    {"entity_type": "scans", "format": "xml"},
    {"entity_type": "scans", "format": "json", "fields": ["password"]},
    {"entity_type": "scans", "format": "json", "filters": {"owner": "x"}},
])
async def test_export_rejects_what_it_cannot_honour(db, scans, bad):
    assert await status_of(make_export(ALICE, **bad)) == 400


@pytest.mark.asyncio
async def test_export_failure_and_stale_jobs_are_reported(db, scans):
    scans.orchestrator.broken = True
    export_id = await make_export(ALICE, entity_type="scans", format="json")
    assert (await export.get_export_status(export_id, current_user=ALICE))["status"] == "failed"
    assert await status_of(export.download_export(export_id, current_user=ALICE)) == 409
    await db.execute(
        "INSERT INTO export_jobs (export_id, user_id, entity_type, format, filters, status, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (str(uuid.uuid4()), "rx-alice", "scans", "json", "{}", "pending", time.time() - 7200),
    )
    history = await export.get_export_history(limit=50, offset=0, current_user=ALICE)
    assert {e["status"] for e in history["exports"]} == {"failed"}


# ---------------------------------------------------------------------------
# Report templates
# ---------------------------------------------------------------------------

async def make_template(current_user, config, fmt="json"):
    model = reports.ReportTemplateCreate(name="t", format=fmt, template_config=config)
    return (await reports.create_report_template(model, current_user=current_user))["template_id"]


@pytest.mark.asyncio
async def test_template_ownership(db, scans):
    template_id = await make_template(ALICE, {})
    model = reports.ReportTemplateCreate(name="hijack", format="html", template_config={})
    assert await status_of(reports.update_report_template(template_id, model, current_user=BOB)) == 403
    assert await status_of(reports.delete_report_template(template_id, current_user=BOB)) == 403
    [row] = (await reports.list_report_templates(current_user=BOB))["templates"]
    assert row["can_manage"] is False and row["name"] == "t"
    await reports.delete_report_template(template_id, current_user=ROOT)
    # a template stored before ownership was recorded is admin-only
    await db.execute(
        "INSERT INTO report_templates (template_id, name, format, template_config, created_at, updated_at) "
        "VALUES (?, ?, ?, ?, ?, ?)", ("legacy", "old", "html", "{}", 1.0, 1.0),
    )
    assert await status_of(reports.delete_report_template("legacy", current_user=ALICE)) == 403
    await reports.delete_report_template("legacy", current_user=ROOT)


@pytest.mark.asyncio
async def test_generate_applies_template(db, scans):
    template_id = await make_template(ALICE, {"severities": ["critical"]})
    body = reports.GenerateReportRequest(template_id=template_id)
    result = await reports.generate_report("alice-scan", format_type=None, body=body, current_user=ALICE)
    assert result.format == "json"  # the template's format
    assert "marker-critical" in result.content and "marker-low" not in result.content
    assert f"template_id={template_id}" in result.download_url
    download = await reports.download_report(
        result.report_id, format="json", template_id=template_id, current_user=ALICE
    )
    content = b"".join([chunk async for chunk in download.body_iterator]).decode()
    assert "marker-critical" in content and "marker-low" not in content
    # a templated HTML report is not cached over, or served from, the untemplated one
    html = reports.GenerateReportRequest(format="html", template_id=template_id)
    full = await scans.generate_report("alice-scan", "html")
    assert "marker-low" in full
    filtered = await reports.generate_report("alice-scan", format_type=None, body=html, current_user=ALICE)
    assert "marker-low" not in filtered.content
    assert "marker-low" in await scans.generate_report("alice-scan", "html")


@pytest.mark.asyncio
async def test_generate_and_template_validation(db, scans):
    unknown = reports.GenerateReportRequest(template_id="nope")
    assert await status_of(reports.generate_report("alice-scan", None, unknown, current_user=ALICE)) == 404
    assert await status_of(reports.generate_report("alice-scan", "docx", None, current_user=ALICE)) == 400
    assert await status_of(reports.generate_report("bob-scan", "pdf", None, current_user=ALICE)) == 404
    for config in ({"logo": "x"}, {"severities": ["urgent"]}, {"min_confidence": 5}):
        assert await status_of(make_template(ALICE, config)) == 400


# ---------------------------------------------------------------------------
# Report schedules
# ---------------------------------------------------------------------------

async def make_schedule(current_user, **kwargs):
    values = {"scan_id": "alice-scan", "schedule": "0 9 * * 1", "format": "json", **kwargs}
    return (await reports.create_report_schedule(reports.ReportScheduleCreate(**values), current_user=current_user))[
        "schedule_id"
    ]


async def run_due(db, scans):
    await db.execute("UPDATE report_schedule_state SET next_run = ?", (time.time() - 5,))
    return await report_service.execute_due_report_schedules(db, scans)


@pytest.mark.asyncio
async def test_schedule_validation(db, scans):
    assert await status_of(make_schedule(ALICE, scan_id=None)) == 400
    assert await status_of(make_schedule(ALICE, schedule="every day")) == 400
    assert await status_of(make_schedule(ALICE, recipients=["a@example.com"])) == 400
    assert await status_of(make_schedule(ALICE, template_id="nope")) == 404
    assert await status_of(make_schedule(ALICE, scan_id="bob-scan")) == 404


@pytest.mark.asyncio
async def test_schedule_runs_through_the_schedule_loop_and_is_owner_only(db, scans):
    template_id = await make_template(ALICE, {"severities": ["critical"]})
    schedule_id = await make_schedule(ALICE, template_id=template_id)
    await db.execute("UPDATE report_schedule_state SET next_run = ?", (time.time() - 5,))

    executed = await ScheduleService(scans).execute_due_schedules()
    assert [(e["schedule_type"], e["status"]) for e in executed] == [("report", "completed")]
    assert await ScheduleService(scans).execute_due_schedules() == []  # advanced to the next slot

    run_id = executed[0]["run_id"]
    runs = await reports.list_report_schedule_runs(schedule_id, current_user=ALICE)
    assert [r["run_id"] for r in runs["runs"]] == [run_id]
    download = await reports.download_report_run(run_id, current_user=ALICE)
    content = b"".join([chunk async for chunk in download.body_iterator]).decode()
    assert "marker-critical" in content and "marker-low" not in content

    assert (await reports.list_report_schedules(current_user=BOB))["count"] == 0
    [mine] = (await reports.list_report_schedules(current_user=ALICE))["schedules"]
    assert mine["last_status"] == "completed" and mine["runnable"] is True and mine["next_run"] > time.time()
    assert (await reports.list_report_schedules(current_user=ROOT))["count"] == 1
    for call in (
        reports.list_report_schedule_runs(schedule_id, current_user=BOB),
        reports.download_report_run(run_id, current_user=BOB),
        reports.delete_report_schedule(schedule_id, current_user=BOB),
    ):
        assert await status_of(call) == 404
    # the owner loses sight of the scan after the run was produced
    scans.orchestrator.jobs["alice-scan"].config["_owner_user_id"] = "rx-bob"
    assert await status_of(reports.download_report_run(run_id, current_user=ALICE)) == 404

    await reports.delete_report_schedule(schedule_id, current_user=ROOT)
    assert await db.fetchall("SELECT run_id FROM report_runs") == []


@pytest.mark.asyncio
@pytest.mark.parametrize("change,reason", [
    ("disabled", "disabled"),
    ("demoted", "reports:generate"),
    ("lost-scan", "not visible"),
    ("lost-template", "template no longer exists"),
])
async def test_schedule_rechecks_the_owner_at_run_time(db, scans, change, reason):
    template_id = await make_template(ALICE, {})
    await make_schedule(ALICE, template_id=template_id)
    if change == "disabled":
        await db.execute("UPDATE users SET active = ? WHERE user_id = ?", (False, "rx-alice"))
    elif change == "demoted":
        await db.execute("UPDATE users SET role = ? WHERE user_id = ?", ("viewer", "rx-alice"))
    elif change == "lost-scan":
        scans.orchestrator.jobs["alice-scan"].config["_owner_user_id"] = "rx-bob"
    else:
        await reports.delete_report_template(template_id, current_user=ALICE)
    [result] = await run_due(db, scans)
    assert result["status"] == "denied" and result["run_id"] is None
    row = await db.fetchone("SELECT status, error, content FROM report_runs")
    assert reason in row["error"] and row["content"] is None


@pytest.mark.asyncio
async def test_legacy_schedule_without_owner_never_runs(db, scans):
    await db.execute(
        "INSERT INTO report_schedules (schedule_id, scan_id, schedule, format, enabled, created_at, updated_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)", ("old", "alice-scan", "* * * * *", "html", 1, 1.0, 1.0),
    )
    assert await run_due(db, scans) == []
    assert (await reports.list_report_schedules(current_user=ALICE))["count"] == 0
    [row] = (await reports.list_report_schedules(current_user=ROOT))["schedules"]
    assert row["runnable"] is False


@pytest.mark.asyncio
async def test_list_errors_are_not_empty_lists(monkeypatch):
    class Broken:
        async def execute(self, *a):
            raise RuntimeError("database down at 10.0.0.5")

        fetchall = fetchone = execute

    monkeypatch.setattr("siorf.storage.shared_db.shared_database", lambda: Broken())
    for call in (
        reports.list_report_templates(current_user=ALICE),
        reports.list_report_schedules(current_user=ALICE),
        search.list_saved_searches(current_user=ALICE),
        export.get_export_history(limit=5, offset=0, current_user=ALICE),
    ):
        with pytest.raises(HTTPException) as err:
            await call
        assert err.value.status_code == 500 and "10.0.0.5" not in err.value.detail


# ---------------------------------------------------------------------------
# Search
# ---------------------------------------------------------------------------

async def find(current_user=ROOT, **kwargs):
    return await search.advanced_search(search.AdvancedSearchRequest(**kwargs), current_user=current_user)


@pytest.mark.asyncio
async def test_search_applies_filters_sort_and_paging(scans):
    out = await find(entity_types=["findings"], filters={"findings": {"severity": ["critical", "low"]}},
                     sort_by="severity", sort_order="desc")
    assert [f["vulnerability"] for f in out["results"]["findings"]] == ["marker-critical", "marker-low"]
    assert "payload" not in out["results"]["findings"][0]
    paged = await find(entity_types=["findings"], sort_by="severity", sort_order="asc", limit=2, offset=1)
    assert [f["severity"] for f in paged["results"]["findings"]] == ["high", "high"]
    assert paged["matched"]["findings"] == 4
    status = await find(entity_types=["findings"], filters={"findings": {"status": "false-positive"}})
    assert [f["vulnerability"] for f in status["results"]["findings"]] == ["marker-high"]
    running = await find(entity_types=["scans"], filters={"scans": {"status": "running"}})
    assert [s["id"] for s in running["results"]["scans"]] == ["bob-scan"]
    recent = await find(entity_types=["scans"], filters={"scans": {"created_after": time.strftime(
        "%Y-%m-%d", time.gmtime(NOW - 86400))}})
    assert [s["id"] for s in recent["results"]["scans"]] == ["alice-scan"]
    ordered = await find(entity_types=["scans"], sort_by="target", sort_order="desc")
    assert [s["id"] for s in ordered["results"]["scans"]] == ["bob-scan", "alice-scan"]
    mine = await find(ALICE, entity_types=["findings"], query="bob")
    assert mine["results"]["findings"] == []


@pytest.mark.asyncio
@pytest.mark.parametrize("bad", [
    {"filters": {"severity": "high"}},
    {"filters": {"scans": {"severity": "high"}}},
    {"filters": {"scans": {"status": "done"}}},
    {"sort_by": "password"},
    {"sort_order": "sideways"},
    {"entity_types": ["users"]},
])
async def test_search_rejects_what_it_cannot_apply(scans, bad):
    assert await status_of(find(**{"entity_types": ["scans"], **bad})) == 400


@pytest.mark.asyncio
async def test_filter_metadata_lists_real_statuses():
    from siorf.api.routers.findings import VALID_FINDING_STATUSES

    def options(metadata):
        return next(f["options"] for f in metadata["metadata"]["filters"] if f["name"] == "status")

    assert set(options(await search.get_filter_metadata("findings", current_user=ALICE))) == VALID_FINDING_STATUSES
    assert set(options(await search.get_filter_metadata("scans", current_user=ALICE))) == {s.value for s in ScanState}


# ---------------------------------------------------------------------------
# Analytics, charts, UI, scan service
# ---------------------------------------------------------------------------

@pytest.fixture()
def client(scans):
    app = FastAPI()
    for module in (analytics, charts, dashboard, ui):
        app.include_router(module.router)
    app.dependency_overrides[get_current_user_dependency] = lambda: ROOT
    with TestClient(app) as test_client:
        yield test_client


def test_coverage_uses_the_recorded_endpoint_inventory(client):
    body = client.get("/api/v1/analytics/coverage", params={"scan_id": "alice-scan"}).json()
    assert (body["total_endpoints"], body["tested_endpoints"], body["coverage_percentage"]) == (2, 1, 50.0)
    none = client.get("/api/v1/analytics/coverage", params={"scan_id": "bob-scan"}).json()
    assert (none["total_endpoints"], none["tested_endpoints"], none["coverage_percentage"]) == ("unknown", "unknown", None)


def test_scans_per_day_counts_only_the_window(client):
    month = client.get("/api/v1/analytics/performance").json()
    assert month["scans_in_window"] == 1 and month["scans_per_day"] == pytest.approx(1 / 30)
    year = client.get("/api/v1/analytics/performance", params={"period": "1y"}).json()
    assert year["scans_per_day"] == pytest.approx(2 / 365)
    assert client.get("/api/v1/analytics/performance", params={"period": "2d"}).status_code == 400


@pytest.mark.parametrize("confidence", [None, "high", "0.4", float("nan")])
def test_odd_confidence_values_do_not_500(client, scans, confidence):
    for scan in scans.orchestrator.jobs.values():
        scan.findings = [{"vulnerability": "x", "endpoint": "/x", "severity": None, "confidence": confidence,
                          "cvss_score": "7.5"}]
    for path in ("exploitability", "risk-score", "cvss", "dashboard", "compliance", "owasp-top10"):
        assert client.get(f"/api/v1/analytics/{path}").status_code == 200, path
    assert client.get("/api/v1/analytics/risk-score", params={"scan_id": "alice-scan"}).status_code == 200
    compared = client.post("/api/v1/analytics/compare", params={"scan1_id": "alice-scan", "scan2_id": "bob-scan"})
    assert compared.status_code == 200, compared.text


def test_chart_validation_and_network_graph(client):
    assert client.get("/api/v1/charts/trend-line", params={"metric": "bogus"}).status_code == 400
    assert client.post("/api/v1/charts/custom", json={"type": "bar", "query": {}}).status_code == 200
    assert client.post("/api/v1/charts/custom", json={"type": "bar", "query": {"x": 1}}).status_code == 400
    assert client.post("/api/v1/charts/custom", json={"type": "radar"}).status_code == 400
    graph = client.get("/api/v1/charts/network-graph").json()
    ids = {n["id"] for n in graph["nodes"]}
    assert graph["edges"] and all(e["from"] in ids and e["to"] in ids for e in graph["edges"])
    assert graph["node_count"] == len(graph["nodes"])


def test_theme_is_validated(client):
    assert client.put("/api/v1/ui/theme", json="<script>").status_code == 422
    assert client.put("/api/v1/ui/preferences", json={"theme": "neon"}).status_code == 422


def test_storage_failure_is_an_error_without_internals(client, scans):
    scans.orchestrator.broken = True
    for path in ("analytics/severity-distribution", "analytics/cwe", "charts/heatmap", "dashboard/quick-stats",
                 "dashboard/recent-activity"):
        response = client.get(f"/api/v1/{path}")
        assert response.status_code == 500, path
        assert "disk on fire" not in response.text and "Could not list" not in response.text


@pytest.mark.asyncio
async def test_scan_service_does_not_turn_storage_errors_into_empty_lists(scans):
    scans.orchestrator.broken = True
    with pytest.raises(ScanStorageError):
        await scans.list_scans()
    with pytest.raises(ScanStorageError):
        await scans.list_scans(requesting_user=ALICE)
    with pytest.raises(ScanStorageError):
        await scans.get_findings("alice-scan")

    class BrokenStore:
        async def list_findings(self, job_id):
            raise OSError("findings table unreadable")

    scans.orchestrator.broken = False
    scans.orchestrator.storage = BrokenStore()
    with pytest.raises(ScanStorageError):
        await scans.get_findings("alice-scan")
    assert await scans.get_findings("missing") == []
