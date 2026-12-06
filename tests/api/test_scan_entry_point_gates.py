"""Every way of starting or reading a scan applies the same permission, ownership, campaign and
target checks as REST create; plus finding-status sync, scheduler ownership, scanner-module
retargeting, extension uninstall and ASM removal tracking."""
from types import SimpleNamespace

import pytest
import pytest_asyncio
from fastapi import HTTPException

from siorf.api.auth.rbac import Permission, get_permissions_for_role
from siorf.api.graphql.schema import schema
from siorf.api.routers import findings as findings_router
from siorf.api.routers import scans as scans_router
from siorf.api.services.schedule_service import ScheduleDenied, ScheduleService
from siorf.api.services.scan_service import ScanService
from siorf.controller.models import ScanJob, ScanState
from siorf.scanner_modules.access import strip_retargeting_overrides
from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository
from siorf.storage.database import Database

TARGET = "https://shop.example.com"


def user(user_id, role="operator"):
    return {"user_id": user_id, "username": user_id, "role": role,
            "permissions": [p.value for p in get_permissions_for_role(role)]}


ALICE, BOB, VIEWER = user("alice"), user("bob"), user("vera", "viewer")
NOBODY = {"user_id": "nobody", "role": "none", "permissions": []}


class Orchestrator:
    def __init__(self, storage):
        self.storage, self.jobs = storage, {}

    async def _ensure_storage(self):
        return None

    async def _persist_job(self, job):
        self.jobs[job.job_id] = job

    async def count_active_scans_for_target(self, target):
        return len([j for j in self.jobs.values() if j.target == target and j.state == ScanState.RUNNING])

    async def get_active_job_for_target(self, target):
        return next((j for j in self.jobs.values() if j.target == target and j.state == ScanState.RUNNING), None)

    async def create_scan_job(self, target, config):
        job = ScanJob(job_id=f"job{len(self.jobs)}", target=target, state=ScanState.PENDING, config=config,
                      created_at=1.0, updated_at=1.0)
        self.jobs[job.job_id] = job
        return job

    async def start_scan(self, job_id):
        return None

    async def get_job_status(self, job_id):
        return self.jobs.get(job_id)

    async def get_all_jobs(self, limit=None, offset=None, **_):
        return list(self.jobs.values())[offset or 0:][:limit]

    async def count_jobs(self, **_):
        return len(self.jobs)


@pytest_asyncio.fixture
async def env(monkeypatch):
    monkeypatch.delenv("CAMPAIGN_REQUIRED_FOR_SCANS", raising=False)
    db = Database(db_path=":memory:")
    await db.connect()
    await AuthorizedTargetsRepository(db).add_target("shop.example.com", "test", "admin")
    for person in (ALICE, BOB, VIEWER):
        await db.execute(
            "INSERT INTO users (user_id, username, password_hash, role, active, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (person["user_id"], person["user_id"], "x", person["role"], 1, 1.0, 1.0))
    orchestrator = Orchestrator(db)
    service = ScanService(orchestrator)

    async def get_database():
        return db

    monkeypatch.setattr("siorf.api.dependencies.get_database", get_database)
    monkeypatch.setattr("siorf.api.dependencies.get_scan_service", lambda: service)
    monkeypatch.setattr("siorf.storage.database_factory.create_database", lambda: db)
    monkeypatch.setattr(scans_router, "scan_service", service)
    monkeypatch.setattr(findings_router, "scan_service", service)
    yield SimpleNamespace(db=db, jobs=orchestrator.jobs, service=service)
    await db.close()


def _job(env, job_id="theirs", owner="bob", findings=None, **config):
    env.jobs[job_id] = ScanJob(
        job_id=job_id, target=TARGET, state=ScanState.COMPLETED, config={"_owner_user_id": owner, **config},
        created_at=1.0, updated_at=1.0,
        findings=findings if findings is not None else [
            {"vulnerability": "xss", "endpoint": f"{TARGET}/q", "severity": "high"}],
    )


async def gql(query, who):
    return await schema.execute(query, context_value={"user": who, "request": SimpleNamespace(headers={})})


# ---------------------------------------------------------------- GraphQL
CREATE = 'mutation { createScan(target: "%s") { jobId } }'


@pytest.mark.asyncio
async def test_graphql_create_needs_permission(env):
    result = await gql(CREATE % TARGET, VIEWER)
    assert "scans:create" in result.errors[0].message
    assert env.jobs == {}


@pytest.mark.asyncio
async def test_graphql_create_sets_the_owner_and_ignores_forged_server_fields(env):
    result = await schema.execute(
        'mutation($c: JSON) { createScan(target: "%s", config: $c) { jobId } }' % TARGET,
        variable_values={"c": {"_owner_user_id": "bob", "_workspace_id": "not-mine"}},
        context_value={"user": ALICE, "request": SimpleNamespace(headers={})})
    assert result.errors is None
    config = env.jobs[result.data["createScan"]["jobId"]].config
    assert config["_owner_user_id"] == "alice" and "_workspace_id" not in config
    assert config["profile"] == "active-safe"


@pytest.mark.asyncio
async def test_graphql_create_enforces_targets_and_campaigns(env, monkeypatch):
    result = await gql(CREATE % "https://evil.example.net", ALICE)
    assert "Authorized Targets" in result.errors[0].message
    monkeypatch.setenv("CAMPAIGN_REQUIRED_FOR_SCANS", "true")
    result = await gql(CREATE % TARGET, ALICE)
    assert "campaign_id" in result.errors[0].message
    assert env.jobs == {}


@pytest.mark.asyncio
async def test_graphql_reads_are_owner_scoped(env):
    _job(env)
    query = '{ scan(scanId: "theirs") { jobId } scans { jobId } findings { findingId } one: findings(scanId: "theirs") { findingId } }'
    mine = await gql(query, ALICE)
    assert mine.errors is None
    assert mine.data == {"scan": None, "scans": [], "findings": [], "one": []}
    owners = await gql(query, BOB)
    assert owners.data["scan"] == {"jobId": "theirs"} and len(owners.data["findings"]) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("query, permission", [
    ('{ scan(scanId: "theirs") { jobId } }', "scans:read"),
    ("{ scans { jobId } }", "scans:read"),
    ("{ findings { findingId } }", "findings:read"),
])
async def test_graphql_reads_need_permission(env, query, permission):
    _job(env, owner="nobody")
    result = await gql(query, NOBODY)
    assert permission in result.errors[0].message


@pytest.mark.asyncio
async def test_graphql_subscription_checks_permission_and_ownership(env):
    _job(env)
    for who, expected in ((NOBODY, "scans:read"), (ALICE, "not found")):
        stream = await schema.subscribe('subscription { scanUpdates(scanId: "theirs") { jobId } }',
                                        context_value={"user": who})
        with pytest.raises(Exception, match=expected):
            await stream.__anext__()


@pytest.mark.asyncio
async def test_an_active_scan_of_another_user_is_not_handed_out(env):
    _job(env)
    env.jobs["theirs"].state = ScanState.RUNNING
    with pytest.raises(ValueError, match="Another user"):
        await env.service.create_scan(target=TARGET, requesting_user=ALICE)
    job, reused = await env.service.create_scan(target=TARGET, requesting_user=BOB)
    assert reused and job.job_id == "theirs"


# ---------------------------------------------------------------- clone and retest
@pytest.mark.asyncio
async def test_clone_passes_the_campaign_gate(env, monkeypatch):
    _job(env, owner="alice")
    monkeypatch.setenv("CAMPAIGN_REQUIRED_FOR_SCANS", "true")
    with pytest.raises(HTTPException) as err:
        await scans_router.clone_scan("theirs", request=None, current_user=ALICE, db=env.db)
    assert err.value.status_code == 422 and list(env.jobs) == ["theirs"]


@pytest.mark.asyncio
async def test_clone_stays_in_a_workspace_the_caller_belongs_to(env):
    _job(env, owner="alice", _workspace_id="ws-left")
    with pytest.raises(HTTPException) as err:
        await scans_router.clone_scan("theirs", request=None, current_user=ALICE, db=env.db)
    assert err.value.status_code == 403 and list(env.jobs) == ["theirs"]


@pytest.mark.asyncio
async def test_retest_refused_by_the_campaign_gate_changes_nothing(env, monkeypatch):
    _job(env, owner="alice")
    monkeypatch.setenv("CAMPAIGN_REQUIRED_FOR_SCANS", "true")
    with pytest.raises(HTTPException) as err:
        await findings_router.request_finding_retest("theirs", 0, None, current_user=ALICE, db=env.db)
    assert err.value.status_code == 422
    assert list(env.jobs) == ["theirs"] and "status" not in env.jobs["theirs"].findings[0]


# ---------------------------------------------------------------- finding status table
async def _status(who=None):
    result = await findings_router.get_finding_status("theirs", 0, current_user=who or ALICE)
    return result["current_status"]


@pytest.mark.asyncio
async def test_bulk_retest_and_verify_update_the_status_get_prefers(env):
    _job(env, owner="alice")
    await findings_router.update_finding_status(
        "theirs", 0, findings_router.FindingStatusUpdate(status="triaged"), current_user=ALICE)
    await findings_router.bulk_update_findings(
        findings_router.BulkUpdateRequest(finding_ids=["theirs_0"], updates={"status": "fixed"}), current_user=ALICE)
    assert await _status() == "fixed"
    await findings_router.request_finding_retest(
        "theirs", 0, findings_router.FindingRetestRequest(start_scan=False), current_user=ALICE, db=env.db)
    assert await _status() == "retest-needed"
    await findings_router.verify_finding("theirs", 0, verified=False, notes="noise", current_user=ALICE)
    assert await _status() == "false-positive"


# ---------------------------------------------------------------- schedules
@pytest.mark.asyncio
async def test_scheduled_scan_is_owned_by_the_schedule_owner(env):
    run = await ScheduleService(env.service)._dispatch_schedule(
        "web_scan", {"target": TARGET, "config": {"_owner_user_id": "bob", "campaign_id": "unchecked"}}, "alice")
    config = env.jobs[run].config
    assert config["_owner_user_id"] == "alice" and "campaign_id" not in config
    assert await env.service.get_scan(run, requesting_user=BOB) is None


@pytest.mark.asyncio
@pytest.mark.parametrize("owner, change, reason", [
    ("vera", None, "scans:create"),
    ("alice", "UPDATE users SET role = 'viewer' WHERE user_id = 'alice'", "scans:create"),
    ("alice", "UPDATE users SET active = 0 WHERE user_id = 'alice'", "disabled"),
    ("ghost", None, "no longer exists"),
])
async def test_schedule_owner_is_rechecked_when_it_fires(env, owner, change, reason):
    if change:
        await env.db.execute(change)
    with pytest.raises(ScheduleDenied, match=reason):
        await ScheduleService(env.service)._dispatch_schedule("web_scan", {"target": TARGET}, owner)
    assert env.jobs == {}


@pytest.mark.asyncio
async def test_schedule_ticks_reuse_one_database_handle(env, monkeypatch):
    built = []

    def factory():
        built.append(1)
        return env.db

    monkeypatch.setattr("siorf.storage.database_factory.create_database", factory)
    for _ in range(3):
        await ScheduleService(None).execute_due_schedules()
    assert len(built) == 1


# ---------------------------------------------------------------- scanner module overrides
@pytest.mark.parametrize("override", [
    {"target_url": "https://victim.example.net"},
    {"target_url": "https://shop.example.com@victim.example.net"},
    {"target_url": "https://victim.example.net\\@shop.example.com"},
    {"target_url": "//victim.example.net/x"},
    {"graphql_url": "victim.example.net"},
    {"endpoints": [{"url": "https://victim.example.net/a"}]},
    {"workflow_steps": [{"path": "//victim.example.net/a"}]},
    {"docker_host": "unix:///var/run/docker.sock"},
    {"spec_content": "servers: []"},
    {"artifact_path": "/etc"},
])
def test_module_overrides_cannot_leave_the_scan_target(override):
    kept, dropped = strip_retargeting_overrides(override, TARGET)
    assert kept == {} and dropped == list(override)


def test_module_overrides_on_the_target_are_kept():
    override = {"graphql_url": f"{TARGET}/graphql", "endpoint": "/api/login", "max_templates": 5,
                "endpoints": ["https://SHOP.example.com:8443/a"], "redirect_uri": "https://callback.example.org"}
    assert strip_retargeting_overrides(override, TARGET) == (override, [])


@pytest.mark.asyncio
async def test_the_scan_phase_runs_modules_against_the_authorized_target(monkeypatch):
    from siorf.controller.orchestrator import Orchestrator as RealOrchestrator

    seen = []

    async def run(self, module_id, target, config=None, progress_callback=None):
        seen.append(config)
        return {"findings": []}

    async def record(*_):
        return None

    monkeypatch.setattr("siorf.scanner_modules.ScannerModuleEngine.run", run)
    job = ScanJob(job_id="j", target=TARGET, state=ScanState.RUNNING, created_at=1.0, updated_at=1.0, config={
        "profile": "deep", "scanner_modules": {"modules": ["security-headers"], "security-headers": {
            "target_url": "https://victim.example.net", "max_templates": 7}}})
    fake = SimpleNamespace(_record_event=record, logger=SimpleNamespace(info=print, debug=print))
    await RealOrchestrator._run_scanner_modules_phase(fake, job, {})
    assert seen[0]["target_url"] == TARGET and seen[0]["max_templates"] == 7


# ---------------------------------------------------------------- extensions
def test_uninstalling_an_extension_requires_system_admin():
    from siorf.api.routers import extensions

    route = next(r for r in extensions.router.routes if "DELETE" in r.methods)
    required = [c.cell_contents for d in route.dependant.dependencies for c in (d.call.__closure__ or ())]
    assert required == [Permission.SYSTEM_ADMIN]


# ---------------------------------------------------------------- ASM
@pytest.mark.asyncio
async def test_removed_assets_are_reported_once_and_return_as_new(tmp_path):
    from siorf.api.services.asm_service import ASMService

    db = Database(db_path=str(tmp_path / "asm.db"))
    await db.connect()
    asm = ASMService(db)

    async def ingest(*ports):
        result = await asm.ingest_recon_result(
            "shop.example.com", "r", {"ports": [{"host": "shop.example.com", "port": p} for p in ports]})
        return result["diff"]

    first = await ingest(80, 8080)
    gone = await ingest(80)
    assert gone["removed_count"] == 1 and gone["removed"][0] in first["new"]
    assert (await ingest(80))["removed"] == []
    back = await ingest(80, 8080)
    assert back["new"] == gone["removed"] and back["changed"] == [] and back["removed"] == []
    await db.close()
