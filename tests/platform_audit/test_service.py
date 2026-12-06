import asyncio
import json
import textwrap

import pytest

from siorf.platform_audit.service import STAGES, AuditError, PlatformAuditService
from siorf.storage.database import Database

pytestmark = pytest.mark.asyncio


@pytest.fixture
def repo(tmp_path):
    def w(rel, text):
        p = tmp_path / "repo" / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(text), encoding="utf-8")
    w("siorf/api/routers/a.py", '''
        from fastapi import APIRouter, Depends
        router = APIRouter(prefix="/api/v1/a")
        @router.post("/open")
        async def open_route(): ...
        @router.get("/ok")
        async def ok(u=Depends(require_permission(Permission.SCANS_READ))): ...
    ''')
    w("siorf/s.py", 'X = "CREATE TABLE IF NOT EXISTS t1 (id TEXT PRIMARY KEY)"\n')
    w("tests/test_x.py", "def test_a(): pass\n")
    w("frontend/app/(dashboard)/a/page.tsx", "export default function P(){return null}\n")
    return tmp_path / "repo"


async def run_to_end(svc, actor="u1"):
    run = await svc.create_run(actor)
    await svc.start_run(run["run_id"], actor)
    await svc.wait(run["run_id"])
    return await svc.get_run(run["run_id"])


async def test_full_run_persists_real_results(db, repo):
    svc = PlatformAuditService(db, repo)
    run = await run_to_end(svc)
    assert run["status"] == "completed"
    assert [s["name"] for s in run["stages"]] == STAGES
    assert all(s["status"] == "completed" and s["duration_ms"] is not None for s in run["stages"])
    s = await svc.summary(run["run_id"])
    assert (s["api_endpoints"], s["unauthenticated_api_endpoints"], s["database_tables"], s["tests_discovered"]) == (2, 1, 1, 1)
    assert s["tests_passing"] is None and s["tests_failing"] is None        # never fabricated
    assert s["frontend_status_breakdown"] == {"UI_ONLY": 1}
    f = (await svc.list_findings(run["run_id"], "finding", None, None, None, 50, 0, "severity_rank", False))["items"]
    assert len(f) == 1 and f[0]["severity"] == "high" and f[0]["verification_status"] == "INFERRED"
    detail = await svc.get_finding(f[0]["finding_id"])
    assert detail["evidence"] and detail["evidence"][0]["sha256"]


async def test_results_survive_restart(tmp_path, repo):
    path = str(tmp_path / "persist.db")
    d1 = Database(path); await d1.connect()
    rid = (await run_to_end(PlatformAuditService(d1, repo)))["run_id"]
    d2 = Database(path); await d2.connect()                    # simulates application restart
    svc2 = PlatformAuditService(d2, repo)
    assert (await svc2.get_run(rid))["status"] == "completed"
    assert (await svc2.summary(None))["run_id"] == rid         # latest completed run
    assert (await svc2.list_apis(rid, None, None, None, 10, 0, "path", False))["total"] == 2


async def test_retry_is_idempotent(db, repo):
    svc = PlatformAuditService(db, repo)
    run = await run_to_end(svc)
    before = await svc.summary(run["run_id"])
    await db.execute("UPDATE pa_stages SET status='failed' WHERE run_id=? AND name='api_discovery'", (run["run_id"],))
    await db.execute("UPDATE pa_runs SET status='partially_completed' WHERE run_id=?", (run["run_id"],))
    await svc.start_run(run["run_id"], "u1"); await svc.wait(run["run_id"])
    after = await svc.summary(run["run_id"])
    assert before["api_endpoints"] == after["api_endpoints"] == 2          # no duplicate rows
    st = {s["name"]: s for s in (await svc.get_run(run["run_id"]))["stages"]}
    assert st["api_discovery"]["retry_count"] == 1 and st["repository_discovery"]["retry_count"] == 0


async def test_failed_stage_is_not_reported_as_success(db, repo, monkeypatch):
    svc = PlatformAuditService(db, repo)
    from siorf.platform_audit import scanner
    def boom(self): raise RuntimeError("parse exploded")
    monkeypatch.setattr(scanner.RepoScanner, "database", boom)
    run = await run_to_end(svc)
    st = {s["name"]: s for s in run["stages"]}
    assert st["database_schema"]["status"] == "failed" and "parse exploded" in st["database_schema"]["error"]
    assert run["status"] == "partially_completed" and run["error"]


async def test_cancel_before_start_and_state_guards(db, repo):
    svc = PlatformAuditService(db, repo)
    run = await svc.create_run("u1")
    cancelled = await svc.cancel_run(run["run_id"], "u1")
    assert cancelled["status"] == "cancelled"
    with pytest.raises(AuditError) as e:
        await svc.cancel_run(run["run_id"], "u1")
    assert e.value.status_code == 409
    with pytest.raises(AuditError) as e:
        await svc.get_run("nope")
    assert e.value.status_code == 404


async def test_cancel_mid_run(db, repo, monkeypatch):
    svc = PlatformAuditService(db, repo)
    from siorf.platform_audit import scanner
    run = await svc.create_run("u1")
    orig = scanner.RepoScanner.api_endpoints
    def slow(self):
        asyncio.run_coroutine_threadsafe(svc.cancel_run(run["run_id"], "u1"), loop).result(5)
        self.check_cancel()
        return orig(self)
    loop = asyncio.get_running_loop()
    monkeypatch.setattr(scanner.RepoScanner, "api_endpoints", slow)
    await svc.start_run(run["run_id"], "u1"); await svc.wait(run["run_id"])
    final = await svc.get_run(run["run_id"])
    assert final["status"] == "cancelled"
    st = {s["name"]: s["status"] for s in final["stages"]}
    assert st["api_discovery"] == "cancelled" and st["database_schema"] == "queued"


async def test_finding_workflow_validation_and_audit_event(db, repo):
    svc = PlatformAuditService(db, repo)
    run = await run_to_end(svc)
    fid = (await svc.list_findings(run["run_id"], None, None, None, None, 1, 0, "severity_rank", False))["items"][0]["finding_id"]
    with pytest.raises(AuditError) as e:
        await svc.update_finding(fid, "bogus", None, "u1")
    assert e.value.status_code == 422
    upd = await svc.update_finding(fid, "accepted_risk", "reviewed", "u1")
    assert upd["status"] == "accepted_risk" and upd["updated_by"] == "u1"
    events = (await svc.list_events(run["run_id"], 100, 0))["items"]
    assert any(ev["action"] == "finding.status_changed" for ev in events)


async def test_triage_decisions_carry_over_to_the_next_run(db, repo):
    svc = PlatformAuditService(db, repo)
    first = await run_to_end(svc)
    f = (await svc.list_findings(first["run_id"], "finding", None, None, None, 5, 0, "severity_rank", False))["items"][0]
    await svc.update_finding(f["finding_id"], "accepted_risk", "login is public by design", "alice")
    second = await run_to_end(svc)
    g = (await svc.list_findings(second["run_id"], "finding", None, None, None, 5, 0, "severity_rank", False))["items"][0]
    assert g["fingerprint"] == f["fingerprint"] and g["finding_id"] != f["finding_id"]
    assert (g["status"], g["status_note"], g["updated_by"]) == ("accepted_risk", "login is public by design", "alice")
    # only the triaged fingerprint is inherited; everything else in the new run is still open
    everything = (await svc.list_findings(second["run_id"], None, None, None, None, 100, 0, "severity_rank", False))["items"]
    others = [x for x in everything if x["fingerprint"] != f["fingerprint"]]
    assert all(x["status"] == "open" for x in others)
    # and a different run does not leak the status backwards: the first run's row is unchanged
    assert (await svc.get_finding(f["finding_id"]))["status"] == "accepted_risk"


async def test_retry_rebuilds_input_of_completed_stages(db, repo, monkeypatch):
    svc = PlatformAuditService(db, repo)
    real = PlatformAuditService._st_auth

    async def boom(self, run_id, sc, ctx):
        raise RuntimeError("transient")
    monkeypatch.setattr(PlatformAuditService, "_st_auth", boom)
    run = await run_to_end(svc)
    assert run["status"] == "partially_completed"
    monkeypatch.setattr(PlatformAuditService, "_st_auth", real)
    await svc.start_run(run["run_id"], "u1"); await svc.wait(run["run_id"])
    assert (await svc.get_run(run["run_id"]))["status"] == "completed"
    f = (await svc.list_findings(run["run_id"], "finding", None, None, None, 50, 0, "severity_rank", False))["items"]
    assert [x["fingerprint"] for x in f] == ["auth:siorf/api/routers/a.py"]      # api_discovery was skipped, its result still reached auth


async def test_reopen_is_not_undone_by_an_older_triage_status(db, repo):
    svc = PlatformAuditService(db, repo)

    async def finding(run):
        return (await svc.list_findings(run["run_id"], "finding", None, None, None, 5, 0, "severity_rank", False))["items"][0]
    first = await run_to_end(svc)
    await svc.update_finding((await finding(first))["finding_id"], "false_positive", "looked fine", "alice")
    second = await run_to_end(svc)
    await svc.update_finding((await finding(second))["finding_id"], "open", "it is real", "bob")
    third = await finding(await run_to_end(svc))
    assert (third["status"], third["status_note"], third["updated_by"]) == ("open", "it is real", "bob")
    assert (await finding(await run_to_end(svc)))["status"] == "open"           # and it stays reopened in later runs


async def test_pagination_sort_whitelist_blocks_injection(db, repo):
    svc = PlatformAuditService(db, repo)
    run = await run_to_end(svc)
    p1 = await svc.list_apis(run["run_id"], None, None, None, 1, 0, "path", False)
    p2 = await svc.list_apis(run["run_id"], None, None, None, 1, 1, "path", False)
    assert p1["total"] == 2 and p1["items"][0]["path"] != p2["items"][0]["path"]
    safe = await svc.list_apis(run["run_id"], None, None, None, 10, 0, "path; DROP TABLE pa_apis", False)
    assert safe["total"] == 2
    q = await svc.list_apis(run["run_id"], "x' OR '1'='1", None, None, 10, 0, "path", False)
    assert q["total"] == 0                                       # parameterised


async def test_reports_json_and_csv_reflect_data(db, repo):
    svc = PlatformAuditService(db, repo)
    run = await run_to_end(svc)
    rep = await svc.generate_report(run["run_id"], "json", "u1")
    body = json.loads((await svc.get_report(rep["report_id"]))["content"])
    assert body["summary"]["api_endpoints"] == 2 and body["limitations"]
    csv_rep = await svc.generate_report(run["run_id"], "csv", "u1")
    assert "/api/v1/a/open" in csv_rep["content"]
    with pytest.raises(AuditError) as e:
        await svc.generate_report(run["run_id"], "docx", "u1")
    assert e.value.status_code == 422


async def test_graph_edges_come_from_persisted_relationships(db, repo):
    svc = PlatformAuditService(db, repo)
    run = await run_to_end(svc)
    g = await svc.graph(run["run_id"])
    ids = {n["id"] for n in g["nodes"]}
    assert all(e["source"] in ids and e["target"] in ids and e["basis"] for e in g["edges"])
