"""First-run guidance: what can be ingested right now, ingest-everything, and the Platform Intelligence adapter."""
import textwrap

import pytest

from siorf.intelligence.adapters import ADAPTERS
from siorf.platform_audit.service import PlatformAuditService
from tests.intelligence.helpers import add_asm, add_dast, add_job, add_upload_scan, sqli

pytestmark = pytest.mark.asyncio


def by_id(ready):
    return {i["adapter_id"]: i for i in ready["items"]}


async def test_readiness_explains_every_adapter_state(svc, db):
    r = by_id(await svc.ingestion_readiness("w1", ADAPTERS))
    assert r["asm-assets"]["state"] == "no_source_data" and r["asm-assets"]["source_rows_available"] == 0
    assert "ASM" in r["asm-assets"]["hint"] and r["asm-assets"]["ui_path"] == "/asm"                      # tells the user where the data comes from
    assert r["platform-audit"]["state"] == "source_missing" and r["platform-audit"]["source_rows_available"] is None   # pa_* tables never created: not "0"

    await add_asm(db, "domain", "example.com")
    await add_job(db, "j1", "w1")
    await add_dast(db, "j1", sqli(), created=100.0)
    await add_job(db, "j2", "w2")
    await add_dast(db, "j2", sqli(vulnerability="XSS", parameter="q"), created=100.0)
    r = by_id(await svc.ingestion_readiness("w1", ADAPTERS))
    assert r["asm-assets"]["state"] == "ready" and r["asm-assets"]["needs_assignment"] is True and r["asm-assets"]["runnable"] is True
    assert r["dast-findings"]["source_rows_available"] == 1 and r["dast-findings"]["needs_assignment"] is False      # only THIS workspace's rows are counted
    assert by_id(await svc.ingestion_readiness("w2", ADAPTERS))["dast-findings"]["source_rows_available"] == 1

    await svc.ingest(ADAPTERS["asm-assets"], "w1", "alice", {"assign_unscoped": True})
    r = by_id(await svc.ingestion_readiness("w1", ADAPTERS))
    assert r["asm-assets"]["state"] == "synced" and r["asm-assets"]["owner"] == "this_workspace" and r["asm-assets"]["records_ingested"] == 1
    other = by_id(await svc.ingestion_readiness("w2", ADAPTERS))["asm-assets"]
    assert other["state"] == "owned_elsewhere" and other["runnable"] is False and other["owner"] == "another_workspace"   # never offered to a second tenant

    await add_asm(db, "domain", "new.example.com")
    r = by_id(await svc.ingestion_readiness("w1", ADAPTERS))["asm-assets"]
    assert r["state"] == "new_data" and r["pending_estimate"] == 1
    s = (await svc.ingestion_readiness("w1", ADAPTERS))["summary"]
    assert s["with_data"] == 2 and s["runnable"] == 2 and s["needs_assignment"] == 0 and s["total_ingested"] == 1      # asm (new rows) + dast; asm already owned here


async def test_a_batch_running_now_is_reported_but_a_dead_one_is_not(svc, db):
    await add_asm(db, "domain", "example.com")
    b, _ = await svc.create_batch(ADAPTERS["asm-assets"], "w1", "alice")                                  # registered 'running', never finished
    assert by_id(await svc.ingestion_readiness("w1", ADAPTERS))["asm-assets"]["running"] is True
    await db.execute("UPDATE ic_batches SET started_at=? WHERE batch_id=?", (1.0, b["batch_id"]))        # a crashed process left it behind long ago
    assert by_id(await svc.ingestion_readiness("w1", ADAPTERS))["asm-assets"]["running"] is False


# ---------------------------------------------------------------- Platform Intelligence -> Intelligence Core
async def test_platform_audit_adapter_ingests_findings_with_triage_and_evidence(svc, db, tmp_path):
    project = tmp_path / "proj"

    def w(rel, text):
        p = project / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(text), encoding="utf-8")
    w("api/main.py", 'from fastapi import FastAPI\napp = FastAPI()\n@app.post("/items")\ndef create(): ...\n')
    w("Dockerfile", "FROM python:3.12\nCOPY . .\n")
    audit = PlatformAuditService(db, project)
    run = await audit.create_run("u1", "w1")
    await audit.start_run(run["run_id"], "u1")
    await audit.wait(run["run_id"])
    assert (await audit.get_run(run["run_id"]))["status"] == "completed"
    items = (await audit.list_findings(run["run_id"], None, None, None, None, 50, 0, "severity_rank", False))["items"]
    root_fp = next(i for i in items if i["fingerprint"].startswith("deploy:root:"))
    await audit.update_finding(root_fp["finding_id"], "accepted_risk", "internal tooling image", "u1")

    ready = by_id(await svc.ingestion_readiness("w1", ADAPTERS))["platform-audit"]
    assert ready["state"] == "ready" and ready["source_rows_available"] == 1
    b = await svc.ingest(ADAPTERS["platform-audit"], "w1", "alice", {"assign_unscoped": True})
    assert b["status"] == "completed" and b["counts"]["records_ok"] == 1 and b["counts"]["findings_created"] >= 2, b

    assert (await svc.list_assets("w1", asset_type="repository"))["total"] == 1
    files = {a["display_name"] for a in (await svc.list_assets("w1", asset_type="source_file"))["items"]}
    assert "Dockerfile" in files and "api/main.py" in files
    fs = (await svc.list_findings("w1"))["items"]
    accepted = next(f for f in fs if "Dockerfile" in f["title"])
    assert accepted["lifecycle_status"] == "accepted_risk"                                              # triage made in Platform Intelligence carries over
    auth = next(f for f in fs if "main.py" in f["title"])
    assert auth["source_engine"] == "platform_audit" and auth["lifecycle_status"] == "new" and auth["verification_status"] == "unverified"
    d = await svc.get_finding("w1", auth["finding_id"])
    assert d["evidence"] and d["evidence"][0]["evidence_type"] == "code_location"                        # file/line/hash, never the source itself

    again = await svc.ingest(ADAPTERS["platform-audit"], "w1", "alice", {})
    assert again["counts"]["findings_created"] == 0 and again["counts"]["assets_created"] == 0         # idempotent
    assert by_id(await svc.ingestion_readiness("w1", ADAPTERS))["platform-audit"]["state"] == "synced"
    assert by_id(await svc.ingestion_readiness("w2", ADAPTERS))["platform-audit"]["state"] == "no_source_data"      # w1's run is not w2's data


async def test_platform_audit_runs_of_others_and_ownerless_runs_are_not_read(svc, db, tmp_path):
    from siorf.api.services.tenant_assignment_service import TenantAssignmentService

    audit = PlatformAuditService(db, tmp_path)
    await audit.ensure_schema()
    await db.execute("INSERT OR IGNORE INTO workspace_members (workspace_id, user_id, role, joined_at) VALUES ('w1','alice','member',1)")
    ids = {}
    for name, actor, ws in (("mine", "alice", None), ("here", "someone", "w1"), ("theirs", "alice", "w2"),
                            ("outsider", "mallory", None), ("ownerless", None, None)):
        ids[name] = (await audit.create_run(actor, ws))["run_id"]
    await db.execute("UPDATE pa_runs SET status='completed', completed_at=100")

    async def read():
        return {rec.source.id async for rec in ADAPTERS["platform-audit"].read(db, "w1", {"assign_unscoped": True})}

    assert await read() == {ids["mine"], ids["here"]}
    assert by_id(await svc.ingestion_readiness("w1", ADAPTERS))["platform-audit"]["source_rows_available"] == 2
    admin = {"user_id": "root", "role": "admin", "permissions": []}
    await TenantAssignmentService(db).assign(admin, "w1", [("platform_audit", ids["ownerless"])])
    assert await read() == {ids["mine"], ids["here"], ids["ownerless"]}


async def test_auditing_the_same_target_twice_is_one_repository_not_two(svc, db, tmp_path):
    root = tmp_path / "a"
    (root / "app").mkdir(parents=True)
    (root / "app" / "main.py").write_text('from fastapi import FastAPI\napp = FastAPI()\n@app.post("/x")\ndef x(): ...\n')
    audit = PlatformAuditService(db, root)
    for _ in range(2):
        run = await audit.create_run("u1", "w1")
        await audit.start_run(run["run_id"], "u1")
        await audit.wait(run["run_id"])
    b = await svc.ingest(ADAPTERS["platform-audit"], "w1", "alice", {"assign_unscoped": True})
    assert b["counts"]["records_ok"] == 2                                          # both runs are read ...
    assert (await svc.list_assets("w1", asset_type="repository"))["total"] == 1   # ... and merge into one repository (same audit scope)
    before = (await svc.list_findings("w1"))["total"]
    await svc.ingest(ADAPTERS["platform-audit"], "w1", "alice", {})
    assert before >= 1 and (await svc.list_findings("w1"))["total"] == before                                    # re-observed findings are not duplicated
