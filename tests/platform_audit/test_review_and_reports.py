import json
import textwrap

import pytest

from siorf.platform_audit import reporting
from siorf.platform_audit.review_register import (REGISTER_REL, ReviewRegisterError, evaluate, load_register, main as register_main, pin,
                                                  validate_register)
from siorf.platform_audit.scanner import RepoScanner
from siorf.platform_audit.service import STAGES, AuditError, PlatformAuditService


def w(root, rel, text):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(textwrap.dedent(text), encoding="utf-8")
    return p


REGISTER = {
    "schema_version": 1, "reviewed_at": "2026-11-19", "reviewer": "tester", "verification_method": "static review",
    "findings": [{
        "id": "MR-T-1", "title": "Token stored in plaintext", "severity": "medium", "component": "authentication",
        "description": "d", "impact": "i", "remediation": "hash it",
        "evidence": [{"type": "code_location", "path": "siorf/auth.py", "line_start": 1, "line_end": 2}],
    }],
    "assessments": {"attack_graph": {"title": "AG", "summary": "s", "gaps": [{"id": "G1", "title": "t", "priority": "high", "recommendation": "r"}],
                                     "features": [{"name": "Persistence", "status": "MISSING", "notes": "n", "evidence": [{"path": "siorf/auth.py", "line_start": 1, "line_end": 1}]},
                                                  {"name": "Edges", "status": "PARTIALLY_IMPLEMENTED", "relationship_class": "INFERRED_RELATIONSHIP"}]}},
}


@pytest.fixture
def repo(tmp_path):
    r = tmp_path / "repo"
    w(r, "siorf/auth.py", "TOKEN = 1\nX = 2\n")
    w(r, "siorf/api/routers/a.py", '''
        from fastapi import APIRouter
        router = APIRouter(prefix="/api/v1/a")
        @router.get("/x")
        async def x(): ...
    ''')
    w(r, "siorf/api/middleware/mw.py", "class AuditLogMiddleware(BaseHTTPMiddleware):\n    pass\n")
    w(r, "siorf/controller/pool.py", "import asyncio\nclass JobScheduler:\n    def go(self):\n        asyncio.create_task(self.run())\n")
    w(r, "siorf/agents.py", "class ReconAgent:\n    pass\n")
    w(r, "siorf/storage/database.py", "SQL = \"CREATE TABLE IF NOT EXISTS parent (id TEXT PRIMARY KEY)\"\n")
    w(r, "siorf/svc.py", 'S = "CREATE TABLE IF NOT EXISTS child (id TEXT PRIMARY KEY, parent_id TEXT REFERENCES parent(id))"\n')
    w(r, "alembic/versions/001_a.py", "revision = '001'\ndown_revision = None\ndef upgrade(): pass\ndef downgrade(): pass\n")
    w(r, "siorf/tests_yaml/tests/xss/a.yaml", "id: 1\n")
    w(r, "siorf/tests_yaml/tests/xss/b.yaml", "id: 2\n")
    w(r, "siorf/tests_yaml/tests/sqli/c.yaml", "id: 3\n")      # 2+ categories: sorting DirEntry objects once crashed on real repos
    w(r, REGISTER_REL, json.dumps(REGISTER))
    pin(r)
    return r


async def run_to_end(svc):
    run = await svc.create_run("u1")
    await svc.start_run(run["run_id"], "u1")
    await svc.wait(run["run_id"])
    return await svc.get_run(run["run_id"])


# ---- review register ---------------------------------------------------------
def test_validation_rejects_unsupported_conclusions_and_bad_input():
    bad = json.loads(json.dumps(REGISTER))
    bad["findings"][0]["evidence"] = []
    with pytest.raises(ReviewRegisterError, match="evidence"):
        validate_register(bad)
    bad = json.loads(json.dumps(REGISTER)); bad["findings"][0]["severity"] = "catastrophic"
    with pytest.raises(ReviewRegisterError, match="severity"):
        validate_register(bad)
    bad = json.loads(json.dumps(REGISTER)); bad["findings"][0]["evidence"][0]["path"] = "../../etc/passwd"
    with pytest.raises(ReviewRegisterError, match="repo-relative"):
        validate_register(bad)
    bad = json.loads(json.dumps(REGISTER)); bad["assessments"]["attack_graph"]["features"][0]["status"] = "DONE"
    with pytest.raises(ReviewRegisterError, match="invalid status"):
        validate_register(bad)
    bad = json.loads(json.dumps(REGISTER)); bad["findings"].append(bad["findings"][0])
    with pytest.raises(ReviewRegisterError, match="duplicated"):
        validate_register(bad)


def test_evidence_state_current_then_stale_then_missing(repo):
    sc = RepoScanner(repo)
    ev = evaluate(sc, load_register(sc))
    assert ev["findings"][0]["stale"] is False
    (repo / "siorf/auth.py").write_text("TOKEN = 999\n")            # code changed after review
    ev = evaluate(RepoScanner(repo), load_register(RepoScanner(repo)))
    assert ev["findings"][0]["stale"] is True and ev["findings"][0]["evidence"][0]["state"] == "stale"
    (repo / "siorf/auth.py").unlink()
    ev = evaluate(RepoScanner(repo), load_register(RepoScanner(repo)))
    assert ev["findings"][0]["evidence"][0]["state"] == "missing"


def test_unpinned_evidence_is_never_reported_as_current(tmp_path):
    r = tmp_path / "r"
    w(r, "siorf/auth.py", "x=1\n")
    w(r, REGISTER_REL, json.dumps(REGISTER))                         # no pin()
    sc = RepoScanner(r)
    assert evaluate(sc, load_register(sc))["findings"][0]["stale"] is True


def test_cli_check_exit_codes(repo, capsys):
    assert register_main(["check", str(repo)]) == 0
    (repo / "siorf/auth.py").write_text("changed\n")
    assert register_main(["check", str(repo)]) == 1
    assert "STALE" in capsys.readouterr().out


def test_this_repositorys_own_register_is_valid():
    """The shipped register must parse and cite only files that exist (guards against typos in paths)."""
    from pathlib import Path
    root = Path(__file__).resolve().parents[2]
    sc = RepoScanner(root)
    reg = load_register(sc)
    assert reg and len(reg["findings"]) >= 10 and {"attack_graph", "purple_team", "auth_controls"} <= set(reg["assessments"])
    ev = evaluate(sc, reg)
    missing = [(f["id"], e["path"]) for f in ev["findings"] for e in f["evidence"] if e["state"] == "missing"]
    missing += [(k, e["path"]) for k, a in ev["assessments"].items() for ft in a["features"] for e in ft["evidence"] if e["state"] == "missing"]
    assert missing == []


# ---- stage integration -------------------------------------------------------
@pytest.mark.asyncio
async def test_manual_review_imported_with_verified_status_and_evidence(db, repo):
    svc = PlatformAuditService(db, repo)
    run = await run_to_end(svc)
    assert run["status"] == "completed" and [s["name"] for s in run["stages"]] == STAGES
    f = (await svc.list_findings(run["run_id"], "finding", None, None, "plaintext", 10, 0, "severity_rank", False))["items"]
    assert len(f) == 1 and f[0]["verification_status"] == "VERIFIED_MANUAL"
    detail = await svc.get_finding(f[0]["finding_id"])
    assert detail["evidence"][0]["verification_status"] == "VERIFIED_MANUAL" and detail["evidence"][0]["sha256"]
    a = (await svc.list_items("assessment", run["run_id"], None, None, 10, 0, "name", False))["items"]
    assert a[0]["key"] == "attack_graph" and a[0]["status"] == "current" and a[0]["data"]["features"][0]["status"] == "MISSING"


@pytest.mark.asyncio
async def test_stale_after_code_change_is_surfaced(db, repo):
    (repo / "siorf/auth.py").write_text("TOKEN = 'changed'\n")
    svc = PlatformAuditService(db, repo)
    run = await run_to_end(svc)
    f = (await svc.list_findings(run["run_id"], "finding", None, None, "plaintext", 10, 0, "severity_rank", False))["items"][0]
    assert f["verification_status"] == "STALE_REVIEW" and "STALE" in f["description"]
    assert (await svc.summary(run["run_id"]))["stale_reviews"] == 1


@pytest.mark.asyncio
async def test_malformed_register_fails_the_stage_not_silently(db, repo):
    (repo / REGISTER_REL).write_text("{not json")
    svc = PlatformAuditService(db, repo)
    run = await run_to_end(svc)
    st = {s["name"]: s for s in run["stages"]}
    assert st["manual_review_import"]["status"] == "failed" and "valid JSON" in st["manual_review_import"]["error"]
    assert run["status"] == "partially_completed"


@pytest.mark.asyncio
async def test_repo_without_register_completes_with_nothing_imported(db, repo):
    (repo / REGISTER_REL).unlink()
    svc = PlatformAuditService(db, repo)
    run = await run_to_end(svc)
    st = {s["name"]: s for s in run["stages"]}
    assert st["manual_review_import"]["status"] == "completed" and st["manual_review_import"]["item_count"] == 0


@pytest.mark.asyncio
async def test_runtime_components_and_summary_metrics(db, repo):
    svc = PlatformAuditService(db, repo)
    run = await run_to_end(svc)
    s = await svc.summary(run["run_id"])
    assert (s["middleware"], s["background_workers"], s["agent_types"], s["background_task_call_sites"], s["yaml_assessment_tests"]) == (1, 1, 1, 1, 3)
    lib = (await svc.list_items("module_library", run["run_id"], None, None, 5, 0, "name", False))["items"][0]["data"]
    assert lib["categories"] == {"sqli": 1, "xss": 2}
    assert s["repositories"] == 1 and s["pending_audit_tasks"] == 0 and s["tests_passing"] is None


@pytest.mark.asyncio
async def test_database_overview_comparison_and_unindexed_fk(db, repo):
    svc = PlatformAuditService(db, repo)
    run = await run_to_end(svc)
    ov = (await svc.database_overview(run["run_id"]))["items"][0]["data"]
    assert {e["engine"] for e in ov["engines"]} == {"sqlite"} and ov["table_count"] == 2 and ov["unindexed_foreign_keys"] == 1
    cmp = await svc.database_comparison(run["run_id"])
    assert {t["name"] for t in cmp["runtime_ddl_only"]} == {"parent", "child"} and cmp["alembic_only"] == []
    debt = (await svc.list_findings(run["run_id"], "technical_debt", None, None, "foreign-key", 10, 0, "severity_rank", False))["items"]
    assert debt and "child.parent_id" in debt[0]["description"]
    t = (await svc.list_tables(run["run_id"], "child", 5, 0, "name", False))["items"][0]
    assert (await svc.get_table(t["table_id"]))["relationships"][0]["dst_key"] == "parent"


@pytest.mark.asyncio
async def test_item_detail_includes_findings_and_kind_guard(db, repo):
    svc = PlatformAuditService(db, repo)
    run = await run_to_end(svc)
    svc_item = (await svc.list_items("backend_service", run["run_id"], None, None, 5, 0, "name", False))["items"][0]
    detail = await svc.get_item(svc_item["item_id"])
    assert "findings" in detail and "relationships" in detail
    with pytest.raises(AuditError) as e:
        await svc.get_item_of_kind(svc_item["item_id"], ("engine",))          # wrong kind must 404, not leak
    assert e.value.status_code == 404


# ---- reports ----------------------------------------------------------------
@pytest.mark.asyncio
async def test_report_has_all_18_sections_and_marks_unknowns(db, repo):
    svc = PlatformAuditService(db, repo)
    run = await run_to_end(svc)
    rep = await svc.generate_report(run["run_id"], "json", "u1")
    body = json.loads(rep["content"])
    assert list(body["sections"]) == [k for k, _ in reporting.SECTION_ORDER] and len(body["sections"]) == 18
    assert body["sections"]["test_coverage"]["tests_passing"] is None
    assert body["sections"]["attack_graph_assessment"]["features"][0]["name"] == "Persistence"
    assert any(m["capability"] == "Persistence" and m["status"] == "MISSING" for m in body["sections"]["missing_capabilities"])
    assert body["sections"]["verification_evidence"]["by_verification_status"].get("VERIFIED_MANUAL")
    assert body["sections"]["recommendations"] and body["limitations"]


@pytest.mark.asyncio
async def test_csv_inventories_and_formula_injection_guard(db, repo):
    svc = PlatformAuditService(db, repo)
    run = await run_to_end(svc)
    for inv, needle in (("apis", "/api/v1/a/x"), ("tables", "child"), ("findings", "plaintext"), ("engines", "name"), ("frontend", "name")):
        assert needle in (await svc.generate_report(run["run_id"], "csv", "u1", inv))["content"], inv
    with pytest.raises(AuditError):
        await svc.generate_report(run["run_id"], "csv", "u1", "passwords")
    assert reporting._csv_safe("=HYPERLINK(\"x\")").startswith("'") and reporting._csv_safe("@x").startswith("'")


@pytest.mark.asyncio
async def test_pdf_report_is_a_real_pdf(db, repo):
    pytest.importorskip("reportlab")
    import base64
    svc = PlatformAuditService(db, repo)
    run = await run_to_end(svc)
    rep = await svc.generate_report(run["run_id"], "pdf", "u1")
    raw = base64.b64decode(rep["content"])
    assert raw.startswith(b"%PDF-") and len(raw) > 3000 and b"%%EOF" in raw[-1024:]


@pytest.mark.asyncio
async def test_pdf_without_reportlab_fails_loudly(db, repo, monkeypatch):
    import builtins
    real = builtins.__import__

    def fake(name, *a, **k):
        if name.startswith("reportlab"):
            raise ImportError("no reportlab")
        return real(name, *a, **k)
    svc = PlatformAuditService(db, repo)
    run = await run_to_end(svc)
    monkeypatch.setattr(builtins, "__import__", fake)
    with pytest.raises(AuditError) as e:
        await svc.generate_report(run["run_id"], "pdf", "u1")
    assert e.value.status_code == 501 and "reportlab" in str(e.value)


def test_config_info_exposes_limits_but_no_paths_or_secrets(tmp_path):
    svc = PlatformAuditService(None, tmp_path)
    c = svc.config_info()
    assert c["executes_repository_code"] is False and c["client_supplied_paths_accepted"] is False and c["follows_symlinks"] is False
    assert ".env" not in json.dumps(c["skipped_directories"]) and str(tmp_path) not in json.dumps(c)
    assert c["stages"] == STAGES and c["report_formats"] == ["json", "csv", "pdf"]
