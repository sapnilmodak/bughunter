"""Regression tests: batch execution, finding comments, active scanner-module gating,
SARIF import, and code-audit false-positive rules applying to derived results."""

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient

from siorf.api.dependencies import get_database
from siorf.api.routers import batch, comments, scanner_modules
from siorf.code_audit import suppressions
from siorf.code_audit.deep_review import VERDICT_BLOCKED, VERDICT_CLEAR, refresh_review_indexes
from siorf.scanner_modules import ScannerModuleEngine, access, get_scanner_module


def _batch_client():
    app = FastAPI()
    seen = []

    @app.post("/api/v1/echo/{name}")
    async def echo(name: str, request: Request):
        seen.append((name, request.headers.get("authorization"), request.headers.get("host")))
        if name == "denied":
            raise HTTPException(status_code=403, detail="no")
        return {"name": name}

    app.include_router(batch.router)
    app.dependency_overrides[get_database] = lambda: SimpleNamespace(execute=AsyncMock())
    for route in batch.router.routes:
        for dependency in route.dependant.dependencies:
            if getattr(dependency.call, "__name__", "") not in {"get_database"}:
                app.dependency_overrides[dependency.call] = lambda: {"user_id": "alice"}
    return TestClient(app), seen


def _run_batch(client, names, stop, **headers):
    operations = [{"method": "POST", "path": f"/api/v1/echo/{name}"} for name in names]
    response = client.post("/api/v1/batch", json={"operations": operations, "stop_on_error": stop},
                           headers={"authorization": "Bearer t", **headers})
    assert response.status_code == 200, response.text
    return response.json()


def test_batch_stop_on_error_only_stops_on_a_failure_and_counts_http_errors():
    client, seen = _batch_client()
    body = _run_batch(client, ["a", "b", "denied", "c"], True)
    assert (body["success_count"], body["error_count"]) == (2, 1)
    assert [name for name, _, _ in seen] == ["a", "b", "denied"]
    assert body["results"][2]["success"] is False and body["results"][2]["error"] == "no"


def test_batch_never_leaves_the_process_whatever_the_host_header_says():
    client, seen = _batch_client()
    body = _run_batch(client, ["a"], False, host="attacker.invalid")
    assert body["success_count"] == 1
    assert seen == [("a", "Bearer t", "localhost")]


@pytest.mark.parametrize("path", ["//attacker.invalid/x", "/api/v1/%62atch", "/api/v1//batch",
                                  "/api/v1/x/../batch"])
def test_batch_rejects_foreign_and_disguised_paths(path):
    request = SimpleNamespace()
    with pytest.raises(ValueError):
        asyncio.run(batch._execute_operation(request, batch.BatchOperation(method="POST", path=path)))


class _CommentDB:
    def __init__(self):
        self.executed = []

    async def fetchone(self, query, params=()):
        return {"comment_id": "c1", "user_id": "author", "finding_id": "s_0", "created_at": 1.0}

    async def execute(self, query, params=()):
        self.executed.append(query)

    async def get_user(self, user_id):
        return {"username": user_id}


def test_admin_may_edit_and_delete_others_comments_but_operators_may_not(monkeypatch):
    db = _CommentDB()
    monkeypatch.setattr(comments, "shared_database", lambda: db)
    monkeypatch.setattr(comments, "log_activity", AsyncMock())
    admin = {"user_id": "root", "role": "admin", "permissions": ["system:admin"]}
    operator = {"user_id": "other", "role": "operator", "permissions": ["findings:read"]}
    updated = asyncio.run(comments.update_comment("c1", comments.CommentUpdate(content="x"), admin))
    assert updated.user_id == "author"
    asyncio.run(comments.delete_comment("c1", admin))
    with pytest.raises(HTTPException) as caught:
        asyncio.run(comments.delete_comment("c1", operator))
    assert caught.value.status_code == 403


def test_comments_require_access_to_the_finding(monkeypatch):
    service = SimpleNamespace(get_finding=AsyncMock(return_value=None))
    monkeypatch.setattr(comments, "scan_service", service)
    user = {"user_id": "other", "role": "operator"}
    for call in (comments.list_comments("scan_0", 50, 0, user),
                 comments.create_comment("scan_0", comments.CommentCreate(content="x"), user),
                 comments.list_comments("not-a-finding-id", 50, 0, user)):
        with pytest.raises(HTTPException) as caught:
            asyncio.run(call)
        assert caught.value.status_code == 404


class _TargetsDB:
    async def fetchall(self, query, params=()):
        return [{"target_id": "t", "target": "allowed.example", "engagement_name": "e",
                 "added_by": "a", "added_at": 0.0}]


@pytest.mark.parametrize("target, config, status", [
    ("https://other.example", {}, 403),
    ("https://allowed.example", {"target_url": "https://other.example/x"}, 403),
    ("https://allowed.example@other.example/", {}, 400),
    ("https://allowed.example:x@other.example/", {}, 400),
])
@pytest.mark.parametrize("module_id", ["nuclei-templates", "sqlmap-injection"])
def test_active_modules_require_an_authorized_target(module_id, target, config, status):
    service = SimpleNamespace(save_run=AsyncMock(), find_by_idempotency_key=AsyncMock())
    payload = scanner_modules.ScannerModuleRunCreate(module_id=module_id, target=target, config=config)
    with pytest.raises(HTTPException) as caught:
        asyncio.run(scanner_modules.start_run(payload, None, service, {"user_id": "u"}, None, _TargetsDB()))
    assert caught.value.status_code == status
    service.save_run.assert_not_called()


def test_authorized_active_module_still_needs_a_campaign_when_required(monkeypatch):
    asyncio.run(access.check_run_access(
        _TargetsDB(), {"user_id": "u"}, "nuclei-templates", "https://allowed.example/a", {}))
    monkeypatch.setenv("CAMPAIGN_REQUIRED_FOR_SCANS", "true")
    service = SimpleNamespace(save_run=AsyncMock())
    payload = scanner_modules.ScannerModuleRunCreate(module_id="nuclei-templates", target="https://allowed.example")
    with pytest.raises(HTTPException) as caught:
        asyncio.run(scanner_modules.start_run(payload, None, service, {"user_id": "u"}, None, _TargetsDB()))
    assert caught.value.status_code == 422
    service.save_run.assert_not_called()


def test_server_paths_are_limited_to_own_uploads_and_listed_directories(tmp_path, monkeypatch):
    uploads = tmp_path / "uploads"
    (uploads / "ab").mkdir(parents=True)
    mine = uploads / "ab" / "abc_1"
    mine.write_bytes(b"apk")
    secret = tmp_path / ".env"
    secret.write_text("x")
    monkeypatch.setenv("STORAGE_PATH", str(uploads))
    monkeypatch.delenv("SIORF_SCANNER_ARTIFACT_ROOTS", raising=False)
    db = SimpleNamespace(fetchone=AsyncMock(return_value={"uploaded_by": "alice"}))

    def check(user, target, config=None, role="operator"):
        asyncio.run(access.check_run_access(
            db, {"user_id": user, "role": role}, "mobile-app-security", target, config or {}))

    def denied(*args, **kwargs):
        with pytest.raises(access.ScannerAccessDenied) as caught:
            check(*args, **kwargs)
        return caught.value.status_code

    check("alice", str(mine))
    check("root", str(mine), role="admin")
    assert denied("mallory", str(mine)) == 403
    assert denied("alice", str(secret)) == 403
    assert denied("root", str(secret), role="admin") == 403
    assert denied("alice", "app", {"source_archive": str(secret)}) == 403
    assert denied("alice", str(uploads / "ab" / ".." / ".." / ".env")) == 403
    monkeypatch.setenv("SIORF_SCANNER_ARTIFACT_MAX_BYTES", "2")
    assert denied("alice", str(mine)) == 413
    monkeypatch.delenv("SIORF_SCANNER_ARTIFACT_MAX_BYTES")
    monkeypatch.setenv("SIORF_SCANNER_ARTIFACT_ROOTS", str(tmp_path))
    check("mallory", str(secret))


def test_sqlmap_tamper_cannot_name_a_file():
    engine = ScannerModuleEngine()
    with pytest.raises(ValueError):
        asyncio.run(engine._scan_sqlmap(get_scanner_module("sqlmap-injection"),
                                        "https://allowed.example", {"tamper": "/tmp/evil.py"}))


def test_sarif_import_stores_findings_and_rejects_malformed_runs():
    service = SimpleNamespace(save_run=AsyncMock())
    sarif = {"runs": [{"tool": {"driver": {"name": "semgrep"}}, "results": [
        {"ruleId": "r1", "level": "error", "message": {"text": "bad"}, "locations": [
            {"physicalLocation": {"artifactLocation": {"uri": "a.py"}, "region": {"startLine": 3}}}]}]}]}
    body = asyncio.run(scanner_modules.import_sarif(sarif, service, {}))
    assert body["imported_results"] == 1
    results = service.save_run.await_args.kwargs["results"]
    assert results["findings"][0]["severity"] == "high"
    assert results["findings"][0]["evidence"]["uri"] == "a.py"
    engine = ScannerModuleEngine()
    assert engine.to_junit(results["module"], results["target"], results["findings"]).count("<testcase") == 1

    for bad in ({"runs": ["x"]}, {"runs": [{"results": "x"}]}, {"runs": [{"tool": "x"}]}):
        with pytest.raises(HTTPException) as caught:
            asyncio.run(scanner_modules.import_sarif(bad, service, {}))
        assert caught.value.status_code == 400


def test_suppression_rule_reaches_verdict_cards_score_and_ci_comments():
    finding = {"category": "possible_hardcoded_secret", "rule_id": "secret", "file": "app/a.py", "line": 2,
               "severity": "high", "description": "key", "confidence_tier": "confirmed",
               "review_bucket": "confirmed", "evidence": {}}
    results = refresh_review_indexes({
        "files_scanned": 1, "honesty_score": 97, "honesty_band": "clean",
        "findings": [dict(finding)], "evidence_cards": [dict(finding)],
        "workbook_tables": [{"sheet": "Evidence POC Detailed", "rows": [
            {"Evidence File": "app/a.py", "Line(s)": "2", "Finding": "key"}], "row_count": 1}],
    })
    assert results["final_verdict"] == VERDICT_BLOCKED and results["pr_comments"]

    rules = [{"scope": "rule", "rule_id": "secret", "reason": "fixture"}]
    assert suppressions.apply_to_results(results, rules)
    assert results["final_verdict"] == VERDICT_CLEAR
    assert results["pr_comments"] == [] and results["evidence_cards"] == []
    assert results["honesty_score"] == 100
    assert results["review_buckets"] == {"confirmed": 0, "needs_review": 0, "suppressed": 1}
    assert results["workbook_tables"][0]["rows"] == []
