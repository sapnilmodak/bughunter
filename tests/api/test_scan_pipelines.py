"""Scan pipelines end to end: graph rules, tenancy, authorization, and runs through the real
routes, services and scanner engines against SQLite. Only network traffic is replaced."""
import asyncio
import io
import os
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from fastapi import FastAPI

import siorf.api.services.asm_service as asm_services
import siorf.api.services.binary_analysis_service as binary_services
import siorf.api.services.code_audit_service as code_audit_services
import siorf.api.services.container_service as container_services
import siorf.api.services.cspm_service as cspm_services
import siorf.api.services.mobile_service as mobile_services
import siorf.api.services.network_discovery_service as network_services
import siorf.api.services.recon_service as recon_services
import siorf.api.services.sast_service as sast_services
import siorf.api.services.secrets_service as secrets_services
from siorf.api.auth.dependencies import get_current_user_dependency
from siorf.api.auth.rbac import Permission, Role, TenantScope, get_permissions_for_role
from siorf.api.dependencies import get_database
from siorf.api.routers import scan_pipelines
from siorf.scan_pipeline import graph as g
from siorf.scan_pipeline import runners
from siorf.scan_pipeline import service as scan_pipeline_service
from siorf.scan_pipeline.service import ScanPipelineService, get_scan_pipeline_service
from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository
from siorf.storage.database import Database
from tests.mobile.ipa_fixtures import build_ipa_bytes

PERMS = [p.value for p in Permission if p is not Permission.SYSTEM_ADMIN]


def _user(user_id, perms=PERMS, role="operator"):
    return {"user_id": user_id, "username": user_id, "role": role, "permissions": list(perms)}


ALICE, BOB = _user("alice"), _user("bob")


def node(node_id, node_type, **params):
    return {"id": node_id, "type": node_type, "position": {"x": 0, "y": 0}, "params": params}


def chain(*nodes, edges):
    return {"nodes": list(nodes), "edges": [{"source": a, "target": b} for a, b in edges]}


# ---------------------------------------------------------------------- pure rules

def test_catalog_is_consistent():
    for node_type, definition in g.CATALOG.items():
        assert set(definition["accepts"]) <= set(g.CATALOG), node_type
        if definition["permission"]:
            Permission(definition["permission"])
    assert set(runners.SCAN_RUNNERS) | set(g.REPO_SCANNERS) == set(g.SCANNERS)
    assert set(runners.INVENTORY_RUNNERS) == set(g.INVENTORY)


@pytest.mark.parametrize("graph, message", [
    (chain(node("a", "verify"), node("b", "verify"), edges=[("a", "b"), ("b", "a")]), "loop"),
    (chain(node("a", "report"), node("b", "sast"), edges=[("a", "b")]), "cannot connect"),
    (chain(node("a", "nope"), edges=[]), "Unknown node type"),
    (chain(node("a", "sast"), node("a", "sca"), edges=[]), "unique id"),
    (chain(node("a", "gate", max_high=-1), edges=[]), "whole number"),
    (chain(node("a", "cspm", mode="x"), edges=[]), "must be one of"),
    (chain(node("a", "sast"), edges=[("a", "missing")]), "does not exist"),
])
def test_invalid_graphs_are_rejected(graph, message):
    with pytest.raises(g.PipelineError, match=message):
        g.validate_graph(graph)


@pytest.mark.parametrize("graph, message", [
    (chain(node("s", "sast"), edges=[]), "exactly one Git Repository"),
    (chain(node("g", "git_source"), edges=[]), "is required"),
    (chain(node("g", "git_source", repo_url="https://x/y.git"), edges=[]), "not connected"),
    (chain(node("q", "gate"), edges=[]), "at least one"),
    (chain(node("w", "web_scan"), edges=[]), "is required"),
])
def test_incomplete_graphs_cannot_run(graph, message):
    with pytest.raises(g.PipelineError, match=message):
        g.check_runnable(g.validate_graph(graph))


@pytest.mark.parametrize("url", ["file:///etc", "/etc/repo", "http://host/repo", "https://u:p@host/r.git",
                                 "https://token@host/r.git"])
def test_unsafe_repository_urls_are_rejected(url):
    with pytest.raises(g.PipelineError):
        g.check_repo_url(url, allow_local_paths=False)


def test_gate_and_findings_rules():
    results = {"findings": [
        {"rule_id": "r1", "severity": "HIGH", "file": "a.py", "line": 1, "description": "d"},
        {"rule_id": "r2", "severity": "critical", "file": "a.py", "line": 2, "confidence_tier": "suppressed"},
        {"rule_id": "r3", "severity": "moderate", "file": "a.py", "line": 3, "confidence_tier": "needs_review"},
    ]}
    findings, incomplete = g.normalize_findings("sast", results)
    assert [f["severity"] for f in findings] == ["high", "medium"] and not incomplete
    assert g.merge_findings([findings, findings]) == findings
    assert g.apply_filter(findings, {"min_severity": "low", "include_needs_review": False}) == findings[:1]
    limits = {"max_critical": 0, "max_high": 0, "max_medium": None}
    assert g.evaluate_gate(findings, [], limits)["verdict"] == "failed"
    assert g.evaluate_gate([], [], limits)["verdict"] == "passed"
    assert g.evaluate_gate([], ["partial"], limits)["verdict"] == "inconclusive"
    _, incomplete = g.normalize_findings("sca", {"findings": [], "dependencies_unchecked": 2})
    assert len(incomplete) == 2


def test_secret_in_tree_and_history_is_reported_once():
    def leak(source, line=3, snippet="AKIA************WXYZ", **extra):
        return {"rule_id": "aws_access_key", "file": "app.py", "line": line, "severity": "critical",
                "description": "AWS key", "redacted_snippet": snippet, "source": source, **extra}

    def run(*items):
        return g.normalize_findings("secrets", {"findings": list(items)})[0]

    once = run(leak("working_tree"), leak("git_history", commit_sha="abc"))
    assert [f["title"] for f in once] == ["AWS key (also in Git history)"]
    # A rotated value, another line or a history-only leak are separate findings.
    assert len(run(leak("working_tree"), leak("git_history", snippet="AKIA************QRST"))) == 2
    assert len(run(leak("working_tree"), leak("git_history", line=9))) == 2
    assert len(run(leak("git_history"))) == 1
    # A fully masked snippet cannot prove two values are the same.
    assert len(run(leak("working_tree", snippet="******"), leak("git_history", snippet="******"))) == 2
    # A dismissed tree finding must not swallow the history one.
    dismissed = run(leak("working_tree", status="false_positive"), leak("git_history"))
    assert [f["title"] for f in dismissed] == ["AWS key"]


def test_report_neutralises_scanned_content():
    findings, _ = g.normalize_findings("sast", {"findings": [{
        "rule_id": "r", "severity": "high", "file": "a|b.py",
        "description": "<img src=x> [link](javascript:alert(1))\n## injected"}]})
    report = g.build_report("n", findings, [], [], [], [])
    assert "<img" not in report and "[link]" not in report and "\n## injected" not in report
    assert "a\\|b.py" in report


def test_role_permissions():
    operator = get_permissions_for_role(Role.OPERATOR.value)
    assert {Permission.PIPELINE_READ, Permission.PIPELINE_MANAGE, Permission.PIPELINE_RUN} <= operator
    for role in (Role.AUDITOR, Role.VIEWER):
        granted = get_permissions_for_role(role.value)
        assert Permission.PIPELINE_READ in granted
        assert not {Permission.PIPELINE_MANAGE, Permission.PIPELINE_RUN} & granted


# ---------------------------------------------------------------------- through the API

SERVICES = (
    (sast_services, "sast", "SASTService"), (secrets_services, "secrets", "SecretsService"),
    (cspm_services, "cspm", "CSPMService"), (container_services, "container", "ContainerService"),
    (code_audit_services, "code_audit", "CodeAuditService"), (recon_services, "recon", "ReconService"),
    (asm_services, "asm", "ASMService"), (network_services, "network_discovery", "NetworkDiscoveryService"),
    (mobile_services, "mobile", "MobileService"), (binary_services, "binary_analysis", "BinaryAnalysisService"),
)


class Env:
    async def call(self, user, method, path, workspace="A", **kwargs):
        self.user = user
        params = {"workspace_id": workspace} if workspace else {}
        return await self.client.request(method, "/api/v1/pipelines" + path, params=params, **kwargs)

    async def create(self, graph, user=ALICE, workspace="A", name="p"):
        response = await self.call(user, "POST", "", workspace, json={"name": name, "graph": graph})
        assert response.status_code == 201, response.text
        return response.json()["pipeline_id"]

    async def run(self, graph, user=ALICE):
        pipeline_id = await self.create(graph, user)
        response = await self.call(user, "POST", f"/{pipeline_id}/runs")
        assert response.status_code == 202, response.text
        await self.service.wait_for_runs()
        run = (await self.call(user, "GET", f"/runs/{response.json()['run_id']}")).json()
        failures = {n: s["error"] for n, s in run["nodes"].items() if s["error"]}
        return run, failures

    async def upload(self, user, name, content):
        response = await self.call(user, "POST", "/files", workspace=None,
                                   files={"file": (name, content, "application/octet-stream")})
        assert response.status_code == 201, response.text
        return response.json()["file_id"]

    async def authorize(self, target):
        await AuthorizedTargetsRepository(self.db).add_target(target, "test", "alice")


def run_env(tmp_path, monkeypatch, body):
    monkeypatch.setenv("STORAGE_PATH", str(tmp_path / "uploads"))
    monkeypatch.setenv("SIORF_LOCAL_LLM_ENABLED", "false")
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)

    async def main():
        db = Database(str(tmp_path / "pipelines.db"))
        await db.connect()
        env = Env()
        env.db, env.service = db, ScanPipelineService(db)
        for module, name, cls in SERVICES:
            monkeypatch.setattr(module, f"_{name}_service", getattr(module, cls)(db))
        app = FastAPI()
        app.include_router(scan_pipelines.router)
        app.dependency_overrides.update({
            get_current_user_dependency: lambda: env.user, get_database: lambda: db,
            get_scan_pipeline_service: lambda: env.service,
        })
        try:
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
                env.client = client
                for workspace, user_id in (("A", "alice"), ("B", "bob")):
                    await db.execute(
                        "INSERT INTO workspaces (workspace_id, name, created_by, created_at) VALUES (?, ?, ?, ?)",
                        (workspace, workspace, "seed", 1.0))
                    await db.execute(
                        "INSERT INTO workspace_members (workspace_id, user_id, role, joined_at) VALUES (?, ?, ?, ?)",
                        (workspace, user_id, "member", 1.0))
                await body(env)
        finally:
            await db.close()

    asyncio.run(main())


def test_crud_and_tenant_isolation(tmp_path, monkeypatch):
    async def body(env):
        graph = chain(node("g", "git_source", repo_url="https://host/r.git"), node("s", "sast"),
                      edges=[("g", "s")])
        pipeline_id = await env.create(graph)
        assert [p["pipeline_id"] for p in (await env.call(ALICE, "GET", "")).json()] == [pipeline_id]
        assert (await env.call(BOB, "GET", "", "B")).json() == []
        for method, path in (("GET", f"/{pipeline_id}"), ("DELETE", f"/{pipeline_id}"),
                             ("POST", f"/{pipeline_id}/runs"), ("GET", f"/{pipeline_id}/runs")):
            assert (await env.call(BOB, method, path, "B")).status_code == 404, path
        assert (await env.call(BOB, "GET", f"/{pipeline_id}", "A")).status_code == 403
        assert (await env.call(ALICE, "GET", "", None)).status_code == 422
        stored = await env.call(ALICE, "POST", "", json={"name": "x", "graph": chain(
            node("g", "git_source", repo_url="https://u:secret@host/r.git"), edges=[])})
        assert stored.status_code == 400
        updated = await env.call(ALICE, "PUT", f"/{pipeline_id}", json={"name": "new", "graph": graph})
        assert updated.json()["name"] == "new"
        assert (await env.call(ALICE, "DELETE", f"/{pipeline_id}")).status_code == 200
        assert (await env.call(ALICE, "GET", f"/{pipeline_id}")).status_code == 404

    run_env(tmp_path, monkeypatch, body)


def test_run_is_refused_before_any_work(tmp_path, monkeypatch):
    async def no_clone(*_args, **_kwargs):
        raise AssertionError("a refused run must not clone")

    monkeypatch.setattr(runners, "clone", no_clone)

    async def body(env):
        async def refused(graph, status, text, user=ALICE):
            pipeline_id = await env.create(graph)
            response = await env.call(user, "POST", f"/{pipeline_id}/runs")
            assert response.status_code == status and text in response.text, response.text
            assert (await env.call(ALICE, "GET", f"/{pipeline_id}/runs")).json() == []

        git = node("g", "git_source", repo_url="https://host/r.git")
        no_sast = _user("alice", [p for p in PERMS if p != Permission.SAST_CREATE.value])
        await refused(chain(git, node("s", "sast"), edges=[("g", "s")]), 403, "sast:create", no_sast)
        await refused(chain(node("g", "git_source", repo_url="file:///etc"), node("s", "sast"),
                            edges=[("g", "s")]), 400, "only https")
        for node_type, target in (("recon", "example.com"), ("asm", "example.com"),
                                  ("web_scan", "https://example.com")):
            if node_type == "web_scan":
                monkeypatch.setattr(runners, "_scan_service", lambda: object())
            await refused(chain(node("n", node_type, target=target), edges=[]), 403, "not an authorized target")
        await refused(chain(node("n", "network_discovery", target="10.0.0.0/30"), edges=[]), 403, "disabled")
        others_file = await env.upload(BOB, "app.ipa", build_ipa_bytes())
        await refused(chain(node("m", "mobile", file_id=others_file), edges=[]), 400, "not found")

    run_env(tmp_path, monkeypatch, body)


def _make_repo(root: Path) -> Path:
    root.mkdir()
    files = {
        "app.py": (
            "import os, sqlite3\nfrom flask import request\n\n"
            "def run():\n    name = request.args.get('name')\n"
            "    os.system('ping ' + name)\n"
            "    sqlite3.connect('d').execute(\"SELECT * FROM u WHERE n='\" + name + \"'\")\n"),
        "settings.py": 'AWS_ACCESS_KEY_ID = "AKIA' + 'QZ7M3KD9PLW2XN5R"\n',
        "Dockerfile": "FROM ubuntu:latest\nUSER root\nRUN curl http://x/i.sh | sh\n",
        "main.tf": 'resource "aws_s3_bucket" "b" {\n  bucket = "b"\n  acl    = "public-read"\n}\n',
    }
    for name, text in files.items():
        (root / name).write_text(text, encoding="utf-8")
    for command in (["init", "-q"], ["add", "."],
                    ["-c", "user.email=t@example.com", "-c", "user.name=t", "commit", "-q", "-m", "c"]):
        subprocess.run(["git", "-C", str(root), *command], check=True)
    return root


@pytest.mark.skipif(not shutil.which("git"), reason="git is required")
def test_repository_scanners_end_to_end(tmp_path, monkeypatch):
    repo = _make_repo(tmp_path / "repo")
    real = runners.module_config
    monkeypatch.setattr(runners, "module_config", lambda name: {**real(name), "git_allow_local_paths": True})
    scanners = ("sast", "secrets", "cspm", "container", "code_audit")

    async def body(env):
        graph = chain(
            node("g", "git_source", repo_url=str(repo)), *[node(s, s) for s in scanners],
            node("v", "verify", min_severity="low"), node("q", "gate"), node("r", "report"),
            edges=[*[("g", s) for s in scanners], *[(s, "v") for s in scanners], ("v", "q"), ("q", "r")])
        run, failures = await env.run(graph)
        assert run["status"] == "completed", failures
        for scanner in scanners:
            counts = run["nodes"][scanner]["detail"]["counts"]
            assert sum(counts.values()) > 0, (scanner, run["nodes"][scanner]["detail"])
        assert run["verdict"] == "failed"
        report = run["nodes"]["r"]["detail"]["markdown"]
        for scanner in scanners:
            assert f"| {scanner} |" in report, scanner
        assert "AKI\x41QZ7M3KD9PLW2XN5R" not in report
        # Every scanner node left a normal module record in the caller's workspace.
        for table in ("sast_scans", "secrets_scans", "cspm_scans", "container_scans", "code_audits"):
            rows = await env.db.fetchall(f"SELECT tenant_workspace_id, status FROM {table}")
            assert rows and all(r["tenant_workspace_id"] == "A" and r["status"] == "completed" for r in rows), table
        assert (await env.call(BOB, "GET", f"/runs/{run['run_id']}", "B")).status_code == 404

    run_env(tmp_path, monkeypatch, body)


def test_failed_node_skips_everything_below_it(tmp_path, monkeypatch):
    async def failing_clone(*_args, **_kwargs):
        raise RuntimeError("git clone failed")

    monkeypatch.setattr(runners, "clone", failing_clone)

    async def body(env):
        run, _ = await env.run(chain(
            node("g", "git_source", repo_url="https://host/r.git"), node("s", "sast"), node("q", "gate"),
            node("r", "report"), edges=[("g", "s"), ("s", "q"), ("q", "r")]))
        assert run["status"] == "failed" and run["verdict"] is None
        assert [run["nodes"][n]["status"] for n in ("g", "s", "q", "r")] == ["failed"] + ["skipped"] * 3

    run_env(tmp_path, monkeypatch, body)


def test_discovery_nodes_end_to_end(tmp_path, monkeypatch):
    from siorf.api.routers import asm, network_discovery, recon

    order = []

    def engine(label):
        class Engine:
            def __init__(self, **_):
                pass

            async def run_recon(self, target, progress_callback=None):
                order.append(label)
                return {"target": target, "counts": {"subdomains": 2}, "subdomains": []}

            async def run_discovery(self, target, progress_callback=None):
                order.append(label)
                return {"target": target, "counts": {"hosts": 1}}

        return Engine

    monkeypatch.setattr(recon, "ReconEngine", engine("recon"))
    monkeypatch.setattr(asm, "ReconEngine", engine("asm"))
    monkeypatch.setattr(network_discovery, "NetworkDiscoveryEngine", engine("network"))
    real = runners.module_config
    monkeypatch.setattr(runners, "module_config", lambda name: {**real(name), "enabled": True})

    async def body(env):
        await env.authorize("example.com")
        await env.authorize("10.0.0.0/24")
        run, failures = await env.run(chain(
            node("a", "recon", target="example.com"), node("b", "asm", target="example.com"),
            node("c", "network_discovery", target="10.0.0.0/30"), node("r", "report"),
            edges=[("a", "b"), ("b", "c"), ("c", "r")]))
        assert run["status"] == "completed", failures
        assert order == ["recon", "asm", "network"] and run["verdict"] is None
        report = run["nodes"]["r"]["detail"]["markdown"]
        assert "## Recon: example.com" in report and "hosts: 1" in report

    run_env(tmp_path, monkeypatch, body)


def test_web_scan_end_to_end(tmp_path, monkeypatch):
    polls = []

    class ScanService:
        async def create_scan(self, target, config, requesting_user):
            self.config = config
            return SimpleNamespace(job_id="job-1", config=config), False

        async def get_scan(self, scan_id, requesting_user=None):
            polls.append(scan_id)
            return SimpleNamespace(state=SimpleNamespace(value="running" if len(polls) < 2 else "completed"))

        async def get_findings(self, scan_id, **_):
            return [{"vulnerability": "SQL Injection", "severity": "critical", "endpoint": "/a",
                     "parameter": "id", "method": "GET"},
                    {"vulnerability": "XSS", "severity": "high", "endpoint": "/b", "status": "false_positive"}]

    service = ScanService()
    monkeypatch.setattr(runners, "_scan_service", lambda: service)
    monkeypatch.setattr(runners, "WEB_POLL_SECONDS", 0.01)

    async def body(env):
        await env.authorize("example.com")
        run, failures = await env.run(chain(
            node("w", "web_scan", target="https://example.com", profile="passive"), node("q", "gate"),
            edges=[("w", "q")]))
        assert run["status"] == "completed", failures
        assert run["verdict"] == "failed" and run["nodes"]["q"]["detail"]["counts"]["high"] == 0
        assert service.config["_workspace_id"] == "A" and service.config["profile"] == "passive"

    run_env(tmp_path, monkeypatch, body)


def test_mobile_upload_end_to_end(tmp_path, monkeypatch):
    async def body(env):
        file_id = await env.upload(ALICE, "app.ipa", build_ipa_bytes(ats={"NSAllowsArbitraryLoads": True}))
        run, failures = await env.run(chain(
            node("m", "mobile", file_id=file_id), node("r", "report"), edges=[("m", "r")]))
        assert run["status"] == "completed", failures
        assert sum(run["nodes"]["m"]["detail"]["counts"].values()) > 0
        row = await env.db.fetchone("SELECT owner_id, tenant_workspace_id FROM mobile_scans")
        assert (row["owner_id"], row["tenant_workspace_id"]) == ("alice", "A")

    run_env(tmp_path, monkeypatch, body)


@pytest.mark.skipif(not os.path.exists("/bin/true"), reason="needs an ELF binary")
def test_binary_upload_end_to_end(tmp_path, monkeypatch):
    async def body(env):
        content = Path("/bin/true").read_bytes()
        file_id = await env.upload(ALICE, "tool.bin", content)
        run, failures = await env.run(chain(
            node("b", "binary", file_id=file_id, profile="quick"), node("r", "report"), edges=[("b", "r")]))
        assert run["status"] == "completed", failures
        from siorf.storage.file_storage import FileStorage
        assert FileStorage()._get_stored_path(file_id).read_bytes() == content  # the upload is kept

    run_env(tmp_path, monkeypatch, body)


def test_stale_run_is_reported_failed_and_active_runs_are_limited(tmp_path, monkeypatch):
    async def body(env):
        pipeline_id = await env.create(chain(node("m", "recon", target="example.com"), edges=[]))
        await env.authorize("example.com")
        await env.service.ensure_schema()
        import time
        for index, age in enumerate((0, 0, 0, 100000)):
            await env.db.execute(
                "INSERT INTO sp_runs (run_id, pipeline_id, tenant_workspace_id, name, status, graph, nodes, "
                "created_by, created_at, updated_at) VALUES (?, ?, 'A', 'p', 'running', '{}', '{}', 'alice', ?, ?)",
                (f"r{index}", pipeline_id, time.time() - age, time.time() - age))
        assert (await env.call(ALICE, "POST", f"/{pipeline_id}/runs")).status_code == 429
        assert (await env.call(ALICE, "GET", "/runs/r3")).json()["status"] == "failed"
        scope = TenantScope("A")
        assert [r["status"] for r in await env.service.list_runs(pipeline_id, scope)].count("running") == 3

    run_env(tmp_path, monkeypatch, body)


# ---------------------------------------------------------------------- cancel

def test_cancel_stops_nodes_and_closes_their_records(tmp_path, monkeypatch):
    from siorf.api.routers import recon

    started = asyncio.Event()

    class Engine:
        def __init__(self, **_):
            pass

        async def run_recon(self, target, progress_callback=None):
            started.set()
            await asyncio.sleep(600)

    monkeypatch.setattr(recon, "ReconEngine", Engine)

    async def body(env):
        await env.authorize("example.com")
        pipeline_id = await env.create(chain(
            node("a", "recon", target="example.com"), node("r", "report"), edges=[("a", "r")]))
        run_id = (await env.call(ALICE, "POST", f"/{pipeline_id}/runs")).json()["run_id"]
        await asyncio.wait_for(started.wait(), timeout=10)
        assert (await env.call(BOB, "POST", f"/runs/{run_id}/cancel", "B")).status_code == 404
        no_run = _user("alice", [p for p in PERMS if p != Permission.PIPELINE_RUN.value])
        assert (await env.call(no_run, "POST", f"/runs/{run_id}/cancel")).status_code == 403
        response = await env.call(ALICE, "POST", f"/runs/{run_id}/cancel")
        assert response.status_code == 200 and response.json()["status"] == "cancelled", response.text
        await asyncio.wait_for(env.service.wait_for_runs(), timeout=10)
        run = (await env.call(ALICE, "GET", f"/runs/{run_id}")).json()
        assert run["status"] == "cancelled" and run["verdict"] is None
        assert {n["status"] for n in run["nodes"].values()} == {"cancelled"}
        record = await env.db.fetchone("SELECT status FROM recon_scans")
        assert record["status"] == "failed"
        assert (await env.call(ALICE, "POST", f"/runs/{run_id}/cancel")).status_code == 409

    run_env(tmp_path, monkeypatch, body)


def test_cancel_from_another_worker_is_picked_up(tmp_path, monkeypatch):
    started = asyncio.Event()

    async def slow_clone(*_args, **_kwargs):
        started.set()
        await asyncio.sleep(600)

    monkeypatch.setattr(runners, "clone", slow_clone)
    monkeypatch.setattr(scan_pipeline_service, "CANCEL_POLL_SECONDS", 0.05)

    async def body(env):
        pipeline_id = await env.create(chain(
            node("g", "git_source", repo_url="https://host/r.git"), node("s", "sast"), edges=[("g", "s")]))
        run_id = (await env.call(ALICE, "POST", f"/{pipeline_id}/runs")).json()["run_id"]
        await asyncio.wait_for(started.wait(), timeout=10)
        # A second service instance stands for another worker process: it only shares the database.
        await ScanPipelineService(env.db).cancel_run(run_id, TenantScope("A"))
        await asyncio.wait_for(env.service.wait_for_runs(), timeout=10)
        run = await env.service.get_run(run_id, TenantScope("A"))
        assert run["status"] == "cancelled"
        assert [run["nodes"][n]["status"] for n in ("g", "s")] == ["cancelled", "cancelled"]

    run_env(tmp_path, monkeypatch, body)


# ---------------------------------------------------------------------- authz diff, modules, purple team

@pytest.mark.parametrize("graph, message", [
    (chain(node("m", "scanner_module", module_id="x", target="t", config='{"password": "p"}'), edges=[]), "secrets"),
    (chain(node("m", "scanner_module", module_id="x", target="t", config='{"a": {"api_key": "k"}}'), edges=[]),
     "secrets"),
    (chain(node("m", "scanner_module", module_id="x", target="t", config="[1]"), edges=[]), "JSON object"),
])
def test_module_options_refuse_secrets(graph, message):
    with pytest.raises(g.PipelineError, match=message):
        g.validate_graph(graph)


@pytest.mark.parametrize("text", ["POST https://a/x", "ftp://a/x", "GET https://a/x extra", ""])
def test_authz_endpoints_are_read_only(text):
    with pytest.raises(g.PipelineError):
        g.authz_endpoints_of(text)


def test_secret_references_are_allowed():
    assert g.module_config_of('{"password_secret_ref": "env:P"}') == {"password_secret_ref": "env:P"}


def test_scanner_module_node_end_to_end(tmp_path, monkeypatch):
    import siorf.api.services.scanner_modules_service as module_services
    from siorf.scanner_modules.engine import ScannerModuleEngine

    seen = []

    async def run(self, module_id, target, config=None, progress_callback=None):
        seen.append((module_id, target, config))
        return {"findings": [
            {"id": "security-headers-csp", "title": "CSP missing", "severity": "high", "evidence": {"url": target}},
            {"id": "security-headers-configuration_required", "title": "needs a connector", "severity": "info"},
        ]}

    monkeypatch.setattr(ScannerModuleEngine, "run", run)

    async def body(env):
        monkeypatch.setattr(module_services, "_scanner_modules_service",
                            module_services.ScannerModulesService(env.db))
        graph = chain(
            node("m", "scanner_module", module_id="security-headers", target="https://example.com"),
            node("q", "gate", max_high=5), edges=[("m", "q")])
        pipeline_id = await env.create(graph)
        refused = await env.call(ALICE, "POST", f"/{pipeline_id}/runs")
        assert refused.status_code == 403 and "Authorized Targets" in refused.text and not seen
        await env.authorize("example.com")
        run_, failures = await env.run(graph)
        assert run_["status"] == "completed", failures
        assert run_["nodes"]["m"]["detail"]["counts"]["high"] == 1
        assert run_["verdict"] == "inconclusive"  # a module that could not check everything never passes
        row = await env.db.fetchone("SELECT status FROM scanner_module_runs")
        assert row["status"] == "completed"
        options = (await env.call(ALICE, "GET", "/options")).json()
        assert any(o["value"] == "security-headers" for o in options["scanner_modules"])

    run_env(tmp_path, monkeypatch, body)


def test_authz_diff_node_checks_every_url_and_replays(tmp_path, monkeypatch):
    import siorf.api.dependencies as api_dependencies
    import siorf.api.services.authenticated_dast_service as dast_services
    from siorf.attack_engine.authz_diff_engine import AuthzDiffEngine
    from siorf.scanner_modules import p1_handlers

    async def headers(profile_id, target):
        return {"Authorization": f"Bearer {profile_id}"}

    async def engine_run(self, endpoints, roles):
        return {"matrix": [{"endpoint": endpoints[0]["url"]}], "evidence": [], "statistics": {},
                "findings": [{"vulnerability": "multi_role_authorization_diff", "severity": "high",
                              "endpoint": endpoints[0]["url"], "method": "GET"}]}

    monkeypatch.setattr(p1_handlers, "_resolve_role_headers", headers)
    monkeypatch.setattr(AuthzDiffEngine, "run", engine_run)

    async def body(env):
        async def database():
            return env.db

        monkeypatch.setattr(api_dependencies, "get_database", database)
        import siorf.api.services.record_tenancy as record_tenancy
        monkeypatch.setattr(record_tenancy, "get_database", database)
        profiles = dast_services.AuthenticatedDastProfileService(db=env.db)
        monkeypatch.setattr(dast_services, "_authenticated_dast_profile_service", profiles)
        ids = []
        for name in ("admin", "user"):
            created = await profiles.create_profile({
                "name": name, "login_url": "https://example.com/login", "username_selector": "#u",
                "password_selector": "#p", "username_secret_ref": "env:U", "password_secret_ref": "env:P",
            }, user_id="alice")
            ids.append(str(created.get("id") or created.get("profile_id")))

        def graph(endpoint):
            return chain(node("z", "authz_diff", target="https://example.com", endpoints=endpoint,
                              role_a=ids[0], role_b=ids[1]), node("r", "report"), edges=[("z", "r")])

        await env.authorize("example.com")
        outside = await env.create(graph("https://not-authorized.test/x"))
        refused = await env.call(ALICE, "POST", f"/{outside}/runs")
        assert refused.status_code == 403 and "not-authorized.test" in refused.text
        run_, failures = await env.run(graph("https://example.com/orders/1"))
        assert run_["status"] == "completed", failures
        assert run_["nodes"]["z"]["detail"]["counts"]["high"] == 1
        options = (await env.call(ALICE, "GET", "/options")).json()
        assert {o["value"] for o in options["dast_profiles"]} == set(ids)

    run_env(tmp_path, monkeypatch, body)


def test_purple_phase_node_respects_kill_switch_and_runs(tmp_path, monkeypatch):
    import siorf.api.services.purple_team_service as purple_services
    from siorf.purple_team import phase_executors

    async def misconfig(target, phase, context):
        return phase_executors.PhaseExecutionResult(
            execution_kind="exposed_service", target=target, success=True, summary="1 finding",
            engine_output={"findings": [{"vulnerability": "debug_enabled", "severity": "medium", "endpoint": target}]})

    for kind in ("exposed_service", "initial_access", "recon"):
        monkeypatch.setitem(phase_executors._EXECUTORS, kind, misconfig)
    monkeypatch.setattr(runners, "PURPLE_POLL_SECONDS", 0.02)

    async def body(env):
        import siorf.api.routers.purple_team as purple_router
        from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository as Targets

        purple = purple_services.PurpleTeamService(env.db)
        monkeypatch.setattr(purple_services, "_purple_team_service", purple)
        monkeypatch.setattr(purple_router, "_authorized_targets_repo", Targets(env.db), raising=False)
        await env.authorize("example.com")
        choice = None
        for scenario in await purple.list_scenarios():
            created = await purple.create_run(scenario["scenario_id"], "t", owner="alice", workspace_id="A")
            for state in created["phases_state"]:
                phase = purple_router._phase_definition(created, state["phase_id"])
                if phase.get("execution_kind") in runners.PURPLE_AUTOMATED_KINDS:
                    choice = f"{created['run_id']}:{state['phase_id']}"
                    break
            if choice:
                break
        assert choice, "no built-in scenario has an automated phase"
        options = (await env.call(ALICE, "GET", "/options")).json()
        assert choice in {o["value"] for o in options["purple_phases"]}
        bare = await env.create(chain(node("p", "purple_phase", phase=choice, target="example.com"), edges=[]))
        assert (await env.call(ALICE, "POST", f"/{bare}/runs")).status_code == 400
        graph = chain(node("p", "purple_phase", phase=choice, target="https://example.com"), edges=[])
        monkeypatch.setenv("PURPLE_TEAM_EXECUTION_ENABLED", "false")
        pipeline_id = await env.create(graph)
        refused = await env.call(ALICE, "POST", f"/{pipeline_id}/runs")
        assert refused.status_code == 403 and "disabled" in refused.text
        monkeypatch.setenv("PURPLE_TEAM_EXECUTION_ENABLED", "true")
        run_, failures = await env.run(graph)
        assert run_["status"] == "completed", failures
        assert run_["nodes"]["p"]["detail"]["counts"]["medium"] == 1
        pipeline_id = await env.create(graph, BOB, "B")
        assert (await env.call(BOB, "POST", f"/{pipeline_id}/runs", "B")).status_code in (403, 404)

    run_env(tmp_path, monkeypatch, body)


@pytest.mark.parametrize("signed_in, verdict", [(True, "passed"), (False, "inconclusive")])
def test_authenticated_dast_that_never_signed_in_cannot_pass(tmp_path, monkeypatch, signed_in, verdict):
    import siorf.api.dependencies as api_dependencies
    import siorf.api.services.authenticated_dast_service as dast_services
    import siorf.api.services.scanner_modules_service as module_services
    from siorf.scanner_modules.engine import ScannerModuleEngine

    async def run(self, module_id, target, config=None, progress_callback=None):
        assert module_id == "authenticated-browser-dast" and config["login_profile_id"]
        return {"findings": [], "execution_summary": {"authenticated": signed_in}}

    monkeypatch.setattr(ScannerModuleEngine, "run", run)

    async def body(env):
        async def database():
            return env.db

        monkeypatch.setattr(api_dependencies, "get_database", database)
        import siorf.api.services.record_tenancy as record_tenancy
        monkeypatch.setattr(record_tenancy, "get_database", database)
        profiles = dast_services.AuthenticatedDastProfileService(db=env.db)
        monkeypatch.setattr(dast_services, "_authenticated_dast_profile_service", profiles)
        monkeypatch.setattr(module_services, "_scanner_modules_service",
                            module_services.ScannerModulesService(env.db))
        created = await profiles.create_profile({
            "name": "p", "login_url": "https://example.com/login", "username_selector": "#u",
            "password_selector": "#p", "username_secret_ref": "env:U", "password_secret_ref": "env:P",
        }, user_id="alice")
        await env.authorize("example.com")
        profile_id = str(created.get("id") or created.get("profile_id"))
        run_, failures = await env.run(chain(
            node("d", "auth_dast", target="https://example.com", login_profile=profile_id), node("q", "gate"),
            edges=[("d", "q")]))
        assert run_["status"] == "completed", failures
        assert run_["verdict"] == verdict

    run_env(tmp_path, monkeypatch, body)


def test_preflight_answers_without_starting_and_results_keep_findings(tmp_path, monkeypatch):
    from siorf.api.routers import recon

    class Engine:
        def __init__(self, **_):
            raise AssertionError("preflight must not start an engine")

    monkeypatch.setattr(recon, "ReconEngine", Engine)

    async def body(env):
        graph = chain(node("a", "recon", target="example.com"), edges=[])
        refused = await env.call(ALICE, "POST", "/preflight", json={"graph": graph})
        assert refused.status_code == 200 and refused.json()["ok"] is False, refused.text
        assert "not an authorized target" in refused.json()["problem"] and refused.json()["code"] == 403
        incomplete = await env.call(ALICE, "POST", "/preflight", json={"graph": chain(node("w", "web_scan"), edges=[])})
        assert incomplete.json()["code"] == 400
        await env.authorize("example.com")
        assert (await env.call(ALICE, "POST", "/preflight", json={"graph": graph})).json() == {"ok": True}
        await env.service.ensure_schema()
        assert await env.db.fetchall("SELECT * FROM sp_runs") == []
        viewer = _user("alice", [Permission.PIPELINE_READ.value])
        assert (await env.call(viewer, "POST", "/preflight", json={"graph": graph})).status_code == 403

    run_env(tmp_path, monkeypatch, body)


# ---------------------------------------------------------------------- record tenancy and plan limits

def test_login_profiles_and_records_stay_in_their_workspace(tmp_path, monkeypatch):
    import siorf.api.dependencies as api_dependencies
    import siorf.api.services.authenticated_dast_service as dast_services
    import siorf.api.services.record_tenancy as record_tenancy
    import siorf.api.services.scanner_modules_service as module_services
    from siorf.scanner_modules.engine import ScannerModuleEngine

    async def run(self, module_id, target, config=None, progress_callback=None):
        return {"findings": []}

    monkeypatch.setattr(ScannerModuleEngine, "run", run)

    async def body(env):
        async def database():
            return env.db

        monkeypatch.setattr(api_dependencies, "get_database", database)
        monkeypatch.setattr(record_tenancy, "get_database", database)
        profiles = dast_services.AuthenticatedDastProfileService(db=env.db)
        monkeypatch.setattr(dast_services, "_authenticated_dast_profile_service", profiles)
        monkeypatch.setattr(module_services, "_scanner_modules_service",
                            module_services.ScannerModulesService(env.db))
        ids = {}
        for workspace, owner in (("A", "alice"), ("B", "bob")):
            created = await profiles.create_profile({
                "name": f"profile-{workspace}", "login_url": "https://example.com/login", "username_selector": "#u",
                "password_selector": "#p", "username_secret_ref": "env:U", "password_secret_ref": "env:P",
            }, user_id=owner, tenant_workspace_id=workspace)
            ids[workspace] = str(created.get("id") or created.get("profile_id"))
        await env.authorize("example.com")

        options = (await env.call(BOB, "GET", "/options", "B")).json()
        assert [o["value"] for o in options["dast_profiles"]] == [ids["B"]]

        # Bob, and Alice who also joins B, cannot use workspace A's profile from a pipeline in B.
        await env.db.execute(
            "INSERT INTO workspace_members (workspace_id, user_id, role, joined_at) VALUES (?, ?, ?, ?)",
            ("B", "alice", "member", 1.0))
        graphs = (
            chain(node("d", "auth_dast", target="https://example.com", login_profile=ids["A"]), edges=[]),
            chain(node("z", "authz_diff", target="https://example.com", endpoints="https://example.com/x",
                       role_a=ids["A"], role_b=ids["B"]), edges=[]),
            chain(node("m", "scanner_module", module_id="security-headers", target="https://example.com",
                       config='{"login_profile_id": "%s"}' % ids["A"]), edges=[]),
        )
        for user in (BOB, ALICE):
            for graph in graphs:
                pipeline_id = await env.create(graph, user, "B")
                refused = await env.call(user, "POST", f"/{pipeline_id}/runs", "B")
                assert refused.status_code in (400, 403, 404), (user["user_id"], refused.status_code, refused.text)

        run_, failures = await env.run(chain(
            node("m", "scanner_module", module_id="security-headers", target="https://example.com"), edges=[]))
        assert run_["status"] == "completed", failures
        row = await env.db.fetchone("SELECT created_by, tenant_workspace_id FROM scanner_module_runs")
        assert (row["created_by"], row["tenant_workspace_id"]) == ("alice", "A")

    run_env(tmp_path, monkeypatch, body)


def test_plan_limits_apply_to_pipeline_runs(tmp_path, monkeypatch):
    from siorf.api.routers import recon
    from siorf.billing import entitlements

    class Engine:
        def __init__(self, **_):
            pass

        async def run_recon(self, target, progress_callback=None):
            return {"counts": {}}

    monkeypatch.setattr(recon, "ReconEngine", Engine)
    monkeypatch.setattr(entitlements, "enforcement_enabled", lambda: True)

    async def body(env):
        await env.authorize("example.com")
        graph = chain(node("a", "recon", target="example.com"), edges=[])
        pipeline_id = await env.create(graph)

        async def used():
            await entitlements.ensure_schema(env.db)
            return (await env.db.fetchone("SELECT COUNT(*) AS c FROM billing_usage"))["c"]

        refused = await env.call(ALICE, "POST", f"/{pipeline_id}/runs")
        assert refused.status_code == 402, refused.text
        assert (await env.call(ALICE, "POST", "/preflight", json={"graph": graph})).json()["code"] == 402
        await entitlements.set_entitlement(env.db, "A", ["asm"], 1, None, "root")
        # Asking does not use quota; running uses exactly one; the next run is over the limit.
        assert (await env.call(ALICE, "POST", "/preflight", json={"graph": graph})).json() == {"ok": True}
        assert await used() == 0
        response = await env.call(ALICE, "POST", f"/{pipeline_id}/runs")
        assert response.status_code == 202, response.text
        await env.service.wait_for_runs()
        assert await used() == 1
        assert (await env.call(ALICE, "POST", f"/{pipeline_id}/runs")).status_code == 402
        # A node that never created a scan gives its quota back; a partly allowed graph takes nothing.
        await entitlements.set_entitlement(env.db, "A", ["asm"], 10, None, "root")
        both = chain(node("a", "recon", target="example.com"),
                     node("g", "git_source", repo_url="https://host/r.git"), node("s", "sast"), edges=[("g", "s")])
        other = await env.create(both)
        assert (await env.call(ALICE, "POST", f"/{other}/runs")).status_code == 402
        assert await used() == 1
        await entitlements.set_entitlement(env.db, "A", ["asm", "sast"], 10, None, "root")

        async def failing_clone(*_args, **_kwargs):
            raise RuntimeError("git clone failed")

        monkeypatch.setattr(runners, "clone", failing_clone)
        assert (await env.call(ALICE, "POST", f"/{other}/runs")).status_code == 202
        await env.service.wait_for_runs()
        assert await used() == 2

    run_env(tmp_path, monkeypatch, body)


# ---------------------------------------------------------------------- free wiring

def test_any_step_may_follow_any_other_but_results_stay_truthful():
    graph = g.validate_graph(chain(
        node("g", "git_source", repo_url="https://h/r.git"), node("a", "sast"), node("b", "sca"),
        node("w", "web_scan", target="https://example.com"), node("q", "gate"),
        edges=[("g", "a"), ("a", "w"), ("w", "b"), ("b", "q")]))
    g.check_runnable(graph)  # SCA reaches the repository through the chain
    assert g.repo_consumers(graph, "g") == ["sast", "sca"]
    for bad, message in (
        (chain(node("g", "git_source", repo_url="https://h/r.git"), node("a", "sast"), node("q", "gate"),
               edges=[("g", "q"), ("g", "a")]), "at least one scanner"),
        (chain(node("r", "recon", target="example.com"), node("q", "gate"), edges=[("r", "q")]), "at least one scanner"),
        (chain(node("g", "git_source", repo_url="https://h/a.git"), node("h", "git_source", repo_url="https://h/b.git"),
               node("a", "sast"), node("b", "sca"), edges=[("g", "a"), ("h", "b"), ("a", "b")]),
         "exactly one Git Repository"),
    ):
        with pytest.raises(g.PipelineError, match=message):
            g.check_runnable(g.validate_graph(bad))
    with pytest.raises(g.PipelineError, match="cannot connect"):
        g.validate_graph(chain(node("r", "report"), node("a", "sast"), edges=[("r", "a")]))
    named = g.validate_graph(chain({**node("a", "sast"), "label": "  Payments code  "}, edges=[]))
    assert named["nodes"][0]["label"] == "Payments code"
    with pytest.raises(g.PipelineError, match="step name"):
        g.validate_graph(chain({**node("a", "sast"), "label": "x" * 61}, edges=[]))


@pytest.mark.skipif(not shutil.which("git"), reason="git is required")
def test_chained_scanners_share_the_repository_and_keep_all_findings(tmp_path, monkeypatch):
    repo = _make_repo(tmp_path / "repo")
    real = runners.module_config
    monkeypatch.setattr(runners, "module_config", lambda name: {**real(name), "git_allow_local_paths": True})

    async def body(env):
        run_, failures = await env.run(chain(
            node("g", "git_source", repo_url=str(repo)), node("s", "secrets"), node("c", "cspm"),
            node("r", "report"), edges=[("g", "s"), ("s", "c"), ("c", "r")]))
        assert run_["status"] == "completed", failures
        report = run_["nodes"]["r"]["detail"]["markdown"]
        assert "| secrets |" in report and "| cspm |" in report
        own = run_["nodes"]["c"]["detail"]["counts"]
        assert sum(own.values()) < run_["nodes"]["r"]["detail"]["findings"]  # a node counts only its own

    run_env(tmp_path, monkeypatch, body)
