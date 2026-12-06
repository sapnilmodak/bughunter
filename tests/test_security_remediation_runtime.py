"""Ownership, resource limits, outbound requests and third-party code execution."""
from __future__ import annotations

import asyncio
import io
import os
import tempfile
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest
from aiohttp import web
from fastapi import HTTPException

from siorf.api.routers import repo_review
from siorf.api.services import ssdlc_service
from siorf.config import Config
from siorf.exploitation.poc_runner import PoCExecutionError, PoCRunner
from siorf.scanner_modules import access, p0_handlers
from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository
from siorf.storage.database import Database
from siorf.storage.exploitdb_repository import ExploitDBRepository
from siorf.utils import http_client, safe_http
from siorf.yaml_interpreter import rulepack_manager
from siorf.yaml_interpreter.rulepack_manager import RulePackManager


# ── repo review: ownership and bounded reads ─────────────────────────────────

def test_reviews_are_visible_to_their_owner_and_administrators_only(monkeypatch):
    monkeypatch.setattr(repo_review, "_JOBS", {"r1": {"review_id": "r1", "owner": "alice", "status": "completed", "results": {"a": 1}}})
    alice = {"user_id": "alice", "role": "operator"}
    mallory = {"user_id": "mallory", "role": "operator"}
    admin = {"user_id": "root", "role": "admin"}
    for user in (alice, admin):
        assert asyncio.run(repo_review.get_review("r1", user))["results"] == {"a": 1}
        assert repo_review._completed_results("r1", user) == {"a": 1}
    for call in (repo_review.get_review, repo_review.export_review_pdf, repo_review.export_review_xlsx, repo_review.export_review_sarif):
        with pytest.raises(HTTPException) as caught:
            asyncio.run(call("r1", mallory))
        assert caught.value.status_code == 404
    with pytest.raises(HTTPException):
        asyncio.run(repo_review.review_ci_gate("r1", repo_review.CIGateRequest(), mallory))


def test_started_review_records_its_owner(monkeypatch):
    monkeypatch.setattr(repo_review, "_JOBS", {})

    async def nothing(*_args):
        return None

    monkeypatch.setattr(repo_review, "_run_review", nothing)
    user = {"user_id": "alice", "role": "operator"}
    started = asyncio.run(repo_review.analyze_git_repository(repo_review.RepoReviewRequest(repo_url="https://8.8.8.8/r.git"), user))
    assert repo_review._JOBS[started["review_id"]]["owner"] == "alice"


def test_zip_entries_are_read_only_up_to_the_limit(monkeypatch):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("package.json", "x" * 3_000_000)
        archive.writestr("k.yaml", "y" * 3_000_000)
    monkeypatch.setattr(zipfile.ZipFile, "read", lambda *a, **k: pytest.fail("a whole entry was read"))
    assert repo_review._build_test_evidence(buffer.getvalue())["manifests"] == ["package.json"]
    assert repo_review._container_candidates(buffer.getvalue()) == []


def test_code_audit_default_limits_are_bounded(monkeypatch):
    for name in [n for n in os.environ if n.startswith("SIORF_CODE_AUDIT_")]:
        monkeypatch.delenv(name)
    monkeypatch.chdir(tempfile.mkdtemp())
    limits = Config().config["code_audit"]
    assert limits["max_zip_size_bytes"] <= 500 * 1024 * 1024
    assert limits["max_total_uncompressed_bytes"] <= 1024 ** 3
    assert limits["max_file_count"] <= 100_000
    monkeypatch.setenv("SIORF_CODE_AUDIT_MAX_FILE_COUNT", "123456")
    assert Config().config["code_audit"]["max_file_count"] == 123456


# ── semantic-sast extraction ─────────────────────────────────────────────────

def test_semantic_sast_refuses_oversized_archives_and_cleans_up(tmp_path, monkeypatch):
    archive = tmp_path / "bomb.zip"
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("a.py", "0" * 2_000_000)
    monkeypatch.setenv("SIORF_SEMANTIC_SAST_MAX_UNCOMPRESSED", "1000000")
    scratch = tmp_path / "tmp"
    scratch.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(scratch))
    monkeypatch.setattr("shutil.which", lambda _name: "semgrep")
    with pytest.raises(ValueError, match="unpacks to more"):
        asyncio.run(p0_handlers.run_semantic_sast(str(archive), {}))
    assert list(scratch.iterdir()) == []


# ── docker-runtime ───────────────────────────────────────────────────────────

@pytest.mark.parametrize("target, config", [
    ("x", {"docker_host": "unix:///var/run/docker.sock"}), ("x", {"docker_host": "UNIX:///var/run/docker.sock"}),
    ("x", {"docker_host": "npipe:////./pipe/docker_engine"}), ("x", {"docker_host": "/var/run/docker.sock"}),
    ("unix:///var/run/docker.sock", {}), ("x", {}),
])
def test_local_docker_daemon_needs_an_administrator(target, config):
    with pytest.raises(access.ScannerAccessDenied) as caught:
        access._check_local_docker({"role": "operator"}, "docker-runtime", target, config)
    assert caught.value.status_code == 403
    access._check_local_docker({"role": "admin"}, "docker-runtime", target, config)


def test_remote_docker_hosts_and_other_modules_are_not_affected():
    user = {"role": "operator"}
    access._check_local_docker(user, "docker-runtime", "x", {"docker_host": "tcp://allowed.example:2375"})
    access._check_local_docker(user, "docker-runtime", "tcp://allowed.example:2375", {})
    access._check_local_docker(user, "container-image-scan", "nginx:latest", {})
    with pytest.raises(access.ScannerAccessDenied):
        asyncio.run(access.check_run_access(None, user, "docker-runtime", "x", {"docker_host": "unix:///var/run/docker.sock"}))


# ── redirects ────────────────────────────────────────────────────────────────

def _serve(handler_body):
    async def main():
        async def redirect(request):
            raise web.HTTPFound(request.query["to"])

        async def done(_request):
            return web.Response(text="done")

        app = web.Application()
        app.router.add_route("*", "/r", redirect)
        app.router.add_get("/done", done)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]
        client = http_client.HTTPClient({"timeout": 5, "max_retries": 0})
        try:
            await handler_body(client, f"http://127.0.0.1:{port}")
        finally:
            await client.close()
            await runner.cleanup()

    asyncio.run(main())


@pytest.fixture
def _loopback(monkeypatch):
    monkeypatch.setattr(http_client.HTTPClient, "_normalize_url_for_runtime", lambda self, url: url)


@pytest.mark.parametrize("destination", [
    "http://169.254.169.254/latest/meta-data/", "http://[fe80::1]/", "http://[::ffff:169.254.169.254]/",
    "http://2852039166/", "http://100.100.100.200/",
])
def test_redirects_to_metadata_addresses_are_not_followed(_loopback, destination):
    async def body(client, base):
        response = await client.get(f"{base}/r?to={destination}")
        assert response.status_code == 302
        assert response.headers["Location"]

    _serve(body)


def test_redirects_to_private_targets_still_work(_loopback):
    async def body(client, base):
        response = await client.get(f"{base}/r?to={base}/done")
        assert (response.status_code, response.body) == (200, b"done")
        response = await client.get(f"{base}/r?to=/done")
        assert response.status_code == 200

    _serve(body)


def test_resolver_blocks_a_rebound_redirect_host(monkeypatch):
    async def main():
        resolver = http_client._RedirectGuardResolver()

        async def rebound(host, port=0, family=0):
            return [{"host": "169.254.169.254"}]

        monkeypatch.setattr(resolver._inner, "resolve", rebound)
        assert await resolver.resolve("rebind.example")  # a direct request is not this guard's business
        http_client._GUARD_REDIRECT.set(True)
        with pytest.raises(OSError):
            await resolver.resolve("rebind.example")

    asyncio.run(main())


# ── SSDLC webhooks ───────────────────────────────────────────────────────────

@pytest.mark.parametrize("entry, url", [
    ("https://hooks.example.com", "https://hooks.example.com.evil.test/x"),
    ("https://hooks.example.com", "https://hooks.example.com@evil.test/x"),
    ("https://hooks.example.com", "http://hooks.example.com/x"),
    ("https://hooks.example.com", "https://hooks.example.com:8443/x"),
    ("https://hooks.example.com/services/T1", "https://hooks.example.com/services/T123"),
    ("https://hooks.example.com/services/T1/", "https://hooks.example.com/services/T1/../T2"),
    ("https://hooks.example.com/services/T1", "https://hooks.example.com/services/T1/%2e%2e/T2"),
])
def test_webhook_allow_list_compares_origin_and_path(monkeypatch, entry, url):
    monkeypatch.setenv("SIORF_SSDLC_WEBHOOK_ALLOWLIST", entry)
    with pytest.raises(ssdlc_service.SSDLCError):
        ssdlc_service.validate_webhook_destination(url)


def test_webhook_allow_list_accepts_listed_destinations(monkeypatch):
    monkeypatch.setenv("SIORF_SSDLC_WEBHOOK_ALLOWLIST", "https://hooks.example.com/services/T1,http://siem.corp:8080/")
    for url in ("https://hooks.example.com/services/T1", "https://HOOKS.example.com:443/services/T1/B/x", "http://siem.corp:8080/in"):
        assert ssdlc_service.validate_webhook_destination(url) == url


def test_webhook_send_rejects_rebinding_to_internal_addresses(monkeypatch):
    async def run(url, address):
        async def resolve(*_args, **_kwargs):
            return [(2, 1, 6, "", (address, 443))]

        monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", resolve)
        with pytest.raises(safe_http.OutboundBlocked):
            await ssdlc_service._post_webhook(url, {})

    monkeypatch.delenv("SIORF_SSDLC_WEBHOOK_ALLOWLIST", raising=False)
    monkeypatch.delenv("OUTBOUND_ALLOWED_PRIVATE_NETWORKS", raising=False)
    asyncio.run(run("https://rebind.example/x", "127.0.0.1"))
    monkeypatch.setenv("SIORF_SSDLC_WEBHOOK_ALLOWLIST", "https://rebind.example/")
    asyncio.run(run("https://rebind.example/x", "169.254.169.254"))


def test_webhook_send_reaches_an_allow_listed_private_receiver(monkeypatch):
    async def main():
        async def hook(_request):
            return web.Response(status=204)

        app = web.Application()
        app.router.add_post("/hook", hook)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        url = f"http://127.0.0.1:{site._server.sockets[0].getsockname()[1]}/hook"
        monkeypatch.setenv("SIORF_SSDLC_WEBHOOK_ALLOWLIST", url)
        try:
            assert await ssdlc_service._post_webhook(url, {"a": 1}) == 204
        finally:
            await runner.cleanup()

    asyncio.run(main())


# ── rulepack sync ────────────────────────────────────────────────────────────

def _manager(root: Path, **extra) -> RulePackManager:
    return RulePackManager(config={
        "root_dir": str(root), "active_dir": str(root / "active"), "active_dir_nuclei": str(root / "nuclei"),
        "git_dir": str(root / "git"), "manifest_path": str(root / "manifest.json"), "sync_enabled": True, **extra,
    })


@pytest.mark.parametrize("url", ["--upload-pack=id", "-oops", "ext::sh -c id", "file:///etc", "/tmp", "http://example.com/r.git"])
def test_rulepack_sync_rejects_unsafe_urls_without_running_git(tmp_path, monkeypatch, url):
    monkeypatch.delenv("SIORF_RULEPACK_ALLOW_LOCAL_REPOS", raising=False)
    monkeypatch.setattr(rulepack_manager.subprocess, "run", lambda *a, **k: pytest.fail("git was started"))
    assert "rejected" in _manager(tmp_path)._sync_git_repo(url)["error"]


@pytest.mark.parametrize("url", ["https://example.com/r.git", "ssh://git@example.com/r.git", "git@example.com:org/r.git"])
def test_rulepack_clone_ends_options_before_the_url(tmp_path, monkeypatch, url):
    commands = []

    def fake_run(command, **_kwargs):
        commands.append(command)
        return SimpleNamespace(returncode=1, stdout="", stderr="")

    monkeypatch.setattr(rulepack_manager.subprocess, "run", fake_run)
    _manager(tmp_path)._sync_git_repo(url)
    assert commands[0][commands[0].index("--") + 1] == url and "protocol.allow=never" in commands[0]


@pytest.mark.skipif(os.name != "posix", reason="symlinks need POSIX")
def test_rulepack_publish_ignores_links(tmp_path):
    outside = tmp_path / "secret.txt"
    outside.write_text("test:\npayload:\ndetection:\nSERVER-ONLY-MARKER\n")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "leak.yaml").symlink_to(outside)
    manager = _manager(tmp_path / "packs")
    manager.active_dir.mkdir(parents=True)
    manager.active_dir_nuclei.mkdir(parents=True)
    assert manager._publish_siorf_yaml(repo, "r") == (0, 0)


# ── PoC runner ───────────────────────────────────────────────────────────────

_SCRIPT = ("import os\nprint('uid', getattr(os, 'getuid', lambda: -1)())\n"
           "print('secret', os.environ.get('DATABASE_PASSWORD'))\nprint('x' * 3000000)\n")


async def _poc(script: str, monkeypatch, runs_dir: str):
    monkeypatch.setenv("POC_EXECUTION_ENABLED", "true")
    monkeypatch.setenv("DATABASE_PASSWORD", "db-secret")
    db = Database(db_path=":memory:")
    await db.connect()
    await ExploitDBRepository(db).upsert_entries([{
        "edb_id": "1", "title": "t", "cve_ids": [], "type": "webapps", "platform": "linux",
        "script_content": script, "script_language": "python",
    }])
    targets = AuthorizedTargetsRepository(db)
    await targets.add_target("authorized.example", "eng", "tester")
    runner = PoCRunner(db=db, authorized_targets_repo=targets, runs_dir=runs_dir)
    token = (await runner.preview("1")).confirm_token

    async def execute():
        return await runner.execute("1", "https://authorized.example", "tester", token)

    return db, runner, token, execute


def test_poc_execution_is_refused_without_a_sandbox(tmp_path, monkeypatch):
    async def main():
        monkeypatch.delenv("POC_SANDBOX_COMMAND", raising=False)
        monkeypatch.delenv("SIORF_SANDBOX_POC_DIR", raising=False)
        monkeypatch.setenv("POC_ALLOW_UNSANDBOXED", "true")  # removed: must change nothing
        monkeypatch.setenv("ENVIRONMENT", "development")
        db, runner, token, execute = await _poc(_SCRIPT, monkeypatch, str(tmp_path))
        monkeypatch.setattr(asyncio, "create_subprocess_exec", lambda *a, **k: pytest.fail("a script was started"))
        with pytest.raises(PoCExecutionError) as caught:
            await execute()
        assert caught.value.code == "sandbox_required" and await runner.confirmation_pending(token)
        monkeypatch.setenv("POC_SANDBOX_COMMAND", "no-such-sandbox-binary --")
        with pytest.raises(PoCExecutionError) as caught:
            await execute()
        assert caught.value.code == "sandbox_unavailable"
        monkeypatch.delenv("POC_SANDBOX_COMMAND")
        monkeypatch.setenv("SIORF_SANDBOX_POC_DIR", str(tmp_path / "no-runner"))
        with pytest.raises(PoCExecutionError) as caught:
            await execute()
        assert caught.value.code == "sandbox_unavailable" and await runner.confirmation_pending(token)
        await db.close()

    asyncio.run(main())


@pytest.mark.skipif(os.name != "posix", reason="runs a real interpreter with POSIX limits")
def test_poc_runs_with_scrubbed_environment_and_capped_output(monkeypatch):
    runs = tempfile.mkdtemp(prefix="poc-test-")
    os.chmod(runs, 0o755)  # the dropped user (root installs) must be able to reach the script

    async def main():
        monkeypatch.setenv("POC_SANDBOX_COMMAND", "env WRAPPED={run_dir}")
        db, _runner, _token, execute = await _poc(_SCRIPT, monkeypatch, runs)
        result = await execute()
        await db.close()
        assert result.exit_code == 0, result.stderr
        assert "secret None" in result.stdout and len(result.stdout) <= 1024 * 1024

    asyncio.run(main())


@pytest.mark.skipif(os.name != "posix", reason="process groups need POSIX")
def test_poc_timeout_kills_child_processes(monkeypatch):
    runs = tempfile.mkdtemp(prefix="poc-test-")
    os.chmod(runs, 0o755)
    script = ("import subprocess, sys, time\nsubprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
              "time.sleep(60)\n")

    async def main():
        monkeypatch.setenv("POC_SANDBOX_COMMAND", "env")
        monkeypatch.setenv("POC_EXECUTION_TIMEOUT_SECONDS", "2")
        db, _runner, _token, execute = await _poc(script, monkeypatch, runs)
        result = await asyncio.wait_for(execute(), timeout=20)
        await db.close()
        assert result.timed_out

    asyncio.run(main())
