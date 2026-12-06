"""Queued module jobs, crash policy, re-authorization, cross-process control and HA state.

Needs PostgreSQL: set QUEUE_TEST_DATABASE_URL. The target is a local HTTP server.
"""

import asyncio
import io
import json
import os
import signal
import subprocess
import sys
import time
import zipfile

import httpx
import pytest
from aiohttp import web
from fastapi import FastAPI

from siorf.durable_queue import runtime
from siorf.durable_queue.worker import QueueWorker

PG_URL = os.getenv("QUEUE_TEST_DATABASE_URL")
# A host name the scope gate accepts; the test environment resolves it to 127.0.0.2.
POC_HOST = os.getenv("QUEUE_TEST_POC_HOST", "poc-target.example")
pytestmark = pytest.mark.skipif(not PG_URL, reason="needs PostgreSQL")

ADMIN = {"user_id": "q-admin", "username": "q-admin", "role": "admin", "permissions": []}


async def until(predicate, timeout=60.0, what="condition"):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        value = predicate()
        if asyncio.iscoroutine(value):
            value = await value
        if value:
            return value
        await asyncio.sleep(0.1)
    raise AssertionError(f"{what} not reached")


class Target:
    """A local site that records every request it receives."""

    def __init__(self, host="127.0.0.2"):
        self.host, self.hits, self.delay = host, [], 0.0

    async def __aenter__(self):
        async def handle(request):
            self.hits.append((time.time(), request.method, request.path))
            await asyncio.sleep(self.delay)
            return web.Response(text="<html><body>hello</body></html>", content_type="text/html")

        app = web.Application()
        app.router.add_route("*", "/{tail:.*}", handle)
        self.runner = web.AppRunner(app, handler_cancellation=True)
        await self.runner.setup()
        site = web.TCPSite(self.runner, self.host, 0)
        await site.start()
        self.url = f"http://{self.host}:{site._server.sockets[0].getsockname()[1]}"
        return self

    async def __aexit__(self, *_):
        await self.runner.cleanup()


class Env:
    """API process state: database, orchestrator with the queue attached, admin user."""

    def __init__(self, monkeypatch, tmp_path):
        monkeypatch.setenv("DATABASE_TYPE", "postgresql")
        monkeypatch.setenv("DATABASE_URL", PG_URL)
        monkeypatch.setenv("STORAGE_PATH", str(tmp_path / "storage" / "uploads"))
        monkeypatch.setenv("CREDENTIAL_ENCRYPTION_KEY", "q3Jm1f0uQ3m9m7k3vXk0m2u7h1c2o8s5n4b6a9d0e1U=")
        monkeypatch.setenv("SIORF_QUEUE_LEASE_SECONDS", "6")
        monkeypatch.setenv("NETWORK_SCAN_EXECUTION_ENABLED", "true")
        monkeypatch.setenv("PURPLE_TEAM_EXECUTION_ENABLED", "true")
        monkeypatch.delenv("SIORF_BILLING_ENFORCEMENT", raising=False)
        self.monkeypatch, self.tmp_path = monkeypatch, tmp_path

    async def __aenter__(self):
        from siorf.api import dependencies
        from siorf.controller.orchestrator import Orchestrator
        from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository

        self.monkeypatch.setattr(dependencies, "_db_instance", None)
        self.monkeypatch.setattr(dependencies, "_db_lock", asyncio.Lock())
        self.db = await dependencies.get_database()
        self.orchestrator = Orchestrator({})
        self.queue = await runtime.attach(self.orchestrator)
        await self.orchestrator._ensure_storage()
        await self.db.execute("DELETE FROM scan_queue_jobs")
        await self.db.execute("DELETE FROM auth_login_attempts")
        for user_id, role in (("q-admin", "admin"), ("q-operator", "operator")):
            await self.db.upsert_user({"user_id": user_id, "username": user_id, "role": role,
                                       "active": True, "password_hash": "x"})
        from siorf.api.services.container_service import get_container_service

        await (await get_container_service())._ensure_table_exists()
        await self.db.execute(
            "INSERT INTO workspaces (workspace_id, name, created_at) VALUES ('q-ws', 'q', ?) "
            "ON CONFLICT DO NOTHING", (time.time(),))
        await self.db.execute("DELETE FROM authorized_targets")
        try:
            await self.db.execute("DELETE FROM poc_confirmations")
        except Exception:  # noqa: BLE001 - created lazily by PoCRunner on first use
            pass
        await self.db.execute(
            "INSERT INTO workspace_members (workspace_id, user_id, role, joined_at) "
            "VALUES ('q-ws', 'q-operator', 'operator', ?) ON CONFLICT DO NOTHING", (time.time(),))
        self.targets = AuthorizedTargetsRepository(self.db)
        self.workers = []
        return self

    async def authorize(self, value):
        return await self.targets.add_target(value, "queue-test", "q-admin")

    def worker(self, **kwargs):
        worker = QueueWorker(self.queue, runtime.build_worker(self.orchestrator, self.queue, "t").handlers,
                             poll_seconds=0.05, heartbeat_seconds=0.2, **kwargs)
        worker.start()
        self.workers.append(worker)
        return worker

    async def job(self, kind, ref_id):
        return await self.queue.latest(kind, ref_id)

    async def closed(self, kind, ref_id, timeout=90.0):
        async def check():
            row = await self.job(kind, ref_id)
            return row if row and row["status"] not in ("queued", "leased") else None

        return await until(check, timeout, f"{kind} {ref_id} closed")

    async def __aexit__(self, *_):
        for worker in self.workers:
            await worker.stop()
        runtime._queue = None
        await self.db.close()
        await self.orchestrator.storage.close()


def spawn_worker(tmp_path, name):
    log = open(tmp_path / f"{name}.log", "w")
    return subprocess.Popen([sys.executable, "-m", "siorf.durable_queue.worker"],
                            stdout=log, stderr=subprocess.STDOUT)


def stop_workers(tmp_path, workers):
    for process in workers:
        if process.poll() is None:
            process.send_signal(signal.SIGTERM)
    for process in workers:
        try:
            process.wait(20)
        except subprocess.TimeoutExpired:
            process.kill()
    for index, _ in enumerate(workers):
        path = tmp_path / f"w{index}.log"
        if path.exists():
            lines = [l for l in path.read_text(errors="replace").splitlines()
                     if "rror" in l or "raceback" in l or "queue" in l.lower() or "Lease" in l]
            print(f"--- w{index} ---\n" + "\n".join(lines[-25:]))


def owner_pid(row):
    return int(row["lease_owner"].split(":")[0].split("-")[-2])


async def leased(env, kind, ref_id):
    row = await env.queue.active(kind, ref_id)
    return row if row and row["status"] == "leased" else None


async def start_module(env, client, target):
    response = await client.post("/api/v1/scanner-modules/runs",
                                 json={"module_id": "security-headers", "target": target})
    assert response.status_code == 200, response.text
    return response.json()["run_id"]


def api(user=ADMIN):
    from siorf.api.auth.dependencies import get_current_user_dependency
    from siorf.api.auth.rbac import get_permissions_for_role
    from siorf.api.routers import (
        asm, binary_analysis, code_audit, container, exploitdb, export, intelligence, mobile,
        network_discovery, purple_team, queue_jobs, recon, repo_review, saas_intake_discovery,
        scanner_modules, scans,
    )

    app = FastAPI()
    for module in (asm, binary_analysis, code_audit, container, exploitdb, export, intelligence, mobile,
                   network_discovery, purple_team, queue_jobs, recon, repo_review,
                   saas_intake_discovery, scanner_modules, scans):
        app.include_router(module.router)
    current = {**user, "permissions": [p.value for p in get_permissions_for_role(user["role"])]}
    app.dependency_overrides[get_current_user_dependency] = lambda: current
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://api", timeout=60,
                             headers={"X-Workspace-Id": "q-ws"})


def zipped(files):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, text in files.items():
            archive.writestr(name, text)
    return buffer.getvalue()


# -- two real worker processes --------------------------------------------------

def test_killed_active_jobs_are_interrupted_and_send_nothing_again(tmp_path, monkeypatch):
    async def main():
        async with Env(monkeypatch, tmp_path) as env, Target() as target, api() as client:
            await env.authorize("127.0.0.2")
            workers = [spawn_worker(tmp_path, f"w{i}") for i in range(2)]
            try:
                target.delay = 60.0
                run_id = await start_module(env, client, target.url)
                job = await env.orchestrator.create_scan_job(
                    f"{target.url}/active", config={"profile": "quick", "exploitdb_enrichment": False,
                                                    "_owner_user_id": "q-admin"})
                await env.orchestrator.start_scan(job.job_id)
                module_row = await until(lambda: leased(env, "scanner_module", run_id), what="module leased")
                web_row = await until(lambda: leased(env, "web_scan", job.job_id), what="web leased")
                await until(lambda: len(target.hits) >= 2, what="traffic")
                victims = {owner_pid(module_row), owner_pid(web_row)}
                for process in workers:
                    if process.pid in victims:
                        process.send_signal(signal.SIGKILL)
                        process.wait(10)
                killed_at = time.time()
                for index in range(2):  # fresh capacity that could (wrongly) pick the jobs up
                    workers.append(spawn_worker(tmp_path, f"w{index + 2}"))
                module_done = await env.closed("scanner_module", run_id)
                web_done = await env.closed("web_scan", job.job_id)
                assert (module_done["status"], module_done["attempts"]) == ("interrupted", 1)
                assert (web_done["status"], web_done["attempts"]) == ("interrupted", 1)
                await asyncio.sleep(8)
                late = [h for h in target.hits if h[0] > killed_at + 1]
                assert late == [], late

                async def records():
                    run = await env.db.fetchone(
                        "SELECT status, progress FROM scanner_module_runs WHERE run_id = ?", (run_id,))
                    record = await env.orchestrator.storage.get_job(job.job_id)
                    if run["status"] == "failed" and record["state"] == "failed":
                        return run, record

                run, record = await until(records, 20, "records closed")
                assert json.loads(run["progress"])["stage"] == "interrupted"
                assert record["progress"]["phase"] == "interrupted"
            finally:
                stop_workers(tmp_path, workers)

    asyncio.run(main())


def test_killed_static_job_is_run_again_and_cancel_crosses_processes(tmp_path, monkeypatch):
    async def main():
        async with Env(monkeypatch, tmp_path) as env, Target() as target, api() as client:
            await env.authorize("127.0.0.2")
            # A safe job leased by a process that dies before finishing it.
            response = await client.post(
                "/api/v1/container/analyze/dockerfile",
                files={"file": ("Dockerfile", b"FROM ubuntu:latest\nUSER root\n")})
            assert response.status_code == 200, response.text
            scan_id = response.json()["scan_id"]
            dead = await env.queue.claim("dead-1-x", ["container"])
            assert dead["ref_id"] == scan_id
            workers = [spawn_worker(tmp_path, f"w{i}") for i in range(2)]
            try:
                done = await env.closed("container", scan_id)
                assert (done["status"], done["attempts"]) == ("done", 2)
                row = await env.db.fetchone("SELECT status FROM container_scans WHERE scan_id = ?", (scan_id,))
                assert row["status"] == "completed"

                target.delay = 60.0
                run_id = await start_module(env, client, target.url)
                await until(lambda: leased(env, "scanner_module", run_id), what="leased")
                await until(lambda: target.hits, what="traffic")
                response = await client.post(f"/api/v1/queue/jobs/scanner_module/{run_id}/cancel")
                assert response.status_code == 202, response.text
                closed = await env.closed("scanner_module", run_id, 20)
                assert closed["status"] == "cancelled"
                run = await env.db.fetchone(
                    "SELECT status, progress FROM scanner_module_runs WHERE run_id = ?", (run_id,))
                assert run["status"] == "failed" and json.loads(run["progress"])["stage"] == "cancelled"

                # Deleting the record stops the job as well.
                run_id = await start_module(env, client, f"{target.url}/deleted")
                await until(lambda: leased(env, "scanner_module", run_id), what="leased")
                assert (await client.delete(f"/api/v1/scanner-modules/runs/{run_id}")).status_code == 200
                assert (await env.closed("scanner_module", run_id, 20))["status"] == "cancelled"
                assert not await env.db.fetchone(
                    "SELECT run_id FROM scanner_module_runs WHERE run_id = ?", (run_id,))

                # A stranger cannot see or cancel somebody else's job.
                async with api({**ADMIN, "user_id": "q-operator", "role": "operator"}) as other:
                    response = await other.post(f"/api/v1/queue/jobs/scanner_module/{run_id}/cancel")
                    assert response.status_code == 404
            finally:
                stop_workers(tmp_path, workers)

    asyncio.run(main())


def test_graceful_shutdown_interrupts_active_jobs(tmp_path, monkeypatch):
    async def main():
        async with Env(monkeypatch, tmp_path) as env, Target() as target, api() as client:
            await env.authorize("127.0.0.2")
            target.delay = 60.0
            run_id = await start_module(env, client, target.url)
            worker = env.worker()
            await until(lambda: target.hits, what="traffic")
            await worker.stop()
            assert (await env.job("scanner_module", run_id))["status"] == "interrupted"
            row = await env.db.fetchone("SELECT status FROM scanner_module_runs WHERE run_id = ?", (run_id,))
            assert row["status"] == "failed"

    asyncio.run(main())


# -- authorization at execution time ---------------------------------------------

def test_revoked_authorization_stops_queued_and_rerun_jobs(tmp_path, monkeypatch):
    async def main():
        async with Env(monkeypatch, tmp_path) as env, Target() as target, api() as client:
            grant = await env.authorize("127.0.0.2")
            network_grant = await env.authorize("127.0.0.3/32")
            run_id = await start_module(env, client, target.url)
            response = await client.post("/api/v1/network-discovery/start", json={"target": "127.0.0.3/32"})
            assert response.status_code == 200, response.text
            scan_id = response.json()["scan_id"]
            owned = await env.orchestrator.create_scan_job(
                f"{target.url}/owned", config={"profile": "passive", "_owner_user_id": "q-admin"})
            await env.orchestrator.start_scan(owned.job_id)
            system = await env.orchestrator.create_scan_job(
                f"{target.url}/system", config={"profile": "passive"})
            await env.orchestrator.start_scan(system.job_id)
            first = await env.queue.claim("dead-1-x", ["web_scan"])  # make one a re-run
            while first["ref_id"] != system.job_id:
                await env.queue.release(first["queue_id"], first["lease_owner"], delay=3, refund_attempt=True)
                first = await env.queue.claim("dead-1-x", ["web_scan"])
            for row in (grant, network_grant):
                await env.db.execute("UPDATE authorized_targets SET revoked = 1 WHERE target_id = ?",
                                     (row["target_id"],))
            await env.db.execute("UPDATE scan_queue_jobs SET lease_expires_at = 0 WHERE queue_id = ?",
                                 (first["queue_id"],))
            env.worker()
            for kind, ref_id in (("scanner_module", run_id), ("network_discovery", scan_id),
                                 ("web_scan", owned.job_id), ("web_scan", system.job_id)):
                row = await env.closed(kind, ref_id)
                assert row["status"] == "failed", (kind, row)
                assert "authorized" in row["error"].lower(), row["error"]
            assert target.hits == []
            record = await env.orchestrator.storage.get_job(owned.job_id)
            assert record["state"] == "failed" and "authorized" in record["progress"]["error"]
            run = await env.db.fetchone(
                "SELECT progress FROM network_discovery_scans WHERE scan_id = ?", (scan_id,))
            assert "authorized" in run["progress"]

            # A disabled account cannot have its queued work executed either.
            await env.authorize("127.0.0.2")
            async with api({**ADMIN, "user_id": "q-operator", "role": "operator"}) as other:
                for worker in env.workers:
                    await worker.stop()
                run_id = await start_module(env, other, target.url)
            await env.db.execute("UPDATE users SET active = 0 WHERE user_id = 'q-operator'")
            env.worker()
            row = await env.closed("scanner_module", run_id)
            assert row["status"] == "failed" and "disabled" in row["error"], row
            assert target.hits == []

    asyncio.run(main())


# -- every moved kind runs on a worker through its route -------------------------

def test_every_route_runs_its_job_on_a_worker(tmp_path, monkeypatch):
    async def main():
        async with Env(monkeypatch, tmp_path) as env, Target() as target, api() as client:
            from siorf.api.routers import scans, search
            from siorf.api.services.scan_service import ScanService

            service = ScanService(env.orchestrator)
            monkeypatch.setattr(scans, "scan_service", service)
            monkeypatch.setattr(search, "scan_service", service)
            await env.authorize("127.0.0.2")
            await env.authorize("127.0.0.4/32")
            await env.authorize("queue-test.invalid")
            archive = zipped({"app.py": "import os\n@app.route('/x')\ndef x():\n    os.system('ls')\n"})
            expected = []

            async def post(url, **kwargs):
                response = await client.post(url, **kwargs)
                assert response.status_code in (200, 202), (url, response.status_code, response.text)
                return response.json()

            body = await post("/api/v1/container/analyze/dockerfile",
                              files={"file": ("Dockerfile", b"FROM alpine\n")})
            expected.append(("container", body["scan_id"], "container_scans", "scan_id"))
            body = await post("/api/v1/mobile/analyze/apk",
                              files={"file": ("a.apk", zipped({"AndroidManifest.xml": "<manifest/>"}))})
            expected.append(("mobile", body["scan_id"], "mobile_scans", "scan_id"))
            body = await post("/api/v1/code-audit/analyze", files={"file": ("a.zip", archive)})
            expected.append(("code_audit", body["audit_id"], "code_audits", "audit_id"))
            body = await post("/api/v1/saas-intake-discovery/zip", files={"file": ("a.zip", archive)})
            expected.append(("saas_zip", body["job_id"], "saas_intake_discovery_jobs", "job_id"))
            body = await post("/api/v1/saas-intake-discovery/url", json={"target": "queue-test.invalid"})
            expected.append(("saas_url", body["job_id"], "saas_intake_discovery_jobs", "job_id"))
            body = await post("/api/v1/recon/start", json={"target": "queue-test.invalid"})
            expected.append(("recon", body["scan_id"], "recon_scans", "scan_id"))
            body = await post("/api/v1/asm/scans/start", json={"target": "queue-test.invalid"})
            expected.append(("asm", body["recon_scan_id"], "recon_scans", "scan_id"))
            body = await post("/api/v1/network-discovery/start", json={"target": "127.0.0.4/32"})
            expected.append(("network_discovery", body["scan_id"], "network_discovery_scans", "scan_id"))
            body = await post("/api/v1/binary-analysis/analyze?analysis_type=static&profile=quick",
                              files={"file": ("a.bin", b"plain strings, password=hunter2 " * 20)})
            expected.append(("binary", body["analysis_id"], "binary_analyses", "analysis_id"))
            run_id = await start_module(env, client, target.url)
            expected.append(("scanner_module", run_id, "scanner_module_runs", "run_id"))

            job = await env.orchestrator.create_scan_job(f"{target.url}/done", config={"profile": "passive"})
            export_id = (await post("/api/v1/export/custom",
                                    json={"entity_type": "scans", "format": "json"}))["export_id"]
            bulk = (await post("/api/v1/scans/export",
                               json={"scan_ids": [job.job_id], "format": "json"}))["export_id"]
            run = (await post("/api/v1/purple-team/runs", json={"scenario_id": await _scenario(client)}))["run"]
            phase_id = await _recon_phase(run)
            await post(f"/api/v1/purple-team/runs/{run['run_id']}/phases/{phase_id}/execute",
                       json={"target": target.url})
            batch = await post("/api/v1/intelligence/ingestion/run",
                               json={"adapter_id": await _adapter(client), "workspace_id": "q-ws"})

            async def git(*_args, **_kwargs):
                from siorf.code_audit.git_source import GitSourceError

                raise GitSourceError("offline test")

            from siorf.api.routers import repo_review

            monkeypatch.setattr(repo_review, "clone_git_source_to_zip", git)
            review = await post("/api/v1/repo-review/analyze-git",
                                json={"repo_url": "https://example.invalid/r.git", "private_token": "tok-123456"})
            stored = await env.db.fetchone(
                "SELECT payload FROM scan_queue_jobs WHERE ref_id = ?", (review["review_id"],))
            assert "tok-123456" not in stored["payload"]

            queued = await env.db.fetchall("SELECT kind, status, replay_safe FROM scan_queue_jobs "
                                           "WHERE kind <> 'web_scan'")
            assert {r["status"] for r in queued} == {"queued"}  # nothing ran in the API process
            unsafe = {r["kind"] for r in queued if not r["replay_safe"]}
            assert unsafe == {"saas_url", "recon", "asm", "network_discovery", "scanner_module",
                              "purple_phase"}, unsafe

            env.worker(concurrency=3)
            for kind, ref_id, table, key in expected:
                row = await env.closed(kind, ref_id, 180)
                assert row["status"] == "done", (kind, row)
                record = await env.db.fetchone(f"SELECT status, progress FROM {table} WHERE {key} = ?", (ref_id,))
                print(kind, record["status"], str(record["progress"])[:150])
                assert record["status"] in ("completed", "failed"), (kind, record)
                if kind in ("container", "code_audit", "saas_zip", "binary", "scanner_module",
                            "network_discovery"):
                    assert record["status"] == "completed", (kind, record)
            for kind, ref_id in (("export", export_id), ("bulk_export", bulk),
                                 ("purple_phase", f"{run['run_id']}:{phase_id}"),
                                 ("intel_ingest", batch["batch_id"]), ("repo_review", review["review_id"])):
                row = await env.closed(kind, ref_id, 120)
                assert row["status"] == "done", (kind, row)
            assert (await client.get(f"/api/v1/export/{export_id}/status")).json()["status"] == "completed"
            assert (await client.get(f"/api/v1/scans/exports/{bulk}/status")).json()["status"] == "completed"
            download = await client.get(f"/api/v1/scans/exports/{bulk}/download")
            assert download.status_code == 200 and job.job_id in download.text
            state = (await client.get(
                f"/api/v1/purple-team/runs/{run['run_id']}/phases/{phase_id}/execution")).json()
            assert state["execution_status"] != "running", state
            ingest = await env.db.fetchone("SELECT status FROM ic_batches WHERE batch_id = ?", (batch["batch_id"],))
            assert ingest["status"] != "running", ingest
            reviewed = (await client.get(f"/api/v1/repo-review/{review['review_id']}")).json()
            assert reviewed["status"] == "failed" and "offline test" in reviewed["progress"]["error"]

            # CVE templates and re-evaluation have no network-free route input: enqueue directly.
            from siorf.durable_queue.authz import actor

            await runtime.launch("cve_templates", "cve-tpl-q", None, {
                "run_id": "cve-tpl-q", "trigger": "test", "who": actor({"user_id": "q-admin"})})
            await runtime.launch("reeval", "reeval-q", None, {"trigger": "test"})
            for kind, ref_id in (("cve_templates", "cve-tpl-q"), ("reeval", "reeval-q")):
                assert (await env.closed(kind, ref_id, 120))["status"] == "done"

    asyncio.run(main())


async def _scenario(client):
    items = (await client.get("/api/v1/purple-team/scenarios")).json()["items"]
    for item in items:
        detail = (await client.get(f"/api/v1/purple-team/scenarios/{item['scenario_id']}")).json()
        if '"recon"' in json.dumps(detail):
            return item["scenario_id"]
    raise AssertionError("no scenario with a recon phase")


async def _recon_phase(run):
    for phase in run["scenario"]["phases"]:
        if phase.get("execution_kind") == "recon":
            return phase["phase_id"]
    raise AssertionError("no recon phase")


async def _adapter(client):
    return (await client.get("/api/v1/intelligence/ingestion/adapters")).json()["items"][0]["adapter_id"]


# -- PoC confirmation tokens ------------------------------------------------------

async def _seed_script(db, script):
    from siorf.storage.exploitdb_repository import ExploitDBRepository

    await ExploitDBRepository(db).upsert_entries([{
        "edb_id": "990001", "title": "queue test", "cve_ids": [], "type": "webapps",
        "platform": "linux", "script_content": script, "script_language": "python"}])


def test_poc_token_works_across_processes_once_for_its_user_and_script(tmp_path, monkeypatch):
    from siorf.exploitation.poc_runner import PoCExecutionError, PoCRunner

    monkeypatch.setenv("POC_EXECUTION_ENABLED", "true")
    monkeypatch.setenv("POC_SANDBOX_COMMAND", "env")

    async def main():
        async with Env(monkeypatch, tmp_path) as env:
            await env.authorize(POC_HOST)
            await _seed_script(env.db, "print('ran')")
            # Separate instances stand for separate processes: nothing is shared but the database.
            issuer, first, second = (PoCRunner(db=env.db, runs_dir=str(tmp_path)) for _ in range(3))

            async def refused(runner, token, user="q-admin"):
                with pytest.raises(PoCExecutionError) as caught:
                    await runner.execute("990001", f"http://{POC_HOST}", user, token)
                return caught.value.code

            token = (await issuer.preview("990001", "q-admin")).confirm_token
            stored = await env.db.fetchall("SELECT * FROM poc_confirmations")
            assert token not in json.dumps([dict(r) for r in stored], default=str)
            assert await refused(first, token, "q-operator") == "invalid_confirmation"
            results = await asyncio.gather(
                *(r.execute("990001", f"http://{POC_HOST}", "q-admin", token) for r in (first, second, issuer)),
                return_exceptions=True)
            ran = [r for r in results if not isinstance(r, Exception)]
            assert len(ran) == 1 and "ran" in ran[0].stdout, results
            assert all(r.code == "invalid_confirmation" for r in results if isinstance(r, Exception))
            assert await refused(second, token) == "invalid_confirmation"

            token = (await issuer.preview("990001", "q-admin")).confirm_token
            await _seed_script(env.db, "print('swapped after review')")
            assert await refused(first, token) == "invalid_confirmation"
            monkeypatch.setenv("POC_CONFIRM_TOKEN_TTL_SECONDS", "0")
            token = (await issuer.preview("990001", "q-admin")).confirm_token
            assert await refused(first, token) == "confirmation_expired"

    asyncio.run(main())


def test_queued_exploit_poc_phase_runs_once_and_is_not_resent_after_a_kill(tmp_path, monkeypatch):
    monkeypatch.setenv("POC_EXECUTION_ENABLED", "true")
    monkeypatch.setenv("POC_SANDBOX_COMMAND", "env")
    monkeypatch.setenv("POC_RUNS_DIR", str(tmp_path / "runs"))
    monkeypatch.setenv("POC_EXECUTION_TIMEOUT_SECONDS", "45")

    async def main():
        from siorf.api.routers import exploitdb

        async with Env(monkeypatch, tmp_path) as env, Target() as target, api() as client:
            monkeypatch.setattr(exploitdb, "_db", None)
            url = target.url.replace("127.0.0.2", POC_HOST)
            await env.authorize(POC_HOST)
            await _seed_script(env.db, "import sys, time, urllib.request\n"
                                       "urllib.request.urlopen(sys.argv[1] + '/poc').read()\n"
                                       "time.sleep(30)\n")
            preview = await client.post("/api/v1/poc/990001/preview")
            assert preview.status_code == 200, preview.text
            run, phase_id = await _exploit_phase(client)
            ref = f"{run['run_id']}:{phase_id}"
            workers = [spawn_worker(tmp_path, f"w{i}") for i in range(2)]
            try:
                response = await client.post(
                    f"/api/v1/purple-team/runs/{run['run_id']}/phases/{phase_id}/execute",
                    json={"target": url, "edb_id": "990001",
                          "confirm_token": preview.json()["confirm_token"]})
                assert response.status_code == 200, response.text
                queued = await env.job("purple_phase", ref)
                assert not queued["replay_safe"]
                assert preview.json()["confirm_token"] not in queued["payload"]
                row = await until(lambda: leased(env, "purple_phase", ref), what="leased")

                async def hit():
                    if target.hits:
                        return True
                    log = await env.job("purple_phase", ref)
                    assert log["status"] == "leased", (log, (await client.get(
                        f"/api/v1/purple-team/runs/{run['run_id']}/phases/{phase_id}/execution")).text)

                await until(hit, 30, "the script reaching the target")
                for process in workers:
                    if process.pid == owner_pid(row):
                        process.send_signal(signal.SIGKILL)
                        process.wait(10)
                workers.append(spawn_worker(tmp_path, "w2"))
                done = await env.closed("purple_phase", ref)
                assert (done["status"], done["attempts"]) == ("interrupted", 1)
                await asyncio.sleep(8)
                assert [h[2] for h in target.hits] == ["/poc"], target.hits
                state = (await client.get(
                    f"/api/v1/purple-team/runs/{run['run_id']}/phases/{phase_id}/execution")).json()
                assert state["execution_status"] != "running" and "interrupted" in state["last_error"]
                # Redeemed before the script ran: reusing it must fail, not re-send the script.
                from siorf.exploitation.poc_runner import PoCExecutionError, PoCRunner

                retry = PoCRunner(db=env.db)
                with pytest.raises(PoCExecutionError) as caught:
                    await retry.execute("990001", url, "q-admin", preview.json()["confirm_token"])
                assert caught.value.code == "invalid_confirmation"
            finally:
                stop_workers(tmp_path, workers)

    asyncio.run(main())


async def _exploit_phase(client):
    for item in (await client.get("/api/v1/purple-team/scenarios")).json()["items"]:
        detail = (await client.get(f"/api/v1/purple-team/scenarios/{item['scenario_id']}")).json()
        if '"exploit_poc"' not in json.dumps(detail):
            continue
        run = (await client.post("/api/v1/purple-team/runs",
                                 json={"scenario_id": item["scenario_id"]})).json()["run"]
        for phase in run["scenario"]["phases"]:
            if phase.get("execution_kind") == "exploit_poc":
                return run, phase["phase_id"]
    raise AssertionError("no exploit_poc phase")


# -- state shared between processes ----------------------------------------------

def test_login_lockout_is_shared_between_processes(tmp_path, monkeypatch):
    from siorf.api.auth.login_throttle import LoginThrottle

    monkeypatch.setenv("LOGIN_MAX_FAILURES", "5")

    async def main():
        async with Env(monkeypatch, tmp_path) as env:
            workers = [LoginThrottle() for _ in range(4)]  # one per API process: no shared memory
            results = await asyncio.gather(*(
                workers[i % 4].shared_register_attempt(env.db, "Mallory", "10.0.0.1") for i in range(40)))
            allowed = sum(1 for r in results if r is None)
            assert 0 <= allowed <= 5, allowed
            for _ in range(5 - allowed):
                assert await workers[0].shared_register_attempt(env.db, "mallory", "10.0.0.1") is None
            assert await workers[1].shared_register_attempt(env.db, "mallory", "10.0.0.1")
            assert await workers[2].shared_is_locked(env.db, "mallory", "10.0.0.1")
            assert await workers[3].shared_register_attempt(env.db, "mallory", "10.0.0.2") is None
            await workers[3].shared_success(env.db, "mallory", "10.0.0.1")
            assert await workers[0].shared_register_attempt(env.db, "mallory", "10.0.0.1") is None
            other = LoginThrottle(scope="mfa")
            assert not await other.shared_is_locked(env.db, "mallory", "10.0.0.1")

    asyncio.run(main())


def test_live_updates_reach_other_processes_with_ownership_filtering(tmp_path, monkeypatch):
    from siorf.api.websocket import auth as ws_auth
    from siorf.api.websocket.connection_manager import ConnectionManager
    from siorf.durable_queue.live import LiveRelay, OOBStatusShare

    class Socket:
        def __init__(self):
            self.got = []

        async def accept(self):
            pass

        async def send_json(self, message):
            self.got.append(message)

    class Principal:
        def __init__(self, user_id, role="operator"):
            self.user_id, self.role, self.expires_at = user_id, role, time.time() + 600

    class Job:
        config = {"_owner_user_id": "alice"}

    async def lookup(_scan_id):
        return Job()

    monkeypatch.setattr(ws_auth, "lookup_scan", lookup)
    monkeypatch.setattr(ws_auth, "can_view_scan_job",
                        lambda job, p: p.role == "admin" or job.config["_owner_user_id"] == p.user_id)

    async def main():
        async with Env(monkeypatch, tmp_path) as env:
            producer, api_side = ConnectionManager(), ConnectionManager()
            relays = [LiveRelay(env.db, producer, "worker"), LiveRelay(env.db, api_side, "api")]
            for relay in relays:
                await relay.start()
                await asyncio.wait_for(relay.listening.wait(), 10)
            alice, bob, root = Socket(), Socket(), Socket()
            await api_side.connect(alice, "scan-1", Principal("alice"))
            await api_side.connect(bob, "dashboard_bob", Principal("bob"))
            await api_side.connect(root, "dashboard_root", Principal("root", "admin"))
            await producer.send_to_scan("scan-1", {"type": "progress", "scan_id": "scan-1", "data": {
                "stats": {"findings_count": 2, "auth_session": {"cookie": "secret"}}}})
            await producer.broadcast({"type": "completed", "scan_id": "scan-1", "data": {"big": "x" * 20000}})
            await producer.broadcast({"type": "system"})
            await until(lambda: len(alice.got) >= 2 and len(root.got) >= 2, 15, "delivery")
            await asyncio.sleep(1)
            assert [m["type"] for m in alice.got] == ["progress", "completed"]
            assert alice.got[0]["data"]["stats"] == {"findings_count": 2}
            assert len(alice.got[1]["data"]["big"]) == 20000
            assert bob.got == []
            assert [m["type"] for m in root.got] == ["completed", "system"]
            for relay in relays:
                await relay.stop()

            from siorf.attack_engine import oob_listener

            await env.db.execute("DELETE FROM queue_runtime_state")
            manager = oob_listener._OOBListenerManager({"storage_path": str(tmp_path / "oob.jsonl")})
            status = {"http_listener": {"enabled": True, "running": True}}
            monkeypatch.setattr(oob_listener, "_manager", manager)
            monkeypatch.setattr(manager, "status", lambda: status)
            await OOBStatusShare(env.db).tick()  # the leader publishes
            monkeypatch.setattr(oob_listener, "_manager", None)
            await OOBStatusShare(env.db).tick()  # any other process reads
            assert oob_listener.oob_listener_status() == status
            await env.db.execute("UPDATE queue_runtime_state SET updated_at = 0")
            await OOBStatusShare(env.db).tick()
            assert oob_listener.oob_listener_status()["http_listener"]["running"] is False

    asyncio.run(main())
