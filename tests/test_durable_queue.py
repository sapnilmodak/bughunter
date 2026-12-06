"""Durable scan queue. SQLite always; PostgreSQL when QUEUE_TEST_DATABASE_URL is set."""

import asyncio
import io
import os
import signal
import subprocess
import sys
import time
import zipfile

import pytest
from aiohttp import web

from siorf.durable_queue import runtime
from siorf.durable_queue.leader import Singletons
from siorf.durable_queue.store import DurableQueue
from siorf.durable_queue.worker import QueueWorker
from siorf.durable_queue.handlers import Handler
from siorf.storage.database import Database
from siorf.storage.postgres import PostgreSQLDatabase

PG_URL = os.getenv("QUEUE_TEST_DATABASE_URL")
BACKENDS = ["sqlite"] + (["postgres"] if PG_URL else [])


async def open_queue(backend, tmp_path, **kwargs):
    db = Database(str(tmp_path / "q.db")) if backend == "sqlite" else PostgreSQLDatabase(PG_URL)
    await db.connect()
    queue = DurableQueue(db, **kwargs)
    await queue.ensure_schema()
    await db.execute("DELETE FROM scan_queue_jobs")
    await db.execute("DELETE FROM scan_queue_leaders")
    return db, queue


@pytest.mark.parametrize("backend", BACKENDS)
def test_concurrent_claims_never_share_a_job(backend, tmp_path):
    async def main():
        db, queue = await open_queue(backend, tmp_path)
        for index in range(60):
            await queue.enqueue("t", f"r{index}", {}, b"x")
        assert await queue.enqueue("t", "r0") == await queue.enqueue("t", "r0")

        async def drain(name):
            got = []
            while True:
                row = await queue.claim(name, ["t"])
                if row is None:
                    if not [r for r in await queue.active_refs() if True]:
                        return got
                    left = await db.fetchone(
                        "SELECT COUNT(*) AS c FROM scan_queue_jobs WHERE status = 'queued'")
                    if not left["c"]:
                        return got
                    continue
                got.append(row["ref_id"])

        results = await asyncio.gather(*(drain(f"w{i}") for i in range(6)))
        await db.close()
        return [ref for got in results for ref in got]

    claimed = asyncio.run(main())
    assert len(claimed) == 60 == len(set(claimed))


@pytest.mark.parametrize("backend", BACKENDS)
def test_expired_leases_requeue_until_attempts_run_out(backend, tmp_path):
    async def main():
        db, queue = await open_queue(backend, tmp_path, lease_seconds=0.2, max_attempts=2)
        await queue.enqueue("t", "r", {}, b"payload")
        first = await queue.claim("a", ["t"])
        assert bytes(first["payload_blob"]) == b"payload" and await queue.claim("b", ["t"]) is None
        await asyncio.sleep(0.4)
        assert [s for _, s in await queue.reap_expired()] == ["queued"]
        second = await queue.claim("b", ["t"])
        assert second["attempts"] == 2
        # the first worker lost the lease and cannot write any more
        assert await queue.heartbeat(first["queue_id"], first["lease_owner"]) == "lost"
        assert await queue.finish(first["queue_id"], first["lease_owner"], "done") is False
        await asyncio.sleep(0.4)
        assert [s for _, s in await queue.reap_expired()] == ["failed"]
        assert await queue.claim("c", ["t"]) is None
        await db.close()

    asyncio.run(main())


class Slow(Handler):
    def __init__(self):
        self.events, self.release = [], asyncio.Event()

    async def run(self, row):
        self.events.append(("run", row["ref_id"], row["attempts"]))
        await self.release.wait()
        self.events.append(("finished", row["ref_id"], row["attempts"]))

    async def on_stopped(self, row, status, reason):
        self.events.append((status, row["ref_id"], row["attempts"]))


async def until(predicate, timeout=20.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        value = predicate()
        if asyncio.iscoroutine(value):
            value = await value
        if value:
            return value
        await asyncio.sleep(0.05)
    raise AssertionError("condition not reached")


@pytest.mark.parametrize("backend", BACKENDS)
def test_cancel_pause_resume_and_shutdown_through_flags(backend, tmp_path):
    async def main():
        db, queue = await open_queue(backend, tmp_path, lease_seconds=5)
        handler = Slow()
        worker = QueueWorker(queue, {"t": handler}, concurrency=2, poll_seconds=0.05, heartbeat_seconds=0.1)

        async def status(ref):
            row = await db.fetchone(
                "SELECT status FROM scan_queue_jobs WHERE ref_id = ? ORDER BY created_at DESC LIMIT 1", (ref,))
            return row["status"]

        async def is_(ref, wanted):
            return await status(ref) == wanted

        await queue.enqueue("t", "c")
        await queue.enqueue("t", "p")
        worker.start()
        await until(lambda: len([e for e in handler.events if e[0] == "run"]) == 2)
        await queue.cancel("t", "c")
        await queue.pause("t", "p")
        await until(lambda: is_("c", "cancelled"))
        await until(lambda: is_("p", "paused"))
        await queue.resume("t", "p")
        await until(lambda: is_("p", "leased"))
        await worker.stop()
        row = await db.fetchone("SELECT status, attempts FROM scan_queue_jobs WHERE ref_id = 'p'")
        assert (row["status"], row["attempts"]) == ("queued", 0)
        other = QueueWorker(queue, {"t": handler}, poll_seconds=0.05, heartbeat_seconds=0.1)
        handler.release.set()
        other.start()
        await until(lambda: is_("p", "done"))
        await other.stop()
        await db.close()
        assert ("finished", "c", 1) not in handler.events

    asyncio.run(main())


@pytest.mark.parametrize("backend", BACKENDS)
def test_one_maintenance_leader_with_failover(backend, tmp_path):
    async def main():
        db, queue = await open_queue(backend, tmp_path)
        log = []
        first, second = Singletons(queue, "a", ttl=0.6), Singletons(queue, "b", ttl=0.6)
        await first.start()
        await second.start()
        for node in (first, second):
            await node.add("loop", lambda n=node.owner: log.append(f"start {n}"),
                           lambda n=node.owner: log.append(f"stop {n}"))
        await asyncio.sleep(1.5)
        assert log == ["start a"]
        first._task.cancel()  # the leader dies without releasing
        await until(lambda: "start b" in log)
        await second.shutdown()
        await db.close()
        assert log == ["start a", "start b", "stop b"]

    asyncio.run(main())


def _env(monkeypatch, tmp_path, backend):
    if backend == "postgres":
        monkeypatch.setenv("DATABASE_TYPE", "postgresql")
        monkeypatch.setenv("DATABASE_URL", PG_URL)
    else:
        monkeypatch.setenv("DATABASE_TYPE", "sqlite")
        monkeypatch.setenv("DATABASE_PATH", str(tmp_path / "app.db"))
    return {"storage": {"database_path": str(tmp_path / "app.db")}}


@pytest.mark.parametrize("backend", BACKENDS)
def test_queued_sast_upload_runs_on_a_worker(backend, tmp_path, monkeypatch):
    _env(monkeypatch, tmp_path, backend)
    from siorf.api.routers import sast
    from siorf.api.services import sast_service as module
    from siorf.durable_queue.handlers import UploadScanHandler
    from siorf.storage.database_factory import create_database

    async def main():
        db = create_database()
        await db.connect()
        queue = DurableQueue(db)
        await queue.ensure_schema()
        await db.execute("DELETE FROM scan_queue_jobs")
        if backend == "sqlite":
            await db.execute(
                "CREATE TABLE IF NOT EXISTS sast_scans (scan_id TEXT PRIMARY KEY, file_path TEXT, file_hash TEXT, "
                "status TEXT, results TEXT, progress TEXT, statistics TEXT, created_at REAL, updated_at REAL, "
                "tenant_workspace_id TEXT)")
        service = module.SASTService(db)
        monkeypatch.setattr(module, "_sast_service", service)
        monkeypatch.setattr(runtime, "_queue", queue)
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as z:
            z.writestr("a.py", "import os\nos.system('ping ' + input())\n")
        scan_id = f"q-{time.time_ns()}"
        await service.save_scan(scan_id, "a.zip", "h", {}, status="running")
        await runtime.launch_upload_scan("sast", sast._run_scan_background, dict(
            scan_id=scan_id, zip_bytes=archive.getvalue(), filename="a.zip", file_hash="h",
            sast_service=service, deep_scan=False))
        assert (await service.get_scan(scan_id))["status"] == "running"
        assert (await queue.active("sast", scan_id))["status"] == "queued"
        worker = QueueWorker(queue, {"sast": UploadScanHandler("sast")}, poll_seconds=0.05)
        worker.start()

        async def done():
            return (await service.get_scan(scan_id))["status"] == "completed"

        await until(done, 60)

        async def drained():
            return await queue.active("sast", scan_id) is None

        await until(drained)
        await worker.stop()
        result = await service.get_scan(scan_id)
        await db.close()
        return result

    assert asyncio.run(main())["results"]["files_scanned"] == 1


@pytest.mark.parametrize("backend", BACKENDS)
def test_scan_controls_from_another_process(backend, tmp_path, monkeypatch):
    config = _env(monkeypatch, tmp_path, backend)
    from siorf.controller.orchestrator import Orchestrator
    from siorf.durable_queue.handlers import WebScanHandler
    from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository

    async def main():
        api, runner = Orchestrator(config), Orchestrator(config)
        queue = await runtime.attach(api)
        runner_queue = await runtime.attach(runner)
        await queue.db.execute("DELETE FROM scan_queue_jobs")
        runs, release = [], asyncio.Event()
        # Resuming runs the scan again, which re-checks the allow-list.
        await AuthorizedTargetsRepository(api.storage).add_target("controls.test", "queue-test", "test")

        async def execute(job):
            runs.append(job.job_id)
            await release.wait()
            job.state = type(job.state).COMPLETED
            await runner._persist_job(job)

        runner._execute_scan = execute
        worker = QueueWorker(runner_queue, {"web_scan": WebScanHandler(runner)},
                             poll_seconds=0.02, heartbeat_seconds=0.1)

        async def state(job_id):
            return (await api.storage.get_job(job_id))["state"]

        async def reached(job_id, wanted, count):
            return len(runs) >= count and await state(job_id) == wanted

        job = await api.create_scan_job("https://controls.test")
        await api.start_scan(job.job_id)
        assert runs == []  # the API process never executes
        worker.start()
        await until(lambda: reached(job.job_id, "running", 1))
        await api.pause_scan(job.job_id)

        async def parked():
            row = await queue.active("web_scan", job.job_id)
            return row and row["status"] == "paused"

        await until(parked)
        assert await state(job.job_id) == "paused"
        await api.resume_scan(job.job_id)
        await until(lambda: reached(job.job_id, "running", 2))
        release.set()
        await until(lambda: reached(job.job_id, "completed", 2))
        assert (await api.get_job_status(job.job_id)).state.value == "completed"
        assert await api.get_active_job_for_target("https://controls.test") is None
        await worker.stop()
        await api.storage.close()
        await runner.storage.close()
        # Direct assignment, not monkeypatch: a monkeypatched reset would be undone at this
        # test's own teardown, restoring the stale (now-closed) queue for every test after it.
        runtime._queue = None

    asyncio.run(main())


@pytest.mark.skipif(not PG_URL, reason="needs PostgreSQL")
def test_two_worker_processes_survive_a_kill_and_honour_cancel(tmp_path, monkeypatch):
    config = _env(monkeypatch, tmp_path, "postgres")
    monkeypatch.setenv("SIORF_QUEUE_LEASE_SECONDS", "8")
    monkeypatch.setenv("SIORF_QUEUE_CONCURRENCY", "1")
    from siorf.controller.orchestrator import Orchestrator
    from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository

    async def main():
        delay = {"seconds": 3.0}

        async def handle(request):
            await asyncio.sleep(delay["seconds"])
            return web.Response(text="<html><body>hello</body></html>", content_type="text/html")

        app = web.Application()
        app.router.add_route("*", "/{tail:.*}", handle)
        server = web.AppRunner(app)
        await server.setup()
        site = web.TCPSite(server, "127.0.0.2", 0)
        await site.start()
        target = f"http://127.0.0.2:{site._server.sockets[0].getsockname()[1]}"

        api = Orchestrator(config)  # the API process: enqueues, never executes
        queue = await runtime.attach(api)
        await queue.db.execute("DELETE FROM scan_queue_jobs")
        # The scan recovered after the kill is only re-run while its target stays authorized.
        await AuthorizedTargetsRepository(api.storage).add_target("127.0.0.2", "queue-test", "test")
        logs = [open(tmp_path / f"worker{i}.log", "w") for i in range(2)]
        workers = [
            subprocess.Popen([sys.executable, "-m", "siorf.durable_queue.worker"],
                             stdout=log, stderr=subprocess.STDOUT)
            for log in logs
        ]
        try:
            passive = {"profile": "passive", "exploitdb_enrichment": False}

            async def start(suffix):
                job = await api.create_scan_job(f"{target}/{suffix}", config=dict(passive))
                await api.start_scan(job.job_id)
                return job.job_id

            first = await start("one")

            async def leased(job_id, attempts=1):
                row = await queue.active("web_scan", job_id)
                return row if row and row["status"] == "leased" and row["attempts"] >= attempts else None

            row = await until(lambda: leased(first), 90)
            pid = int(row["lease_owner"].split(":")[0].split("-")[-2])
            await asyncio.sleep(2)
            victim = next(p for p in workers if p.pid == pid)
            victim.send_signal(signal.SIGKILL)
            victim.wait(10)
            delay["seconds"] = 0.0
            again = await until(lambda: leased(first, 2), 90)
            assert int(again["lease_owner"].split(":")[0].split("-")[-2]) != pid

            async def finished(job_id, state):
                record = await api.storage.get_job(job_id)
                return record if record["state"] == state else None

            record = await until(lambda: finished(first, "completed"), 240)
            assert (await api.get_job_status(first)).state.value == "completed"
            events = [e["message"] for e in await api.storage.list_events(first)]
            assert any("attempt 2" in message for message in events), events
            async def closed():  # the record is written just before the worker closes the job
                return await queue.active("web_scan", first) is None

            await until(closed, 30)
            done = await queue.db.fetchone(
                "SELECT status, attempts FROM scan_queue_jobs WHERE ref_id = ?", (first,))
            assert (done["status"], done["attempts"]) == ("done", 2)

            delay["seconds"] = 5.0
            second = await start("two")
            await until(lambda: leased(second), 90)
            await asyncio.sleep(3)
            await api.cancel_scan(second)

            async def cancelled():
                return await queue.active("web_scan", second) is None

            await until(cancelled, 30)
            await asyncio.sleep(8)
            assert (await api.storage.get_job(second))["state"] == "cancelled"
            assert record["job_id"] == first
        finally:
            for process in workers:
                if process.poll() is None:
                    process.send_signal(signal.SIGTERM)
            for process in workers:
                try:
                    process.wait(30)
                except subprocess.TimeoutExpired:
                    process.kill()
            for log in logs:
                log.close()
            for index in range(2):
                text = (tmp_path / f"worker{index}.log").read_text(errors="replace")
                print(f"--- worker{index} ---\n", "\n".join(
                    line for line in text.splitlines()
                    if "rror" in line or "raceback" in line or "queue" in line.lower())[-3000:])
            await server.cleanup()
            await api.storage.close()
            # Direct assignment, not monkeypatch: this test never monkeypatches _queue, so there
            # is nothing to undo at teardown and it would otherwise leak into every later test.
            runtime._queue = None

    asyncio.run(main())
