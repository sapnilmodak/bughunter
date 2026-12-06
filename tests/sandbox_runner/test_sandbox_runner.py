"""Isolated runners: exchange protocol, untrusted results, egress proxy and compose settings.

The runner is simulated in a thread (``worker.serve_one``); container isolation itself
is checked end to end by ``tests/sandbox_runner/e2e_runner.py`` against a real image.
"""

from __future__ import annotations

import asyncio
import io
import json
import os
import threading
import time
import zipfile
from pathlib import Path

import pytest
import yaml

from siorf.sandbox_runner import archive, egress_proxy, isolation, protocol, worker
from siorf.sast import codeql_adapter
from siorf.sast.engine import SASTEngine

posix = pytest.mark.skipif(protocol.fcntl is None, reason="the runner exchange needs Linux")
ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def exchange(tmp_path, monkeypatch):
    for name in ("inbox", "outbox", "work"):
        (tmp_path / name).mkdir()
    monkeypatch.setattr(isolation, "kill_all_other_processes", lambda: None)
    return tmp_path


class FakeRunner:
    """Serves jobs like the container does: one at a time, releasing the lock on 'exit'."""

    def __init__(self, exchange: Path, handler):
        self.exchange, self.handler, self.stop = exchange, handler, threading.Event()
        self.thread = threading.Thread(target=self._loop, daemon=True)

    def _loop(self):
        while not self.stop.is_set():
            worker.write_heartbeat(self.exchange / "outbox", True, "")
            lock = worker.serve_one(self.exchange, self.exchange / "work", self.handler)
            if lock is not None:
                time.sleep(0.1)
                os.close(lock)
            time.sleep(0.05)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.stop.set()
        self.thread.join(10)


def _run(exchange, **kwargs):
    options = {"timeout": 10, "result_files": {"out": 100}, "start_timeout": 3, "grace": 2, **kwargs}
    return protocol.run_job(exchange, {"n": 1}, {"payload": b"data"}, **options)


@posix
def test_job_round_trip_leaves_both_directories_clean(exchange):
    def handler(spec, context):
        return {"status": "ok", "seen": (context.job_dir / "payload").read_text()}, {"out": b"hello"}

    with FakeRunner(exchange, handler):
        first = _run(exchange)
        second = _run(exchange)
    assert first.meta["seen"] == "data" and second.files["out"] == b"hello"
    assert sorted(os.listdir(exchange / "inbox")) == ["api.lock", "runner.lock"]
    assert [n for n in os.listdir(exchange / "outbox") if n.startswith(("result-", "claim-"))] == []


@posix
def test_nothing_a_job_leaves_behind_reaches_the_next(exchange, tmp_path_factory):
    outside = tmp_path_factory.mktemp("api") / "secret"
    outside.write_text("server secret")
    seen = []

    def handler(spec, context):
        seen.append(sorted(p.name for p in context.job_dir.parent.glob("job-*")))
        outbox = context.outbox
        (outbox / "planted-link").symlink_to(outside.parent)
        deep = outbox / "deep"
        deep.mkdir()
        current = os.open(deep, os.O_RDONLY)
        for _ in range(1500):  # deeper than the recursion limit
            os.mkdir("d", dir_fd=current)
            child = os.open("d", os.O_RDONLY, dir_fd=current)
            os.close(current)
            current = child
        os.close(current)
        (outbox / "locked").mkdir()
        (outbox / "locked" / "f").write_text("x")
        os.chmod(outbox / "locked", 0)
        return {"status": "ok"}, {}

    with FakeRunner(exchange, handler):
        _run(exchange)
        _run(exchange)
    assert [len(jobs) for jobs in seen] == [1, 1] and seen[0] != seen[1]
    assert outside.read_text() == "server secret"
    assert [n for n in os.listdir(exchange / "outbox") if n != "heartbeat.json" and not n.startswith(".hb-")] == []


@posix
@pytest.mark.parametrize("attack", ["symlink", "fifo", "oversize", "meta_link", "not_json"])
def test_hostile_result_files_are_refused(exchange, tmp_path_factory, attack):
    secret = tmp_path_factory.mktemp("api") / "secret.json"
    secret.write_text('{"status": "ok", "leak": "server secret"}')
    outbox = exchange / "outbox"

    def hostile_runner():
        while True:
            worker.write_heartbeat(outbox, True, "")
            job = worker.pending_job(exchange / "inbox", outbox)
            if job:
                break
            time.sleep(0.05)
        job_id = job.name[4:]
        staging = outbox / "staging"
        staging.mkdir()
        (staging / "result.json").write_text('{"status": "ok"}')
        if attack == "symlink":
            (staging / "out").symlink_to(secret)
        elif attack == "fifo":
            os.mkfifo(staging / "out")
        elif attack == "oversize":
            (staging / "out").write_bytes(b"x" * 101)
        elif attack == "meta_link":
            (staging / "result.json").unlink()
            (staging / "result.json").symlink_to(secret)
        else:
            (staging / "result.json").write_text("[" * 100000)
        (outbox / f"claim-{job_id}").write_text("")
        os.rename(staging, outbox / f"result-{job_id}")

    thread = threading.Thread(target=hostile_runner, daemon=True)
    thread.start()
    with pytest.raises(protocol.RunnerError) as caught:
        _run(exchange)
    assert "server secret" not in str(caught.value)
    assert secret.exists()


@posix
def test_a_linked_result_directory_is_refused(exchange, tmp_path_factory):
    api = tmp_path_factory.mktemp("api")
    (api / "result.json").write_text('{"status": "ok"}')
    (exchange / "outbox" / "result-x").symlink_to(api)
    with pytest.raises(protocol.RunnerError):
        protocol.read_untrusted(exchange / "outbox" / "result-x", "result.json", 100)


@posix
def test_no_runner_means_unavailable_and_nothing_published(exchange):
    with pytest.raises(protocol.RunnerUnavailable):
        _run(exchange, start_timeout=0.5)
    assert sorted(os.listdir(exchange / "inbox")) == ["api.lock", "runner.lock"]
    assert protocol.runner_status(exchange, wait=0)[0] is False


@posix
def test_a_refusing_runner_gives_its_reason(exchange):
    worker.write_heartbeat(exchange / "outbox", False, "running as root")
    ok, reason = protocol.runner_status(exchange, wait=0)
    assert not ok and "running as root" in reason


@posix
def test_next_job_waits_until_the_previous_runner_process_has_ended(exchange):
    still_alive = protocol.try_lock(exchange / "inbox" / "runner.lock", create=True)
    try:
        with pytest.raises(protocol.RunnerUnavailable, match="has not ended"):
            _run(exchange, queue_timeout=0.5)
        assert list((exchange / "inbox").glob("job-*")) == []
    finally:
        os.close(still_alive)


@posix
def test_a_job_that_killed_its_runner_is_not_run_twice(exchange):
    job = exchange / "inbox" / "job-abc"
    job.mkdir()
    (exchange / "inbox" / "runner.lock").write_text("")
    (exchange / "outbox" / "claim-abc").write_text("")
    assert worker.serve_one(exchange, exchange / "work", lambda *_: pytest.fail("ran again")) is None
    meta = json.loads((exchange / "outbox" / "result-abc" / "result.json").read_text())
    assert meta["status"] == "error" and "terminated" in meta["reason"]


@posix
def test_the_worker_refuses_to_execute_outside_an_isolated_container(exchange, monkeypatch):
    problems = isolation.self_check("codeql", exchange, {"DATABASE_URL": "x", "PATH": "/bin"})
    text = "; ".join(problems)
    assert "PID 1" in text and "inbox is writable" in text and "DATABASE_URL" in text
    with pytest.raises(RuntimeError):
        monkeypatch.undo()
        isolation.kill_all_other_processes()


def _zip(files: dict) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        for name, text in files.items():
            zf.writestr(name, text)
    return buffer.getvalue()


def test_extraction_stays_inside_and_is_size_capped(tmp_path):
    data = _zip({"../../evil.txt": "x", "/abs.txt": "x", "ok/a.txt": "x" * 10})
    archive.safe_extract(io.BytesIO(data), tmp_path / "out")
    assert sorted(p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*.txt")) == [
        "out/abs.txt", "out/evil.txt", "out/ok/a.txt"]
    with pytest.raises(archive.ArchiveError):
        archive.safe_extract(io.BytesIO(data), tmp_path / "small", max_total_bytes=5)


def _sarif(uri: str) -> bytes:
    return json.dumps({"runs": [{"tool": {"driver": {"rules": []}}, "results": [{
        "ruleId": "r\u0000x", "message": {"text": "m" * 5000},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": 3}}}],
    }]}]}).encode()


@posix
def test_adapter_uses_the_runner_for_build_languages_and_sanitises_results(exchange, monkeypatch):
    uris = {"cpp": "file:///etc/passwd", "go": "../../app/.env", "java": "src/A.java"}
    monkeypatch.setattr(codeql_adapter, "codeql_available", lambda: {"available": False, "reason": "no CLI"})

    def handler(spec, context):
        if spec["language"] == "csharp":
            return {"status": "failed", "reason": "build-mode none: no network"}, {}
        return ({"status": "analysed", "build_mode": "none"},
                {"results.sarif": _sarif(uris[spec["language"]])})

    upload = exchange / "u.zip"
    upload.write_bytes(_zip({"a.c": "", "m.go": "", "src/A.java": "", "p.cs": "", "k.kt": ""}))
    with FakeRunner(exchange, handler):
        result = codeql_adapter.run_codeql_scan(upload, {"runner_dir": str(exchange), "timeout_seconds": 20})

    assert sorted(result["analysed"]) == ["cpp", "go", "java"]
    assert {f["language"]: f["file"] for f in result["findings"]} == {"cpp": "", "go": "", "java": "src/A.java"}
    assert all(len(f["description"]) == 2000 and "\x00" not in f["rule_id"] for f in result["findings"])
    assert "no network" in result["failed_languages"]["csharp"] and "kotlin" in result["skipped_languages"]
    note = SASTEngine._codeql_coverage_note(result)
    assert "did NOT analyse" in note and "csharp" in note and "kotlin" in note


def test_summary_says_when_codeql_did_not_run():
    result = asyncio.run(SASTEngine(config={"enable_codeql": True, "codeql": {}}).analyze_upload(
        _zip({"main.go": "package main\n"}), "u.zip"))
    meta = result["codeql"]
    assert "go" in meta.get("not_analysed", {}) or not meta["available"]
    assert "CodeQL did" in result["summary"]


@posix
def test_poc_runner_uses_the_isolated_runner_with_a_single_target_grant(exchange, tmp_path, monkeypatch):
    from siorf.exploitation.poc_runner import PoCRunner
    from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository
    from siorf.storage.database import Database
    from siorf.storage.exploitdb_repository import ExploitDBRepository

    monkeypatch.setenv("POC_EXECUTION_ENABLED", "true")
    monkeypatch.delenv("POC_SANDBOX_COMMAND", raising=False)
    monkeypatch.setenv("SIORF_SANDBOX_POC_DIR", str(exchange))
    granted = []

    def handler(spec, context):
        granted.append(spec["egress"])
        return {"status": "completed", "exit_code": 0, "duration_ms": 5}, {"stdout": b"ran", "stderr": b""}

    async def main():
        db = Database(db_path=":memory:")
        await db.connect()
        await ExploitDBRepository(db).upsert_entries([{
            "edb_id": "1", "title": "t", "cve_ids": [], "type": "webapps", "platform": "linux",
            "script_content": "print(1)", "script_language": "python"}])
        targets = AuthorizedTargetsRepository(db)
        await targets.add_target("authorized.example", "eng", "tester")
        runner = PoCRunner(db=db, authorized_targets_repo=targets, runs_dir=str(tmp_path))
        token = (await runner.preview("1")).confirm_token
        monkeypatch.setattr(asyncio, "create_subprocess_exec", lambda *a, **k: pytest.fail("ran in the API"))
        result = await runner.execute("1", "https://authorized.example:8443/x", "tester", token)
        await db.close()
        return result

    with FakeRunner(exchange, handler):
        result = asyncio.run(main())
    assert result.stdout == "ran" and result.exit_code == 0 and result.log_id
    assert granted == [{"host": "authorized.example", "ports": [8443]}]


def _job(inbox: Path, host: str, ports):
    job = inbox / "job-1"
    job.mkdir(parents=True)
    (job / "job.json").write_text(json.dumps({"egress": {"host": host, "ports": ports}}))


async def _ask(port: int, request: bytes) -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(request)
    await writer.drain()
    data = await asyncio.wait_for(reader.read(4096), 10)
    writer.close()
    return data


@pytest.mark.parametrize("request_line", [
    b"CONNECT other.example:443 HTTP/1.1", b"CONNECT target.example:22 HTTP/1.1",
    b"CONNECT target.example@other.example:443 HTTP/1.1", b"GET http://other.example/ HTTP/1.1",
    b"GET http://target.example:443@other.example/ HTTP/1.1", b"GET / HTTP/1.1",
    b"CONNECT 169.254.169.254:80 HTTP/1.1",
])
def test_egress_proxy_denies_everything_but_the_target(tmp_path, request_line):
    _job(tmp_path, "target.example", [443])

    async def main():
        server = await egress_proxy.serve(tmp_path, "127.0.0.1", 0)
        reply = await _ask(server.sockets[0].getsockname()[1], request_line + b"\r\nHost: target.example\r\n\r\n")
        server.close()
        return reply

    assert asyncio.run(main()).startswith(b"HTTP/1.1 403")


def test_egress_proxy_grants_nothing_without_a_job(tmp_path):
    with pytest.raises(egress_proxy.Refused):
        egress_proxy.current_grant(tmp_path)


def test_egress_proxy_forwards_to_the_target_and_rewrites_the_host(tmp_path, monkeypatch):
    received = []

    async def upstream(reader, writer):
        received.append(await reader.readuntil(b"\r\n\r\n"))
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
        writer.close()

    async def main():
        target = await asyncio.start_server(upstream, "127.0.0.1", 0)
        port = target.sockets[0].getsockname()[1]
        _job(tmp_path, "localhost", [port])
        monkeypatch.setattr(egress_proxy, "address_allowed", lambda *_: True)  # loopback stands in for the target
        server = await egress_proxy.serve(tmp_path, "127.0.0.1", 0)
        reply = await _ask(server.sockets[0].getsockname()[1],
                           f"GET http://localhost:{port}/a?b=1 HTTP/1.1\r\nHost: evil.example\r\n\r\n".encode())
        server.close()
        target.close()
        return reply

    assert b"200 OK" in asyncio.run(main())
    assert received[0].startswith(b"GET /a?b=1 HTTP/1.1\r\nHost: localhost:") and b"evil" not in received[0]


@pytest.mark.parametrize("address, allowed, expected", [
    ("93.184.216.34", "", True), ("127.0.0.1", "127.0.0.0/8", False), ("169.254.169.254", "0.0.0.0/0", False),
    ("::ffff:127.0.0.1", "", False), ("10.1.2.3", "", False), ("10.1.2.3", "10.1.0.0/16", True),
    ("0.0.0.0", "0.0.0.0/0", False), ("fd00::1", "", False),
])
def test_egress_address_policy(address, allowed, expected):
    assert egress_proxy.address_allowed(address, allowed) is expected


@pytest.mark.parametrize("name", ["docker-compose.yml", "docker-compose.prod.yml"])
def test_compose_keeps_the_runners_isolated(name):
    compose = yaml.safe_load((ROOT / name).read_text(encoding="utf-8"))
    services = compose["services"]
    for service_name in ("codeql-runner", "poc-runner", "poc-egress"):
        service = services[service_name]
        assert "env_file" not in service and "ports" not in service and "privileged" not in service
        assert service["read_only"] is True and service["cap_drop"] == ["ALL"] and "cap_add" not in service
        assert "no-new-privileges:true" in service["security_opt"] and service["user"] == "10001:10001"
        assert service["mem_limit"] and service["pids_limit"]
        inbox = [v for v in service["volumes"] if ":/exchange/inbox" in v]
        assert inbox and inbox[0].endswith(":ro")
        assert all(v.split(":")[0].startswith(("codeql_", "poc_")) for v in service["volumes"])
        assert not any(k for k in service.get("environment", {})
                       if any(s in k for s in ("PASSWORD", "SECRET", "TOKEN", "DATABASE", "REDIS", "KEY")))
    assert services["codeql-runner"]["network_mode"] == "none"
    assert services["poc-runner"]["networks"] == ["poc_internal"]
    assert compose["networks"]["poc_internal"]["internal"] is True
    assert [n for n, s in services.items() if "poc_internal" in (s.get("networks") or [])] == [
        "poc-runner", "poc-egress"]
