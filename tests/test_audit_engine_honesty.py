"""Regression tests: scan engines must not claim more than they proved."""

import asyncio
import hashlib
import io
import json
import tarfile
import time
import zipfile
from types import SimpleNamespace

import pytest
from aiohttp import web

from siorf.utils.http_client import HTTPResponse


def _resp(body="", status=200, headers=None):
    return HTTPResponse(status, headers or {}, body.encode(), "http://t/", 0.01)


# -- ML -----------------------------------------------------------------------

def _recognizer(tmp_path):
    from siorf.core.ml_pattern_recognizer import MLPatternRecognizer

    return MLPatternRecognizer({"model_path": str(tmp_path / "none.pkl")})


def test_untrained_ml_flags_nothing_and_adds_no_triage_score(tmp_path):
    from siorf.detection.triage import Triage

    recognizer = _recognizer(tmp_path)
    assert recognizer.analyze_response({"body": "x"})[:2] == (False, 0.0)
    assert recognizer.detect_zero_day({"body": "x"})[0] is False
    triage = Triage({"enabled": True})
    triage.ml_enabled, triage._ml_recognizer = True, recognizer
    finding = {"confidence": 0.3, "severity": "low", "test_results": {"body": "boom", "status_code": 500}}
    with_ml = triage.score(finding)
    triage.ml_enabled = False
    assert with_ml == triage.score(finding)
    assert "ml" not in with_ml["source"]


def test_content_type_feature_is_stable(tmp_path):
    vector = _recognizer(tmp_path)._features_to_vector({"content_type": "text/html"})
    expected = int.from_bytes(hashlib.sha256(b"text/html").digest()[:4], "big") % 1000 / 1000.0
    assert vector[-1] == expected


def test_positive_only_samples_never_train_a_model(tmp_path):
    from siorf.core.ml_training import MLTrainingPipeline

    pipeline = MLTrainingPipeline({
        "training_data_dir": str(tmp_path / "d"), "models_dir": str(tmp_path / "m"),
        "model_path": str(tmp_path / "active.pkl"), "min_training_samples": 5,
    })
    positives = [{"label": "vulnerable", "response": {"body": str(i)}} for i in range(50)]
    assert pipeline.train_model(positives) == (False, None)
    assert not (tmp_path / "active.pkl").exists()


def test_untrained_exploit_intel_evaluation_reports_no_metrics(tmp_path, monkeypatch):
    from siorf.api.services import exploit_intel_service as module

    async def nothing(*args, **kwargs):
        return None

    async def rows(*args, **kwargs):
        return []

    service = module.ExploitIntelService.__new__(module.ExploitIntelService)
    service.db = SimpleNamespace(execute=nothing)
    service._ensure_tables = nothing
    service._fetch_exploitdb_rows_for_ml = rows
    monkeypatch.setattr(module, "MLPatternRecognizer", lambda config=None: _recognizer(tmp_path))
    report = asyncio.run(service.test_ai_brain_with_exploitdb())
    assert report["status"] == "not_evaluated" and report["metrics"] == {}


# -- PoC verification ---------------------------------------------------------

@pytest.mark.parametrize("kind,payload,attack,baseline,verified", [
    ("xss", "<script>1</script>", "<script>1</script>", "ok", False),
    ("idor", "2", "user 2", "user 1", False),
    ("other", "abc", "abc", "x", False),
    ("command", ";id", "sh: command not found", "ok", False),
    ("command", ";id", "uid=0(root) gid=0(root)", "uid=0(root) gid=0(root)", False),
    ("command", ";id", "uid=0(root) gid=0(root)", "ok", True),
    ("sqli", "'", "we run postgresql, error", "ok", False),
    ("sqli", "'", "You have an error in your SQL syntax", "You have an error in your SQL syntax", False),
    ("sqli", "'", "You have an error in your SQL syntax", "ok", True),
])
def test_poc_verified_needs_proof_beyond_baseline(kind, payload, attack, baseline, verified):
    from siorf.exploitation.exploit_verifier import ExploitVerifier

    verifier = ExploitVerifier({})

    async def execute(endpoint, method, parameter, value, session_id, is_baseline=False):
        return _resp(baseline if is_baseline else attack)

    verifier._execute_request = execute
    ok, evidence = asyncio.run(verifier.verify_finding_with_evidence(
        {"endpoint": "http://t/", "method": "POST", "parameter": "q", "payload": payload, "vulnerability": kind}
    ))
    assert ok is verified
    assert evidence["confidence_tier"] == ("baseline_differential" if verified else "unconfirmed")


# -- IDOR fuzzing -------------------------------------------------------------

@pytest.mark.parametrize("status,body,expected", [
    (404, "email " + "x" * 500, "inconclusive"),
    (200, "user not found, check the email", "inconclusive"),
    (200, "same", "inconclusive"),
    (200, "email: someone-else@example.test", "idor_candidate"),
])
def test_idor_is_never_confirmed(status, body, expected):
    from siorf.api_fuzzer.fuzz_engine import _idor_numeric_walk, _summarize_response

    async def get(url, headers=None):
        return _resp(body, status)

    result = asyncio.run(_idor_numeric_walk(
        SimpleNamespace(get=get), "http://t/u?id=5", _summarize_response(_resp("same"))
    ))
    assert result["assessment"] == expected
    assert "confirmed candidate" not in result["narrative"]


# -- SCA / container ----------------------------------------------------------

def test_osv_pagination_and_failures(monkeypatch):
    from siorf.sca.models import ParsedDependency
    from siorf.sca.osv_client import OSVClient

    client = OSVClient()
    pages = [
        {"results": [{"vulns": [{"id": "A"}], "next_page_token": "t"}]},
        {"results": [{"vulns": [{"id": "B"}]}]},
    ]

    async def post(url, json=None):
        return _resp(__import__("json").dumps(pages.pop(0)))

    async def get(url):
        raise ConnectionError("down")

    monkeypatch.setattr(client._http, "post", post)
    monkeypatch.setattr(client._http, "get", get)
    dep = ParsedDependency(name="p", version="1", ecosystem="PyPI", manifest_file="r", direct=True)

    async def run():
        return await client.query_batch([dep]), await client.get_vuln_details_bulk(["A"])

    (matches, failed), details = asyncio.run(run())
    assert matches == {0: ["A", "B"]} and failed == 0 and details == {}


def _patch_osv(monkeypatch, matches, failed):
    from siorf.sca.osv_client import OSVClient

    async def batch(self, deps):
        return matches, failed

    async def details(self, ids):
        return {}

    monkeypatch.setattr(OSVClient, "query_batch", batch)
    monkeypatch.setattr(OSVClient, "get_vuln_details_bulk", details)


def test_sca_keeps_findings_without_details(monkeypatch):
    from siorf.sca.engine import SCAEngine

    _patch_osv(monkeypatch, {0: ["GHSA-x"]}, 0)
    result = asyncio.run(SCAEngine().scan_manifests({"requirements.txt": b"flask==0.1\n"}))
    assert [(f["vulnerability_id"], f["severity"]) for f in result["findings"]] == [("GHSA-x", "unknown")]
    assert result["incomplete"] and result["risk_score"] is None


def test_sca_query_failure_is_not_clean(monkeypatch):
    from siorf.sca.engine import SCAEngine

    _patch_osv(monkeypatch, {}, 1)
    result = asyncio.run(SCAEngine().scan_manifests({"requirements.txt": b"flask==0.1\n"}))
    assert result["risk_score"] is None and result["risk_band"] == "incomplete"
    assert "no known vulnerabilities" not in result["summary"]


def _tar(files):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return out.getvalue()


def _image():
    layer = _tar({
        "etc/os-release": b'ID=ubuntu\nVERSION_ID="22.04"\n',
        "var/lib/dpkg/status": b"Package: libc6\nStatus: install ok installed\nSource: glibc\nVersion: 2.35\n",
    })
    return _tar({"manifest.json": json.dumps([{"Layers": ["l.tar"]}]).encode(), "l.tar": layer})


def test_ubuntu_is_not_queried_as_debian():
    from siorf.container.image_parser import parse_image_tar

    package = parse_image_tar(_image())[0][0]
    assert (package.ecosystem, package.name, package.source_name) == ("Ubuntu:22.04:LTS", "libc6", "glibc")


def test_container_keeps_findings_without_details(monkeypatch):
    from siorf.container.engine import ContainerScanEngine

    _patch_osv(monkeypatch, {0: ["USN-1"]}, 0)
    result = asyncio.run(ContainerScanEngine().scan_image(_image()))
    assert result["image_findings"][0]["severity"] == "unknown"
    assert result["incomplete"] and result["risk_score"] is None


# -- SAST / recon / purple team -----------------------------------------------

def test_rules_available_only_for_languages_with_rules():
    from siorf.sast.engine import SASTEngine

    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        archive.writestr("a.py", "x = 1\n")
        archive.writestr("a.kt", "val x = 1\n")
        archive.writestr("a.md", "# x\n")
    result = asyncio.run(SASTEngine().analyze_upload(out.getvalue(), "a.zip"))
    coverage = {c["language"]: c["rules_available"] for c in result["language_coverage"]}
    assert coverage.pop("Python") is True
    assert coverage and not any(coverage.values()), coverage


def test_dir_bruteforce_ignores_soft_404():
    from siorf.recon.dir_bruteforce import DirectoryBruteforcer

    async def handle(request):
        if request.path == "/admin":
            return web.Response(text="<form>admin console password</form>" * 20)
        return web.Response(text=f"<h1>Sorry, {request.path} was not found</h1> id {time.time_ns()}")

    async def main():
        app = web.Application()
        app.router.add_route("*", "/{tail:.*}", handle)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.2", 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]
        try:
            return await DirectoryBruteforcer().discover(f"http://127.0.0.2:{port}")
        finally:
            await runner.cleanup()

    assert [r.url.rsplit("/", 1)[-1] for r in asyncio.run(main())] == ["admin"]


def test_poc_exit_code_is_not_called_exploitation():
    from siorf.purple_team.phase_executors import _execute_exploit_poc

    async def execute(**kwargs):
        return SimpleNamespace(exit_code=0, timed_out=False, stdout="", stderr="", log_id="l")

    result = asyncio.run(_execute_exploit_poc("t", {}, {
        "edb_id": "1", "confirm_token": "c", "poc_runner": SimpleNamespace(execute=execute),
    }))
    assert "NOT verified" in result.summary and "succeeded" not in result.summary
    assert result.engine_output["exploitation_verified"] is False


# -- restart / queue / concurrency --------------------------------------------

@pytest.fixture
def sqlite_env(tmp_path, monkeypatch):
    monkeypatch.setenv("DATABASE_TYPE", "sqlite")
    monkeypatch.setenv("DATABASE_PATH", str(tmp_path / "t.db"))
    monkeypatch.delenv("DATABASE_URL", raising=False)
    return {"storage": {"database_path": str(tmp_path / "t.db")}}


def _row(job_id, state, age):
    now = time.time() - age
    return {"job_id": job_id, "target": "https://x.test", "state": state, "config": {},
            "progress": {}, "stats": {}, "findings": [], "created_at": now, "updated_at": now}


def test_restart_fails_dead_jobs_only_and_never_completes_them(sqlite_env):
    from siorf.controller.orchestrator import Orchestrator

    async def main():
        first = Orchestrator(sqlite_env)
        await first.storage.connect()
        for row in (_row("dead_run", "running", 3600), _row("dead_pending", "pending", 3600),
                    _row("live", "running", 1), _row("held", "paused", 3600)):
            await first.storage.upsert_job(row)
        second = Orchestrator(sqlite_env)
        await second._ensure_storage()
        await asyncio.sleep(1.5)
        states = {r["job_id"]: r["state"] for r in await second.storage.list_jobs()}
        events = await second.storage.list_events("dead_run")
        job = await second.create_scan_job("https://y.test")
        await asyncio.sleep(1.5)
        new_events = await second.storage.list_events(job.job_id)
        second._recovery_task.cancel()
        await second.job_queue.shutdown()
        await second.storage.close()
        await first.storage.close()
        return states, events, new_events

    states, events, new_events = asyncio.run(main())
    assert states == {"dead_run": "failed", "dead_pending": "failed", "live": "running", "held": "paused"}
    assert any("Interrupted" in e["message"] for e in events)
    assert not {"processing", "completed"} & {e["level"] for e in events + new_events}


def test_env_concurrency_cap_applies_and_is_never_bypassed(sqlite_env, monkeypatch):
    from siorf.controller.orchestrator import Orchestrator

    async def main():
        orch = Orchestrator({**sqlite_env, "controller": {"max_concurrent": "1"}})
        assert orch._max_concurrent_scans() == 1
        orch.resource_manager.can_execute = lambda priority=0.5: (True, "ok")
        orch.resource_manager.get_recommended_delay = lambda: 0.01
        release = asyncio.Event()
        started = []

        async def execute(job):
            started.append(job.job_id)
            await release.wait()

        orch._execute_scan = execute
        first = await orch.create_scan_job("https://a.test")
        await orch.start_scan(first.job_id)
        await asyncio.sleep(0.01)
        second = await orch.create_scan_job("https://b.test")
        await asyncio.wait_for(orch.start_scan(second.job_id), 5)  # returns while queued
        orch.resource_manager.get_recommended_delay = lambda: 1000.0
        real_sleep = asyncio.sleep
        monkeypatch.setattr(asyncio, "sleep", lambda _s: real_sleep(0))
        for _ in range(50):
            await real_sleep(0)
        queued_only = list(started)
        orch.resource_manager.get_recommended_delay = lambda: 0.01
        release.set()
        for _ in range(200):
            await real_sleep(0.01)
            if len(started) == 2:
                break
        monkeypatch.setattr(asyncio, "sleep", real_sleep)
        orch._heartbeat_task.cancel()
        await orch.storage.close()
        return queued_only, started, [first.job_id, second.job_id]

    queued_only, started, ids = asyncio.run(main())
    assert queued_only == ids[:1] and started == ids


def test_stale_sast_scan_is_persisted_as_failed(sqlite_env):
    from siorf.api.routers import sast
    from siorf.api.services.sast_service import SASTService
    from siorf.storage.database_factory import create_database

    async def main():
        db = create_database()
        await db.connect()
        await db.execute(
            "CREATE TABLE IF NOT EXISTS sast_scans (scan_id TEXT PRIMARY KEY, file_path TEXT, file_hash TEXT, "
            "status TEXT, results TEXT, progress TEXT, statistics TEXT, created_at REAL, updated_at REAL, "
            "tenant_workspace_id TEXT)", ()
        )
        service = SASTService(db)
        for scan_id, age in (("old", 3600), ("new", 1)):
            await service.save_scan(scan_id, "f", "h", {}, status="running")
            await db.execute("UPDATE sast_scans SET updated_at = ? WHERE scan_id = ?", (time.time() - age, scan_id))
        sast._last_recovery = 0.0
        await sast.recover_stale_scans(service)
        rows = await db.fetchall("SELECT scan_id, status FROM sast_scans", ())
        await db.close()
        return {r["scan_id"]: r["status"] for r in rows}

    assert asyncio.run(main()) == {"old": "failed", "new": "running"}
