"""OOB canaries and observations belong to a user or workspace, live in one
configured file, and that file cannot be grown without limit."""

import asyncio
import json
import urllib.request
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from fastapi import FastAPI

from siorf.api.auth.dependencies import get_current_user_dependency
from siorf.api.auth.rbac import get_permissions_for_role
from siorf.api.dependencies import get_database
from siorf.api.routers import attack_intelligence
from siorf.attack_engine.oob_collaborator import AirgappedCollaborator
from siorf.attack_engine.oob_listener import OOBHTTPListener
from siorf.config import get_config
from siorf.storage.database import Database
from siorf.utils.http_client import HTTPResponse


@pytest.fixture(autouse=True)
def storage(tmp_path, monkeypatch):
    path = tmp_path / "storage" / "oob_collaborator.jsonl"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setitem(get_config().config["oob"], "storage_path", str(path))
    return path


def user(user_id, role="operator"):
    return {"user_id": user_id, "role": role,
            "permissions": [p.value for p in get_permissions_for_role(role)]}


ALICE, BOB, MEMBER = user("alice"), user("bob"), user("carol")
ADMIN, AUDITOR = user("root", "admin"), user("dana", "auditor")


def api(tmp_path, scenario):
    """Run `scenario(call)` against the router over a real SQLite database."""

    async def body():
        db = Database(str(tmp_path / "api.db"))
        await db.connect()
        try:
            for job_id, config, workspace in (
                ("job-alice", {"_owner_user_id": "alice"}, None),
                ("job-team", {"_owner_user_id": "alice"}, "ws-1"),
                ("job-legacy", {}, None),
            ):
                await db.execute(
                    "INSERT INTO scan_jobs (job_id, config, workspace_id) VALUES (?, ?, ?)",
                    (job_id, json.dumps(config), workspace))
            await db.execute(
                "INSERT INTO workspace_members (workspace_id, user_id, role, joined_at) "
                "VALUES ('ws-1', 'carol', 'member', 0)")
            app = FastAPI()
            app.include_router(attack_intelligence.router)
            current = {}
            app.dependency_overrides[get_current_user_dependency] = lambda: current["user"]
            app.dependency_overrides[get_database] = lambda: db
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                async def call(who, token=None, import_scan=None, text="", workspace=None):
                    current["user"] = who
                    headers = {"X-Workspace-Id": workspace} if workspace else {}
                    base = "/api/v1/attack-intelligence/oob"
                    if import_scan:
                        return await client.post(
                            f"{base}/import-log", headers=headers,
                            json={"scan_id": import_scan, "log_text": text})
                    return await client.get(f"{base}/{token}/observations", headers=headers)

                await scenario(call)
        finally:
            await db.close()

    asyncio.run(body())


def observed(scan_id):
    collaborator = AirgappedCollaborator()
    token = collaborator.create_canary(scan_id, "ssrf", "https://target.test/")["token"]
    collaborator.record_observation(token, source="test", raw_event={"secret": "callback"})
    return token


# ---------------------------------------------------------------- isolation

def test_another_user_cannot_read_a_scans_observations(tmp_path):
    token = observed("job-alice")

    async def scenario(call):
        assert (await call(ALICE, token)).json()["count"] == 1
        assert (await call(ADMIN, token)).json()["count"] == 1
        for outsider in (BOB, AUDITOR):
            assert (await call(outsider, token)).json() == {"token": token, "observations": [], "count": 0}

    api(tmp_path, scenario)


def test_another_user_cannot_import_observations_into_a_scan(tmp_path):
    token = AirgappedCollaborator().create_canary("job-alice", "ssrf", "https://target.test/")["token"]

    async def scenario(call):
        refused = (await call(BOB, import_scan="job-alice", text=token)).json()
        assert refused["tokens_seen"] == 0 and refused["observations"] == []
        assert AirgappedCollaborator().observations_for(token) == []
        assert (await call(ALICE, import_scan="job-alice", text=token)).json()["tokens_seen"] == 1

    api(tmp_path, scenario)


def test_workspace_observations_need_membership(tmp_path):
    token = observed("job-team")

    async def scenario(call):
        assert (await call(MEMBER, token)).json()["count"] == 1
        assert (await call(MEMBER, token, workspace="ws-1")).json()["count"] == 1
        assert (await call(BOB, token)).json()["count"] == 0
        assert (await call(BOB, token, workspace="ws-1")).status_code == 403
        assert (await call(BOB, import_scan="job-team", text=token, workspace="ws-1")).status_code == 403
        # Having started the scan does not outlast workspace membership.
        assert (await call(ALICE, token)).json()["count"] == 0
        assert (await call(ADMIN, token, workspace="ws-other")).json()["count"] == 0

    api(tmp_path, scenario)


def test_legacy_and_unowned_events_are_admin_only(tmp_path, storage):
    storage.parent.mkdir(parents=True, exist_ok=True)
    legacy = "siorf-ssrf-0000000000000001"
    storage.write_text(
        # No ownership keys, even though the scan id names a job Alice owns.
        json.dumps({"type": "canary", "token": legacy, "scan_id": "job-alice"}) + "\n"
        + json.dumps({"type": "observation", "token": legacy, "source": "old", "raw_event": {}}) + "\n",
        encoding="utf-8")
    ownerless = observed("job-legacy")
    orphan = "siorf-ssrf-0000000000000002"
    AirgappedCollaborator().record_observation(orphan, source="test")

    async def scenario(call):
        for token in (legacy, ownerless, orphan):
            assert (await call(ALICE, token)).json()["count"] == 0
            assert (await call(ADMIN, token)).json()["count"] == 1
        assert (await call(ALICE, import_scan="job-alice", text=legacy)).json()["tokens_seen"] == 0
        assert (await call(ADMIN, import_scan="job-alice", text=legacy)).json()["tokens_seen"] == 1

    api(tmp_path, scenario)


def test_bound_owner_is_recorded_inherited_and_enforced(tmp_path):
    from siorf.attack_engine.oob_collaborator import oob_owner

    async def mint_in_task():
        with oob_owner("bob"):
            task = asyncio.create_task(asyncio.to_thread(observed, "module-run"))
        return await task

    token = asyncio.run(mint_in_task())
    [event] = AirgappedCollaborator().observations_for(token)
    assert (event["owner_user_id"], event["workspace_id"], event["scan_id"]) == ("bob", None, "module-run")
    assert AirgappedCollaborator().canary_for(token)["owner_user_id"] == "bob"

    async def scenario(call):
        assert (await call(BOB, token)).json()["count"] == 1
        assert (await call(ALICE, token)).json()["count"] == 0

    api(tmp_path, scenario)


def test_the_first_issuer_keeps_ownership_of_a_registered_token():
    from siorf.attack_engine.oob_collaborator import oob_owner

    collaborator = AirgappedCollaborator()
    with oob_owner("alice"):
        collaborator.register_canary("siorf-ssrf-fixed", "a", "ssrf", "u")
    with oob_owner("bob"):
        assert collaborator.register_canary("siorf-ssrf-fixed", "b", "ssrf", "u")["owner_user_id"] == "alice"


def test_module_runs_without_a_scan_id_do_not_share_one(monkeypatch, storage):
    from siorf.scanner_modules.p1_handlers import run_ssrf_deep
    from siorf.scanner_modules.p4_handlers import run_command_injection_deep, run_xxe_injection

    client = AsyncMock()
    response = HTTPResponse(status_code=404, headers={}, body=b"", url="http://t.test/", elapsed_time=0.0)
    client.get.return_value = client.post.return_value = response
    client.put.return_value = response
    monkeypatch.setattr("siorf.utils.http_client.HTTPClient", MagicMock(return_value=client))
    base = MagicMock(validate_scope=AsyncMock(return_value=(True, "")), cleanup=AsyncMock())
    monkeypatch.setattr("siorf.core.attack_engine_base.AttackEngineBase", MagicMock(return_value=base))
    monkeypatch.delenv("SIORF_INTERACTSH_SERVER_URL", raising=False)

    async def body():
        results = []
        for _ in range(2):
            results.append(await run_ssrf_deep("http://t.test/?url=http://a.test", {}))
            results.append(await run_xxe_injection("http://t.test/", {}))
            results.append(await run_command_injection_deep("http://t.test/", {"test_blind_timing": False}))
        return results

    results = asyncio.run(body())
    events = [json.loads(line) for line in storage.read_text(encoding="utf-8").splitlines()]
    scan_ids = {event["scan_id"] for event in events if event["type"] == "canary"}
    assert len(scan_ids) == 6 and "unknown" not in scan_ids
    assert {r["execution_summary"]["oob_scan_id"] for r in results} == scan_ids


# ---------------------------------------------------------------- one path

def test_every_consumer_resolves_the_configured_path(tmp_path, monkeypatch):
    from siorf.attack_engine.authenticated_orchestrator import AuthenticatedAttackOrchestrator

    custom = tmp_path / "elsewhere" / "oob.jsonl"
    monkeypatch.setitem(get_config().config["oob"], "storage_path", str(custom))
    assert AirgappedCollaborator().storage_path == custom
    assert AuthenticatedAttackOrchestrator(config={"oob_storage_path": None}).collaborator.storage_path == custom
    listener_side = AirgappedCollaborator(get_config().config["oob"]["storage_path"])
    token = listener_side.create_canary("s", "ssrf", "u")["token"]
    listener_side.record_callback(token, source="live_http_listener")
    assert len(AirgappedCollaborator().observations_for(token)) == 1


def test_scan_config_cannot_choose_the_storage_file(monkeypatch):
    from siorf.controller.orchestrator import Orchestrator

    seen = {}

    class Tester:
        def __init__(self, config, db=None):
            seen.update(config)

        async def run(self, **_):
            return {"findings": [], "stats": {}}

        async def close(self):
            pass

    monkeypatch.setattr("siorf.attack_engine.ExploitDBGuidedTester", Tester)
    monkeypatch.setattr(
        "siorf.storage.authorized_targets_repository.AuthorizedTargetsRepository.is_authorized",
        AsyncMock(return_value=(True, {})))
    orchestrator = SimpleNamespace(
        config={}, storage=None, logger=MagicMock(), _record_event=AsyncMock())
    job = SimpleNamespace(job_id="j", target="t.test", stats={}, config={
        "oob_storage_path": "/tmp/chosen-by-user",
        "exploitdb_guided_testing": {"oob_storage_path": "/tmp/also-chosen-by-user"},
    })
    asyncio.run(Orchestrator._run_exploitdb_guided_testing(orchestrator, job, [{"id": "f"}]))
    assert seen["oob_storage_path"] is None


# ---------------------------------------------------------------- bounded file

def test_live_listener_ignores_unknown_tokens_and_limits_repeats(storage):
    collaborator = AirgappedCollaborator()
    token = collaborator.create_canary("s", "ssrf", "u")["token"]
    listener = OOBHTTPListener(collaborator, "127.0.0.1", 0)
    assert listener.start()
    try:
        port = listener._server.server_address[1]
        before = storage.stat().st_size

        def hit(value):
            urllib.request.urlopen(f"http://127.0.0.1:{port}/__siorf_oob/{value}", timeout=5).read()

        for index in range(10):
            hit(f"made-up-{index}")
        assert storage.stat().st_size == before
        for _ in range(30):
            hit(token)
        assert len(collaborator.observations_for(token)) == 20
    finally:
        listener.stop()


def test_storage_file_stays_under_its_limit_and_keeps_recent_records(storage):
    collaborator = AirgappedCollaborator(max_bytes=20_000)
    tokens = [collaborator.create_canary("s", "ssrf", "u")["token"] for _ in range(200)]
    assert storage.stat().st_size <= 20_000
    assert collaborator.canary_for(tokens[-1]) and not collaborator.canary_for(tokens[0])
    assert collaborator.record_callback(tokens[-1], source="x") is not None


def test_a_large_callback_is_stored_truncated(storage):
    collaborator = AirgappedCollaborator()
    token = collaborator.create_canary("s", "ssrf", "u")["token"]
    collaborator.record_callback(token, source="x", raw_event={"headers": {"x": "A" * 1_000_000}})
    assert storage.stat().st_size < 12_000
    assert collaborator.observations_for(token)[0]["raw_event"]["truncated"] is True


def test_callbacks_see_canaries_written_by_another_process(storage):
    collaborator = AirgappedCollaborator()
    assert collaborator.record_callback("siorf-ssrf-external", source="x") is None
    with storage.open("a", encoding="utf-8") as handle:  # as another worker would
        handle.write(json.dumps({"type": "canary", "token": "siorf-ssrf-external",
                                 "scan_id": "s", "owner_user_id": "alice", "workspace_id": None}) + "\n")
    assert collaborator.record_callback("siorf-ssrf-external", source="x")["owner_user_id"] == "alice"
