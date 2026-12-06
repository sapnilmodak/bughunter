"""Regressions: stopping / marking a validation needs the campaign role; the sandbox runner stays off the event loop and removes a hung container."""
import asyncio
import subprocess
import threading

import pytest

from siorf.campaigns.governance import Actor
from siorf.intelligence.errors import IntelligenceError
from siorf.purpleops.execution import engine as eng
from tests.purpleops.test_execution import EXEC_ACTOR, ext_definition, platform, pubkey_value, world  # noqa: F401  (fixtures)
from tests.campaigns.conftest import APPR1, LEAD, OP
from tests.validation.conftest import config_module, publish

pytestmark = pytest.mark.asyncio

STRANGER = Actor("stranger", False, frozenset({"purple:write"}))


async def test_stop_and_response_marks_need_the_campaign_role(world, clock):
    p, cid = world.p, world.cid
    await publish(p.validation4c, pubkey_value(), config_module("mfa-roles"))
    draft = await p.validations.create_scenario("w1", LEAD, "mfa-roles", "MFA", "identity_policy", "o", ext_definition("mfa-roles"))
    scenario = await p.validations.decide_scenario("w1", APPR1, draft["scenario_id"], "approve")
    v = await p.validations.create("w1", OP, cid, scenario["scenario_id"], "app1.example.com", [], asset_id="h1")
    for call in (p.finish_early("w1", STRANGER, v["validation_id"], "CANCELLED", "not mine"),
                 p.validations.add_mark("w1", STRANGER, v["validation_id"], "acknowledged", clock(), "T-1")):
        with pytest.raises(IntelligenceError) as exc:
            await call
        assert exc.value.status_code == 403
    assert (await p.validations.get("w1", v["validation_id"]))["execution_status"] == "NOT_STARTED"
    assert (await p.finish_early("w1", OP, v["validation_id"], "CANCELLED", "mine"))["execution_status"] == "CANCELLED"


async def test_a_concurrent_start_does_not_execute_the_module_twice(world):
    p, cid = world.p, world.cid
    await publish(p.validation4c, pubkey_value(), config_module("mfa-twice"))
    draft = await p.validations.create_scenario("w1", LEAD, "mfa-twice", "MFA", "identity_policy", "o", ext_definition("mfa-twice"))
    scenario = await p.validations.decide_scenario("w1", APPR1, draft["scenario_id"], "approve")
    v = await p.validations.create("w1", OP, cid, scenario["scenario_id"], "app1.example.com", [], asset_id="h1")
    out = await asyncio.gather(*(p.validations.start("w1", EXEC_ACTOR, v["validation_id"]) for _ in range(2)), return_exceptions=True)
    assert sorted(getattr(x, "status_code", 200) for x in out) == [200, 409], out
    assert (await p.db.fetchone("SELECT COUNT(*) AS n FROM px_executions WHERE workspace_id=? AND validation_id=?", ("w1", v["validation_id"])))["n"] == 1


async def test_a_hung_container_is_removed_and_the_event_loop_keeps_running(tmp_path, monkeypatch):
    monkeypatch.setattr(eng, "sandbox_status", lambda cfg=None: {"available": True})
    calls, release = [], threading.Event()

    def fake_run(cmd, **kw):
        calls.append(cmd)
        if cmd[1] == "run":
            assert release.wait(10), "the event loop was blocked while the container ran"
            raise subprocess.TimeoutExpired(cmd, kw["timeout"])
        return subprocess.CompletedProcess(cmd, 0, "", "")

    engine = eng.ExecutionEngine({"docker": "docker", "work_root": str(tmp_path)}, run=fake_run)
    task = asyncio.ensure_future(engine.run(adapter_id="http-security-headers-check", config={"required": ["x-frame-options"]}, input_data={"url": "https://h.invalid/"},
                                            allowed_targets=[("h.invalid", 443)], timeout_seconds=5))
    await asyncio.sleep(0.05)
    release.set()                                     # only reachable because the loop is free
    res = await task
    assert res.status == "timeout" and "could not be removed" not in res.error
    run_cmd, rm_cmd = calls
    name = run_cmd[run_cmd.index("--name") + 1]
    assert rm_cmd == ["docker", "rm", "-f", name]
    assert not list(tmp_path.iterdir()), "the job directory is cleaned up"
