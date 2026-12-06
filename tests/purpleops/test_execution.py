"""Phase 6 / 4D: the execution engine (siorf.purpleops.execution.engine) and its wiring into Purple Team validations
(siorf.purpleops.validation.service.ValidationRunService) for a scenario that links an approved Phase 4C module (`module_ref`).

Two of the four reviewed platform adapters touch no network at all (software-version-check, asset-configuration-check): those tests below run the REAL in-process
path with no Docker involved and assert on real, non-mocked output read from the database. The other two (tls-configuration-check, http-security-headers-check) are
the ones that actually get containerised; the Docker-backed test is skipped when a working Docker daemon/image is not available in this environment (see
`ExecutionEngine.status()`)."""
import os
import subprocess
import sys

import pytest
import pytest_asyncio

from siorf.campaigns.governance import Actor
from siorf.intelligence.errors import IntelligenceError
from siorf.purpleops.execution.engine import ExecutionEngine
from siorf.purpleops.platform import PurplePlatform
from siorf.validation import manifest as mf
from tests.campaigns.conftest import ADMIN, APPR1, LEAD, OP, make_active  # noqa: F401
from tests.validation.conftest import asset, config_module, publish  # noqa: F401

pytestmark = pytest.mark.asyncio

EXEC_ACTOR = Actor("exec-op", False, frozenset({"validation:manage", "purple:write"}))


def ext_definition(module_id=None, module_version=None, **kw):
    d = {"method": {"kind": "external_module", "instructions": "Run the linked Phase 4C module and observe its output."}, "non_destructive": True, "timeout_s": 600,
         "expected": {"events": [{"id": "e1", "category": "application", "match": {"host": "exec-check-host"}}]}}
    if module_id:
        d["module_ref"] = {"module_id": module_id, **({"module_version": module_version} if module_version else {})}
    d.update(kw)
    return d


@pytest_asyncio.fixture
async def platform(db, svc, clock):
    p = PurplePlatform(db, campaigns=svc, clock=clock)
    await p.ensure_schema()
    return p


@pytest_asyncio.fixture
async def world(svc, clock, platform):
    camp = await make_active(svc, clock, "w1")
    cid = camp["campaign_id"]
    # "exec-op" is a test-only actor invented for this file (not one of conftest's seeded users), so it must be a
    # workspace member before a campaign-level add_member call for it can succeed (add_member checks workspace_members,
    # falling back to a global admin role in `users` - neither exists for this id until we insert it here).
    await svc.db.execute("INSERT INTO workspace_members (workspace_id,user_id,role,joined_at) VALUES (?,?,?,?)", ("w1", "exec-op", "analyst", 1.0))
    await svc.add_member("w1", LEAD, cid, "exec-op", "operator")
    await asset(svc.db, "h1", "app1.example.com", {"config": {"mfa_enforced": False}})
    await platform.validation4c.add_publisher("w1", ADMIN, "Acme Security", mf.public_pem(pubkey_value()))
    w = type("W", (), {})()
    w.cid, w.p = cid, platform
    return w


_PUBKEY = None


def pubkey_value():
    """A single Ed25519 key for the whole module, generated once (key generation is slow and these tests only need one trusted publisher)."""
    global _PUBKEY
    if _PUBKEY is None:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        _PUBKEY = Ed25519PrivateKey.generate()
    return _PUBKEY


async def test_linked_module_executes_in_process_and_persists_a_real_execution_row(world):
    """asset-configuration-check is offline (no network): the engine runs it in-process, for real, against the asset just created above - no mock anywhere."""
    p, cid = world.p, world.cid
    v4c = p.validation4c
    await publish(v4c, pubkey_value(), config_module("mfa-config"))

    draft = await p.validations.create_scenario("w1", LEAD, "mfa-check", "MFA is enforced", "identity_policy", "the test asset must enforce MFA", ext_definition("mfa-config"))
    scenario = await p.validations.decide_scenario("w1", APPR1, draft["scenario_id"], "approve")

    v = await p.validations.create("w1", OP, cid, scenario["scenario_id"], "app1.example.com", [], asset_id="h1")
    assert v["execution_id"] is None and v["module_result_id"] is None, "nothing has executed yet at creation time"

    started = await p.validations.start("w1", EXEC_ACTOR, v["validation_id"])
    assert started["execution_status"] == "RUNNING" and started["execution_id"], "the linked module ran and the validation proceeded to its telemetry window"

    row = await p.db.fetchone("SELECT * FROM px_executions WHERE workspace_id=? AND execution_id=?", ("w1", started["execution_id"]))
    assert row and row["validation_id"] == v["validation_id"] and row["module_id"] == "mfa-config" and row["isolation"] == "in_process" and row["status"] == "completed" and row["exit_ok"] == 1
    result = p.jl(row["result"], {})
    assert result["status"] == "VALIDATED" and "mfa_enforced" in result["summary"], result  # the asset's real recorded config (mfa_enforced: false) violates the module's condition


async def test_linked_module_execution_needs_validation_manage_permission(world):
    p, cid = world.p, world.cid
    await publish(p.validation4c, pubkey_value(), config_module("mfa-config-2"))
    draft = await p.validations.create_scenario("w1", LEAD, "mfa-check-2", "MFA is enforced", "identity_policy", "o", ext_definition("mfa-config-2"))
    scenario = await p.validations.decide_scenario("w1", APPR1, draft["scenario_id"], "approve")
    v = await p.validations.create("w1", OP, cid, scenario["scenario_id"], "app1.example.com", [], asset_id="h1")

    with pytest.raises(IntelligenceError) as exc:
        await p.validations.start("w1", OP, v["validation_id"])          # OP has no validation:manage: a synthetic/recorded validation does not need it, a real execution does
    assert exc.value.status_code == 403
    assert not await p.db.fetchone("SELECT 1 AS x FROM px_executions WHERE workspace_id=? AND validation_id=?", ("w1", v["validation_id"])), "nothing executed on a bare permission refusal"
    assert (await p.validations.get("w1", v["validation_id"]))["execution_status"] == "NOT_STARTED"


async def test_campaign_suspension_blocks_real_execution_exactly_like_the_synthetic_path(world, svc):
    p, cid = world.p, world.cid
    await publish(p.validation4c, pubkey_value(), config_module("mfa-config-3"))
    draft = await p.validations.create_scenario("w1", LEAD, "mfa-check-3", "MFA is enforced", "identity_policy", "o", ext_definition("mfa-config-3"))
    scenario = await p.validations.decide_scenario("w1", APPR1, draft["scenario_id"], "approve")
    v = await p.validations.create("w1", OP, cid, scenario["scenario_id"], "app1.example.com", [], asset_id="h1")

    await svc.suspend("w1", LEAD, cid, "emergency")
    with pytest.raises(IntelligenceError) as exc:
        await p.validations.start("w1", EXEC_ACTOR, v["validation_id"])
    assert exc.value.status_code == 409
    assert (await p.validations.get("w1", v["validation_id"]))["execution_status"] == "POLICY_BLOCKED"
    assert not await p.db.fetchone("SELECT 1 AS x FROM px_executions WHERE workspace_id=? AND validation_id=?", ("w1", v["validation_id"])), "the campaign gate runs BEFORE the module ever executes"


async def test_scenario_without_a_linked_module_keeps_the_pre_4d_synthetic_behaviour_unchanged(world, svc, clock):
    """Regression: a scenario with no module_ref still requires the caller to cite an existing Phase 4C result, exactly as before 4D existed."""
    p, cid = world.p, world.cid
    now = clock()
    await svc.db.execute("INSERT INTO vm_results (result_id,workspace_id,campaign_id,asset_id,module_id,module_version,manifest_sha256,execution_environment,started_at,ended_at,status,"
                         "verification_level,confidence,preconditions,cleanup_status,executed_by,correlation_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                         ("res-legacy-1", "w1", cid, "h1", "mfa-config", "1.0.0", "0" * 64, "lab", now, now, "VALIDATED", "verified_non_destructive", "medium", "{}", "not_required", "system", "corr-legacy-1"))
    draft = await p.validations.create_scenario("w1", LEAD, "legacy-ext", "legacy external citation", "identity_policy", "o", ext_definition())  # no module_ref
    scenario = await p.validations.decide_scenario("w1", APPR1, draft["scenario_id"], "approve")

    with pytest.raises(IntelligenceError):
        await p.validations.create("w1", OP, cid, scenario["scenario_id"], "app1.example.com", [], asset_id="h1")       # unchanged: still required
    v = await p.validations.create("w1", OP, cid, scenario["scenario_id"], "app1.example.com", [], asset_id="h1", module_result_id="res-legacy-1")
    assert v["module_result_id"] == "res-legacy-1" and v["execution_id"] is None
    started = await p.validations.start("w1", OP, v["validation_id"])             # unchanged: no validation:manage needed, nothing new executes
    assert started["execution_status"] == "RUNNING"
    assert not await p.db.fetchone("SELECT 1 AS x FROM px_executions WHERE workspace_id=? AND validation_id=?", ("w1", v["validation_id"]))


# ---------------------------------------------------------------------------------------------------------------- the engine directly (no Purple Team service)
async def test_engine_runs_an_offline_adapter_in_process_with_real_captured_output():
    eng = ExecutionEngine()
    res = await eng.run(adapter_id="asset-configuration-check", config={"conditions": [{"key": "mfa_enforced", "op": "eq", "value": True}]}, input_data={"asset_id": "h1"},
                        allowed_targets=[], asset={"asset_id": "h1", "attributes": {"config": {"mfa_enforced": False}}})
    assert res.isolation == "in_process" and res.status == "completed"
    assert res.output["status"] == "VALIDATED" and res.output["evidence"]["evaluated"] == 1


SANDBOX = ExecutionEngine()
_SANDBOX_STATUS = SANDBOX.status()


@pytest.mark.skipif(not _SANDBOX_STATUS["available"], reason=f"Docker sandbox not usable in this environment: {_SANDBOX_STATUS.get('reason')}")
async def test_engine_runs_a_network_adapter_inside_a_real_docker_container_and_enforces_the_target_allowlist():
    """No internet access is needed for this assertion: the point is that a REAL container started, a REAL Python process ran the REAL adapter inside it, and
    that adapter's own RunContext.guard() refused the one target it was not given - proving the sandboxed path is not a mock and the egress allowlist still
    applies exactly as it does in-process today."""
    res = await SANDBOX.run(adapter_id="http-security-headers-check", config={"required": ["x-frame-options"]}, input_data={"url": "https://not-the-allowed-host.invalid/"},
                            allowed_targets=[("the-allowed-host.invalid", 443)], timeout_seconds=10)
    assert res.isolation == "sandboxed_docker"
    assert res.status == "policy_blocked", res.error


def test_event_cap_default_is_200000():
    out = subprocess.run([sys.executable, "-c", "from siorf.purpleops.validation import service; print(service.MAX_EXAMINED)"], capture_output=True, text=True, check=True)
    assert out.stdout.strip() == "200000"


def test_event_cap_is_configurable_via_env_var():
    env = {**os.environ, "SIORF_PURPLEOPS_EVENT_CAP": "12345"}
    out = subprocess.run([sys.executable, "-c", "from siorf.purpleops.validation import service; print(service.MAX_EXAMINED)"], capture_output=True, text=True, check=True, env=env)
    assert out.stdout.strip() == "12345"
