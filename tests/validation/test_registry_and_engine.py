"""Registry lifecycle + rejections + plan flow + runner (offline modules) on the real services."""
import copy
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from siorf.validation import manifest as mf
from tests.validation.conftest import (ADMIN, APPR1, LEAD, OP, REG, REV, APR, build_manifest, config_module, publish, sign, version_module)

pytestmark = pytest.mark.asyncio


async def refused(coro, code=None):
    with pytest.raises(Exception) as ei:
        await coro
    if code:
        assert getattr(ei.value, "status_code", None) == code, (code, ei.value)
    return ei.value


# ------------------------------------------------------------------ registry rejections
async def test_unsigned_and_tampered_modules_are_rejected(vs, pubkey):
    m = build_manifest()
    sig, art = sign(m, pubkey)
    await refused(vs.register_module("w1", REG, m, "", art))
    t = copy.deepcopy(m)
    t["risk"] = "medium"
    await refused(vs.register_module("w1", REG, t, sig, art))                    # signature no longer matches
    assert (await vs.list_modules("w1"))["total"] == 0


async def test_untrusted_publisher_and_digest_mismatch(vs, pubkey):
    other = Ed25519PrivateKey.generate()
    m = build_manifest()
    sig, art = sign(m, other)
    await refused(vs.register_module("w1", REG, m, sig, art))                    # key not trusted
    sig, art = sign(m, pubkey)
    await refused(vs.register_module("w1", REG, m, sig, art.replace("TLSv", "TLSx") if "TLSv" in art else art + " "))
    assert (await vs.list_modules("w1"))["total"] == 0


async def test_unknown_adapter_and_forbidden_manifest_rejected(vs, pubkey):
    m = build_manifest(adapter="run-anything")
    sig, art = sign(m, pubkey)
    await refused(vs.register_module("w1", REG, m, sig, art))
    bad = build_manifest(input_schema={"type": "object", "additionalProperties": False, "properties": {"command": {"type": "string"}}})
    sig, art = sign(bad, pubkey)
    await refused(vs.register_module("w1", REG, bad, sig, art))


# ------------------------------------------------------------------ lifecycle
async def test_full_lifecycle_and_segregation_of_duties(vs, pubkey):
    m = build_manifest()
    sig, art = sign(m, pubkey)
    await vs.register_module("w1", REG, m, sig, art)
    await refused(vs.activate("w1", APR, "tls-check", "1.0.0"))                   # cannot skip review/approval
    await refused(vs.review("w1", REG, "tls-check", "1.0.0", "approve", "self"))  # registrant cannot review
    await vs.review("w1", REV, "tls-check", "1.0.0", "approve", "ok")
    await refused(vs.approve("w1", REV, "tls-check", "1.0.0", "self"))            # reviewer cannot approve
    await vs.approve("w1", APR, "tls-check", "1.0.0", "ok")
    await vs.activate("w1", APR, "tls-check", "1.0.0")
    assert (await vs.resolve_executable("w1", "tls-check"))["version"] == "1.0.0"
    await vs.deactivate("w1", APR, "tls-check", "1.0.0", "maintenance")
    await refused(vs.resolve_executable("w1", "tls-check"))
    await vs.activate("w1", APR, "tls-check", "1.0.0")
    await vs.revoke("w1", APR, "tls-check", "compromised")
    await refused(vs.resolve_executable("w1", "tls-check"))
    await refused(vs.activate("w1", APR, "tls-check", "1.0.0"))                   # revoked is final


async def test_published_version_content_is_immutable(vs, pubkey, svc):
    await publish(vs, pubkey, build_manifest(), activate=False)
    for col, val in (("risk", "high"), ("manifest", "{}"), ("artifact", "x"), ("signature", "x")):
        with pytest.raises(Exception):
            await svc.db.execute(f"UPDATE vm_versions SET {col}=? WHERE module_id='tls-check'", (val,))
    with pytest.raises(Exception):
        await svc.db.execute("DELETE FROM vm_versions WHERE module_id='tls-check'")


async def test_publisher_revocation_blocks_execution(vs, pubkey):
    await publish(vs, pubkey, build_manifest())
    pub = (await vs.list_publishers("w1"))[0]
    await vs.revoke_publisher("w1", ADMIN, pub["publisher_id"], "key leaked")
    await refused(vs.resolve_executable("w1", "tls-check"))


async def test_tenant_isolation_of_registry(vs, pubkey):
    await publish(vs, pubkey, build_manifest())
    assert (await vs.list_modules("w2"))["total"] == 0
    await refused(vs.get_module("w2", "tls-check"))


async def test_audit_chain_verifies_and_detects_tamper(vs, pubkey, svc):
    await publish(vs, pubkey, build_manifest())
    assert (await vs.verify_audit("w1", ADMIN))["ok"] is True
    with pytest.raises(Exception):
        await svc.db.execute("UPDATE vm_events SET outcome='x' WHERE workspace_id='w1'")


# ------------------------------------------------------------------ plans + runner
async def make_plan(vs, world, mid="nginx-version", asset_id="h1", inp=None, env="lab", **it):
    item = {"asset_id": asset_id, "module_id": mid, "input": inp if inp is not None else {"asset_id": asset_id}, **it}
    return await vs.create_plan("w1", LEAD, world.cid, "plan", [item], env)


async def approve_plan(vs, pid):
    assert (await vs.validate_plan("w1", LEAD, pid))["ok"]
    await vs.submit_plan("w1", LEAD, pid)
    return await vs.decide_plan("w1", APPR1, pid, True, "ok")


async def test_plan_flow_and_version_match_is_never_validated(vs, pubkey, world):
    await publish(vs, pubkey, version_module())
    p = await make_plan(vs, world)
    await approve_plan(vs, p["plan_id"])
    out = await vs.execute_plan("w1", OP, p["plan_id"])
    r = out["results"][0]
    assert r["status"] == "INCONCLUSIVE" and r["verification_level"] == "potentially_vulnerable"
    assert (await vs.get_plan("w1", LEAD, p["plan_id"]))["status"] == "completed"
    assert (await vs.list_results("w1", LEAD))["total"] == 1


async def test_unaffected_version_is_not_reproduced(vs, pubkey, world):
    await publish(vs, pubkey, version_module())
    p = await make_plan(vs, world, asset_id="h2")
    await approve_plan(vs, p["plan_id"])
    r = (await vs.execute_plan("w1", OP, p["plan_id"]))["results"][0]
    assert r["status"] == "NOT_REPRODUCED"


async def test_config_module_verifies_non_destructively(vs, pubkey, world):
    await publish(vs, pubkey, config_module())
    p = await make_plan(vs, world, mid="mfa-config", asset_id="h1")
    await approve_plan(vs, p["plan_id"])
    r = (await vs.execute_plan("w1", OP, p["plan_id"]))["results"][0]
    assert r["status"] in ("VALIDATED", "NOT_REPRODUCED") and r["verification_level"] in ("verified_non_destructive", "not_reproduced")


async def test_out_of_scope_assets_cannot_be_validated(vs, pubkey, world):
    await publish(vs, pubkey, version_module())
    for aid in ("h3", "h4"):                                                       # excluded host / unrelated domain
        p = await make_plan(vs, world, asset_id=aid)
        rep = await vs.validate_plan("w1", LEAD, p["plan_id"])
        assert rep["ok"] is False


async def test_invalid_input_is_rejected_at_validation(vs, pubkey, world):
    await publish(vs, pubkey, version_module())
    p = await make_plan(vs, world, inp={"asset_id": "h1", "evil": "1"})
    assert (await vs.validate_plan("w1", LEAD, p["plan_id"]))["ok"] is False
    p = await make_plan(vs, world, inp={"asset_id": "h4"})                         # other asset than the item's
    assert (await vs.validate_plan("w1", LEAD, p["plan_id"]))["ok"] is False


async def test_plan_approval_segregation_and_states(vs, pubkey, world):
    await publish(vs, pubkey, version_module())
    p = await make_plan(vs, world)
    await refused(vs.submit_plan("w1", LEAD, p["plan_id"]))                        # not validated yet
    await refused(vs.execute_plan("w1", LEAD, p["plan_id"]))                       # not approved
    await vs.validate_plan("w1", LEAD, p["plan_id"])
    await vs.submit_plan("w1", LEAD, p["plan_id"])
    await refused(vs.decide_plan("w1", LEAD, p["plan_id"], True, "self"))
    await refused(vs.decide_plan("w1", APPR1, p["plan_id"], False, ""))            # reject needs a reason


async def test_module_revoked_after_approval_blocks_execution(vs, pubkey, world):
    await publish(vs, pubkey, version_module())
    p = await make_plan(vs, world)
    await vs.validate_plan("w1", LEAD, p["plan_id"])
    await vs.submit_plan("w1", LEAD, p["plan_id"])
    await vs.revoke("w1", APR, "nginx-version", "bad")
    await refused(vs.decide_plan("w1", APPR1, p["plan_id"], True, "ok"))           # re-validation at approval


async def test_revoked_after_plan_approval_is_blocked_at_run_time(vs, pubkey, world):
    await publish(vs, pubkey, version_module())
    p = await make_plan(vs, world)
    await approve_plan(vs, p["plan_id"])
    await vs.revoke("w1", APR, "nginx-version", "bad")
    await refused(vs.execute_plan("w1", OP, p["plan_id"]), 409)                  # revocation propagated: the approved plan is now invalid


async def test_results_are_append_only(vs, pubkey, world, svc):
    await publish(vs, pubkey, version_module())
    p = await make_plan(vs, world)
    await approve_plan(vs, p["plan_id"])
    await vs.execute_plan("w1", OP, p["plan_id"])
    with pytest.raises(Exception):
        await svc.db.execute("UPDATE vm_results SET status='VALIDATED' WHERE workspace_id='w1'")
    with pytest.raises(Exception):
        await svc.db.execute("DELETE FROM vm_results WHERE workspace_id='w1'")


async def test_revise_supersedes_and_keeps_history(vs, pubkey, world):
    await publish(vs, pubkey, version_module())
    p = await make_plan(vs, world)
    n = await vs.revise_plan("w1", LEAD, p["plan_id"])
    assert n["plan_version"] == 2
    assert (await vs.get_plan("w1", LEAD, p["plan_id"]))["status"] == "superseded"


async def test_compatibility_lists_matching_modules(vs, pubkey, world):
    await publish(vs, pubkey, version_module())
    c = await vs.compatibility("w1", LEAD, "h1", None, "lab", world.cid)
    assert "nginx-version" in str(c)




