"""Maintenance worker: fail-closed integrity re-verification and revocation propagation."""
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from siorf.validation import manifest as mf
from siorf.validation.workers import run_once
from tests.validation.conftest import ADMIN, APR, LEAD, build_manifest, publish, version_module
from tests.validation.test_registry_and_engine import make_plan, refused

pytestmark = pytest.mark.asyncio


async def test_worker_is_clean_on_a_healthy_registry(vs, pubkey, world):
    await publish(vs, pubkey, build_manifest())
    out = await run_once(vs.db, vs)
    assert out["errors"] == [] and out["verify"]["failed"] == 0 and out["verify"]["checked"] == 1


async def test_integrity_failure_deactivates_an_active_module_fail_closed(vs, pubkey, world, svc):
    await publish(vs, pubkey, build_manifest())
    other = Ed25519PrivateKey.generate()                                                    # the publisher's recorded key no longer matches the signature
    await svc.db.execute("UPDATE vm_publishers SET public_key_pem=? WHERE workspace_id='w1'", (mf.public_pem(other),))
    out = await run_once(vs.db, vs)
    assert out["verify"]["failed"] == 1 and out["verify"]["deactivated"] == 1
    await refused(vs.resolve_executable("w1", "tls-check"))
    ev = await vs.audit("w1", ADMIN, event_type="module.integrity_failed")
    assert ev["total"] >= 1


async def test_worker_invalidates_plans_of_modules_that_are_no_longer_active(vs, pubkey, world):
    await publish(vs, pubkey, version_module())
    p = await make_plan(vs, world)
    await vs.deactivate("w1", APR, "nginx-version", "1.0.0", "maintenance")
    out = await run_once(vs.db, vs)
    assert out["plans_invalidated"] == 1
    assert (await vs.get_plan("w1", LEAD, p["plan_id"]))["status"] == "invalid"

