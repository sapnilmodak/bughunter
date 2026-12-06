"""Security properties of the Phase 5 control plane + agent working together."""
import json
import os
import stat

import pytest

from siorf.agentfleet.base import load_catalog
from siorf.agentfleet.signing import canonical as scanon
from siorf.intelligence.errors import IntelligenceError

from tests.agentfleet.conftest import LEAD, OP, new_ed25519, policy_body, register_catalog, sign_b64

pytestmark = pytest.mark.asyncio


def entry(cid):
    return json.loads(json.dumps(next(c for c in load_catalog()["capabilities"] if c["capability_id"] == cid)))


async def test_capability_registry_refuses_forged_unsigned_widened_and_unknown(world, fleet, keys):
    ws = world.ws
    await fleet.add_publisher(ws, LEAD, "cap-pub", "capability", keys.cap_pem)
    e = entry("agent.self_test")
    good = sign_b64(keys.cap_key, scanon(e))
    rogue, _ = new_ed25519()
    cases = []
    cases.append((e, sign_b64(rogue, scanon(e)), "cap-pub", 403))                                   # signed by a key that is not the publisher's
    cases.append((e, "", "cap-pub", 403))                                                            # unsigned
    cases.append((e, good, "unknown-pub", 403))                                                      # unknown publisher
    w = entry("agent.self_test"); w["input_schema"] = {"type": "object", "additionalProperties": False, "properties": {"command": {"type": "string"}}}
    cases.append((w, sign_b64(keys.cap_key, scanon(w)), "cap-pub", 422))                             # signed, but introduces a command parameter
    w = entry("net.reachability"); w["input_schema"]["additionalProperties"] = True
    cases.append((w, sign_b64(keys.cap_key, scanon(w)), "cap-pub", 422))                             # signed, but weakens the schema
    w = entry("agent.self_test"); w["capability_id"] = "shell.exec"
    cases.append((w, sign_b64(keys.cap_key, scanon(w)), "cap-pub", 422))                             # signed, but the agent software does not implement it
    w = entry("host.os_inventory"); w["limits"] = {"timeout_seconds": 3600, "max_output_bytes": 10 ** 9}
    cases.append((w, sign_b64(keys.cap_key, scanon(w)), "cap-pub", 422))                             # signed, but limits beyond the implemented capability
    w = entry("host.os_inventory"); w["audit"] = {"record_params": False}
    cases.append((w, sign_b64(keys.cap_key, scanon(w)), "cap-pub", 422))                             # signed, but disables auditing
    w = entry("host.os_inventory"); w["extra_field"] = "x"
    cases.append((w, sign_b64(keys.cap_key, scanon(w)), "cap-pub", 422))
    for m, sig, pub, code in cases:
        with pytest.raises(IntelligenceError) as exc:
            await fleet.register_capability(ws, LEAD, m, sig, pub)
        assert exc.value.status_code == code, (m["capability_id"], exc.value)
    assert (await fleet.list_capabilities(ws))["items"] == [], "nothing was registered"
    ok = await fleet.register_capability(ws, LEAD, e, good, "cap-pub")
    assert ok["status"] == "active"
    with pytest.raises(IntelligenceError) as exc:
        await fleet.register_capability(ws, LEAD, e, good, "cap-pub")
    assert exc.value.status_code == 409, "published capability versions are immutable"


async def test_publisher_revocation_revokes_what_it_signed_and_blocks_new_work(ready, fleet, harness):
    pubs = await fleet.list_publishers(ready.ws)
    cap = next(p for p in pubs if p["purpose"] == "capability")
    await fleet.revoke_publisher(ready.ws, LEAD, cap["publisher_id"], "key compromised")
    with pytest.raises(IntelligenceError) as exc:
        await fleet.create_task(ready.ws, OP, ready.agent_id, "agent.self_test", {})
    assert exc.value.status_code == 403
    with pytest.raises(IntelligenceError):
        await fleet.create_policy(ready.ws, LEAD, ready.cid, "after", policy_body(), 30)


async def test_capability_revocation_blocks_creation_and_delivery(ready, fleet, harness):
    t = await fleet.create_task(ready.ws, OP, ready.agent_id, "agent.self_test", {})
    await fleet.revoke_capability(ready.ws, LEAD, "agent.self_test", "1.0.0", "bug in the check")
    await harness.cycle(ready.agent)                               # the policy digest changed: the agent applies the new policy first, nothing is delivered meanwhile
    assert (await fleet.get_task(ready.ws, OP, t["task_id"]))["status"] == "queued"
    await harness.cycle(ready.agent)
    assert (await fleet.get_task(ready.ws, OP, t["task_id"]))["status"] == "rejected", "re-authorized at delivery: the revoked capability is never sent"
    assert not any(json.loads(l)["event"] == "task.started" for l in open(ready.agent.audit.path))
    with pytest.raises(IntelligenceError):
        await fleet.create_task(ready.ws, OP, ready.agent_id, "agent.self_test", {})


async def test_agent_revocation_ends_work_sessions_and_blocks_tasks(ready, fleet, harness):
    t = await fleet.create_task(ready.ws, OP, ready.agent_id, "agent.self_test", {})
    await fleet.revoke_agent(ready.ws, LEAD, ready.agent_id, "stolen laptop")
    with pytest.raises(IntelligenceError) as exc:
        await fleet.create_task(ready.ws, OP, ready.agent_id, "agent.self_test", {})
    assert exc.value.status_code == 409
    out = await harness.cycle(ready.agent)
    assert out["error"]["kind"] == "auth"
    assert (await fleet.get_task(ready.ws, OP, t["task_id"]))["status"] in ("queued", "cancelled"), "never delivered to a revoked identity"
    assert not any(e["event"] == "task.started" for e in [json.loads(l) for l in open(ready.agent.audit.path)])


async def test_policy_creation_refusals(ready, fleet):
    for bad in (policy_body(fl_caps=("shell.exec",)), policy_body(fl_caps=("agent.self_test", "agent.self_test")), policy_body(limits={"max_timeout_seconds": 100000}),
                policy_body(intervals={"sync_seconds": 1}), policy_body(network_allowlist=["a b"]), policy_body(config={"update_channel": "nightly"}), policy_body(config={"debug_shell": True}),
                {**policy_body(), "evil": 1}):
        with pytest.raises(IntelligenceError) as exc:
            await fleet.create_policy(ready.ws, LEAD, ready.cid, "x" + str(abs(hash(json.dumps(bad, sort_keys=True)))), bad, 30)
        assert exc.value.status_code == 422, bad
    with pytest.raises(IntelligenceError):
        await fleet.create_policy(ready.ws, LEAD, ready.cid, "long", policy_body(), 365)
    with pytest.raises(IntelligenceError):                                                           # an outsider cannot define policy for the campaign
        from tests.agentfleet.conftest import OUT
        await fleet.create_policy(ready.ws, OUT, ready.cid, "out", policy_body(), 30)


async def test_policy_versions_are_immutable_and_capability_digest_is_pinned_by_the_server(ready, fleet):
    v = await fleet.get_policy(ready.ws, LEAD, ready.policy["policy_id"])
    digest = v["versions"][0]["body"]["allowed_capabilities"][0]["manifest_sha256"]
    row = await fleet.db.fetchone("SELECT manifest_sha256 FROM af_capabilities WHERE workspace_id=? AND capability_id=?", (ready.ws, v["versions"][0]["body"]["allowed_capabilities"][0]["capability_id"]))
    assert digest == row["manifest_sha256"]
    with pytest.raises(Exception):                                                                   # history cannot be rewritten even with direct SQL (append-only trigger is PG; SQLite relies on the service)
        await fleet.db.execute("INSERT INTO af_policy_versions (policy_id,version,workspace_id,body,body_sha256,valid_from,valid_until,created_by,created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                               (ready.policy["policy_id"], 1, ready.ws, "{}", "x", 0, 1, "x", 0))
    v2 = await fleet.new_policy_version(ready.ws, LEAD, ready.policy["policy_id"], policy_body(fl_caps=("agent.self_test",)), 30)
    assert v2["current_version"] == 2 and len(v2["versions"]) == 2


async def test_no_secret_or_private_key_leaks_into_state_logs_or_audit(ready, fleet, harness, ops):
    t = await fleet.create_task(ready.ws, OP, ready.agent_id, "agent.self_test", {})
    await harness.cycle(ready.agent)
    ag = ready.agent
    key_path = ag.identity.key_path
    assert stat.S_IMODE(os.stat(key_path).st_mode) & 0o077 == 0, "private key is owner-only"
    priv = open(key_path).read()
    assert "PRIVATE KEY" in priv
    secret_lines = [l for l in priv.splitlines() if l and "-----" not in l]
    for root, _, files in os.walk(ag.store.dir):
        for f in files:
            p = os.path.join(root, f)
            if p == key_path:
                continue
            data = open(p, "rb").read().decode("utf-8", "replace")
            assert "PRIVATE KEY" not in data, p
            assert not any(s in data for s in secret_lines[:2]), p
    ev = await fleet.fleet_audit(ready.ws, LEAD)
    blob = json.dumps(ev["items"])
    assert "PRIVATE KEY" not in blob and "enrollment_token" not in blob and "BEGIN CERTIFICATE REQUEST" not in blob
    done = await fleet.get_task(ready.ws, OP, t["task_id"])
    assert "PRIVATE KEY" not in json.dumps(done)


async def test_group_readable_private_key_is_refused(ready, harness):
    from anaveshak_agent.identity import IdentityError
    kp = ready.agent.identity.key_path
    os.chmod(kp, 0o640)
    with pytest.raises(IdentityError):
        ready.agent.identity.check_key_permissions()
    os.chmod(kp, 0o600)
    ready.agent.identity.check_key_permissions()


async def test_enrollment_token_is_single_use_and_trust_root_cannot_be_replaced(world, fleet, harness, keys, ops):
    from tests.redteam_ops.conftest import enroll as ro_enroll
    await register_catalog(fleet, world.ws, keys)
    e = await ops.create_enrollment(world.ws, LEAD, world.cid, world.ctl["controller_id"], "a1", "agent-x", world.ep["endpoint_id"], 600)
    ag = harness.make_agent()
    import asyncio
    await asyncio.to_thread(ag.enroll, e["enrollment_token"])
    ag2 = harness.make_agent()
    from anaveshak_agent.transport import TransportError
    with pytest.raises(Exception):
        await asyncio.to_thread(ag2.enroll, e["enrollment_token"])                                  # token already burned
    # a control plane presenting a different signing key at renewal is refused (key pinned at first enrollment)
    old = ag.store.read("enrollment")
    ren = await ops.rotate_agent_certificate(world.ws, LEAD, old["agent_id"], 600)
    from siorf.campaigns.store import Signer
    other = Signer.load(str(harness.tmp / "other_fleet.pem"))
    real = fleet.signer
    fleet.signer = other
    try:
        with pytest.raises(Exception, match="DIFFERENT signing key"):
            await asyncio.to_thread(ag.enroll, ren["enrollment_token"], True)
    finally:
        fleet.signer = real
    assert ag.store.read("enrollment")["fleet_signing_key_pem"] == real.public_pem
    assert ag.identity.has_identity(), "a refused rotation keeps the working identity"
