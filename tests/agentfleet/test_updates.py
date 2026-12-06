"""Signed releases, staged rollout, agent-side verification, failure auto-pause, rollback."""
import io
import tarfile

import pytest

from siorf.agentfleet.signing import canonical as scanon, sha256_hex
from siorf.intelligence.errors import IntelligenceError

from tests.agentfleet.conftest import LEAD, OP, new_ed25519, sign_b64

pytestmark = pytest.mark.asyncio


def make_archive(version, extra=None):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        files = {"anaveshak_agent/__init__.py": f'VERSION = "{version}"\n'.encode(), **(extra or {})}
        for name, data in files.items():
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def signed_release(fleet, keys, version, data=None, channel="stable", platform="linux", key=None, min_agent=None):
    data = data if data is not None else make_archive(version)
    man = fleet.release_manifest(version, channel, platform, sha256_hex(data), len(data), min_agent)
    return data, sign_b64(key or keys.rel_key, scanon(man))


async def deploy(fleet, ready, keys, version="1.1.0", **kw):
    data, sig = signed_release(fleet, keys, version, **kw)
    rel = await fleet.register_release(ready.ws, LEAD, version, "stable", "linux", data, sig, "rel-pub")
    return rel, await fleet.create_deployment(ready.ws, LEAD, rel["release_id"], ready.cid, "rollout", [100])


async def test_signed_release_is_downloaded_verified_staged_and_reported(ready, fleet, harness, keys):
    await harness.cycle(ready.agent)                               # reports its current version to the control plane
    rel, dep = await deploy(fleet, ready, keys)
    assert dep["counts"] == {"pending": 1}
    await harness.cycle(ready.agent)                               # offer -> agent verifies, downloads, stages
    assert ready.agent.updates.selected_version() == "1.1.0" and ready.agent.updates.running_version() == "1.0.0", "staged for the next start; the process keeps its code"
    assert ready.agent.updates.release_state()["previous"] == "1.0.0", "the previous version is kept for rollback"
    await harness.cycle(ready.agent)                               # status report reaches the control plane
    d = await fleet.get_deployment(ready.ws, LEAD, dep["deployment_id"])
    assert d["counts"] == {"applied": 1} and "next service restart" in d["targets"][0]["detail"]
    await harness.cycle(ready.agent)
    s = await fleet.db.fetchone("SELECT release_version, update_status FROM af_agent_state WHERE agent_id=?", (ready.agent_id,))
    assert (s["release_version"], s["update_status"]) == ("1.0.0", "applied"), "the control plane shows the version that is RUNNING"
    done = await fleet.deployment_action(ready.ws, LEAD, dep["deployment_id"], "promote", "")
    assert done["status"] == "completed"


async def test_registration_refuses_bad_signature_wrong_artifact_and_untrusted_publisher(ready, fleet, keys):
    data, sig = signed_release(fleet, keys, "1.2.0")
    with pytest.raises(IntelligenceError) as e:                    # artifact altered after signing
        await fleet.register_release(ready.ws, LEAD, "1.2.0", "stable", "linux", data + b"x", sig, "rel-pub")
    assert e.value.status_code == 403
    rogue, _ = new_ed25519()
    d2, s2 = signed_release(fleet, keys, "1.2.0", key=rogue)       # signed by a key nobody trusts
    with pytest.raises(IntelligenceError) as e:
        await fleet.register_release(ready.ws, LEAD, "1.2.0", "stable", "linux", d2, s2, "rel-pub")
    assert e.value.status_code == 403
    with pytest.raises(IntelligenceError) as e:                    # publisher that is not registered / not a release publisher
        await fleet.register_release(ready.ws, LEAD, "1.2.0", "stable", "linux", data, sig, "cap-pub")
    assert e.value.status_code == 403
    rel = await fleet.register_release(ready.ws, LEAD, "1.2.0", "stable", "linux", data, sig, "rel-pub")
    with pytest.raises(IntelligenceError) as e:                    # releases are immutable
        await fleet.register_release(ready.ws, LEAD, "1.2.0", "stable", "linux", data, sig, "rel-pub")
    assert e.value.status_code == 409 and rel["verification"]["ok"]


async def test_agent_refuses_a_release_from_a_key_it_never_pinned_and_the_rollout_pauses(ready, fleet, harness, keys):
    """A publisher added AFTER enrollment is trusted by the server but not by this agent: the key arrives inside the offer, which is never enough."""
    newk, newpem = new_ed25519()
    await fleet.add_publisher(ready.ws, LEAD, "late-pub", "release", newpem)
    data, sig = signed_release(fleet, keys, "1.1.0", key=newk)
    rel = await fleet.register_release(ready.ws, LEAD, "1.1.0", "stable", "linux", data, sig, "late-pub")
    await harness.cycle(ready.agent)
    dep = await fleet.create_deployment(ready.ws, LEAD, rel["release_id"], ready.cid, "late", [100])
    await harness.cycle(ready.agent)
    await harness.cycle(ready.agent)
    assert ready.agent.updates.selected_version() == "1.0.0"
    d = await fleet.get_deployment(ready.ws, LEAD, dep["deployment_id"])
    assert d["counts"] == {"failed": 1} and d["status"] == "paused", "a failed canary pauses the rollout"
    assert "does not trust" in d["targets"][0]["detail"]


async def test_downgrade_is_not_offered_and_not_accepted(ready, fleet, harness, keys):
    await harness.cycle(ready.agent)
    data, sig = signed_release(fleet, keys, "0.9.0")
    rel = await fleet.register_release(ready.ws, LEAD, "0.9.0", "stable", "linux", data, sig, "rel-pub")
    dep = await fleet.create_deployment(ready.ws, LEAD, rel["release_id"], ready.cid, "old", [100])
    assert dep["targets"] == [], "no target is older than the release"
    from siorf.agentfleet.signing import sign_envelope
    from anaveshak_agent.updates import UpdateRejected
    man = fleet.release_manifest("0.9.0", "stable", "linux", sha256_hex(data), len(data), None)
    env = sign_envelope(fleet.signer, "update", {"agent_id": ready.agent_id, "deployment_id": "d", "action": "update", "release": {"manifest": man, "publisher_signature": sig, "publisher_public_key": keys.rel_pem},
                                                 "artifact_path": "/x", "allow_downgrade": True, "issued_at": harness.clock(), "not_after": harness.clock() + 600})
    rep = ready.agent.updates.handle(env, lambda p: data, ready.agent.policy.current())
    assert rep["status"] == "failed" and "not newer" in rep["detail"], "even a signed downgrade offer is refused unless the agent's own policy allows it"
    assert ready.agent.updates.selected_version() == "1.0.0"


async def test_unsafe_archive_and_digest_mismatch_are_refused_by_the_agent(ready, fleet, harness, keys):
    from siorf.agentfleet.signing import sign_envelope
    ready.agent.updates.fleet_key = fleet.signer.public_pem

    def offer(version, data, served):
        man = fleet.release_manifest(version, "stable", "linux", sha256_hex(data), len(data), None)
        sig = sign_b64(keys.rel_key, scanon(man))
        env = sign_envelope(fleet.signer, "update", {"agent_id": ready.agent_id, "deployment_id": "d", "action": "update", "release": {"manifest": man, "publisher_signature": sig, "publisher_public_key": keys.rel_pem},
                                                     "artifact_path": "/x", "allow_downgrade": False, "issued_at": harness.clock(), "not_after": harness.clock() + 600})
        return ready.agent.updates.handle(env, lambda p: served, ready.agent.policy.current())
    evil = make_archive("1.3.0", {"anaveshak_agent/../../etc/cron.d/x": b"* * * * * root id"})
    assert offer("1.3.0", evil, evil)["status"] == "failed"
    wrong_pkg = make_archive("1.3.0", {"other/evil.py": b"print(1)"})
    assert offer("1.3.0", wrong_pkg, wrong_pkg)["status"] == "failed"
    good = make_archive("1.3.0")
    r = offer("1.3.0", good, good + b"tampered-in-transit")
    assert r["status"] == "failed" and "match" in r["detail"]
    mislabeled = make_archive("9.9.9")                             # manifest says 1.3.0, package declares another version
    assert offer("1.3.0", mislabeled, mislabeled)["status"] == "failed"
    assert ready.agent.updates.selected_version() == "1.0.0"


async def test_rollback_returns_the_agent_to_the_previous_version(ready, fleet, harness, keys):
    await harness.cycle(ready.agent)
    rel, dep = await deploy(fleet, ready, keys)
    await harness.cycle(ready.agent)
    await harness.cycle(ready.agent)
    assert ready.agent.updates.selected_version() == "1.1.0"
    with pytest.raises(IntelligenceError):                         # a reason is mandatory
        await fleet.deployment_action(ready.ws, LEAD, dep["deployment_id"], "rollback", "")
    await fleet.deployment_action(ready.ws, LEAD, dep["deployment_id"], "rollback", "regression found")
    await harness.cycle(ready.agent)
    await harness.cycle(ready.agent)
    assert ready.agent.updates.selected_version() == "1.0.0"
    d = await fleet.get_deployment(ready.ws, LEAD, dep["deployment_id"])
    assert d["status"] == "rolled_back" and d["counts"] == {"rolled_back": 1}


async def test_revoked_release_is_neither_offered_nor_downloadable(ready, fleet, harness, keys):
    await harness.cycle(ready.agent)
    rel, dep = await deploy(fleet, ready, keys)
    await fleet.revoke_release(ready.ws, LEAD, rel["release_id"], "bad build")
    assert (await fleet.get_deployment(ready.ws, LEAD, dep["deployment_id"]))["status"] == "paused"
    await harness.cycle(ready.agent)
    assert ready.agent.updates.selected_version() == "1.0.0"
    with pytest.raises(IntelligenceError):
        await fleet.create_deployment(ready.ws, LEAD, rel["release_id"], ready.cid, "again", [100])


async def test_artifact_is_only_served_to_an_agent_with_an_active_offer(ready, fleet, harness, keys):
    await harness.cycle(ready.agent)
    data, sig = signed_release(fleet, keys, "1.1.0")
    rel = await fleet.register_release(ready.ws, LEAD, "1.1.0", "stable", "linux", data, sig, "rel-pub")
    a = await fleet.db.fetchone("SELECT * FROM ro_agents WHERE agent_id=?", (ready.agent_id,))
    with pytest.raises(IntelligenceError) as e:
        await fleet.release_artifact_for(ready.ws, a, rel["release_id"])
    assert e.value.status_code == 403


async def test_staged_rollout_assigns_agents_to_stages_deterministically(ready, fleet, harness, keys):
    await harness.cycle(ready.agent)
    data, sig = signed_release(fleet, keys, "1.1.0")
    rel = await fleet.register_release(ready.ws, LEAD, "1.1.0", "stable", "linux", data, sig, "rel-pub")
    with pytest.raises(IntelligenceError):
        await fleet.create_deployment(ready.ws, LEAD, rel["release_id"], ready.cid, "bad", [50, 10, 100])
    with pytest.raises(IntelligenceError):
        await fleet.create_deployment(ready.ws, LEAD, rel["release_id"], ready.cid, "bad", [10, 50])
    d = await fleet.create_deployment(ready.ws, LEAD, rel["release_id"], ready.cid, "staged", [10, 50, 100])
    from siorf.agentfleet.updates import bucket
    b = bucket(d["deployment_id"], ready.agent_id)
    assert 0 <= b < 100 and b == bucket(d["deployment_id"], ready.agent_id)
    assert d["targets"][0]["stage"] == (0 if b < 10 else 1 if b < 50 else 2) and d["status"] == "running" and d["stage"] == 0
    if d["targets"][0]["stage"] == 0:                              # cannot promote while the current stage is not applied
        with pytest.raises(IntelligenceError) as e:
            await fleet.deployment_action(ready.ws, LEAD, d["deployment_id"], "promote", "")
        assert e.value.status_code == 409
