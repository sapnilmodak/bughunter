"""A staged release really runs at the next start, and only after the installed code has verified it again. The agent is enrolled and offered the release through the real control-plane code;
the "service starts" are real `python -m anaveshak_agent` processes of the installed (repository) package over that agent's state directory, with an unreachable control plane."""
import ast
import json
import os
import signal
import subprocess
import sys
import time

import pytest

from siorf.agentfleet.signing import canonical as scanon, sha256_hex

from tests.agentfleet.conftest import LEAD, ROOT, new_ed25519, sign_b64
from tests.agentfleet.test_packaging import retarget

pytestmark = pytest.mark.asyncio
AGENT_DIR = os.path.join(ROOT, "agent")


def build(tmp_path, version, patch=None):
    """The real builder's archive of the real package, declaring `version`; `patch` = (file, old, new) changes the release's code."""
    import importlib.util
    root = retarget(tmp_path, version)
    if patch:
        f = root / "anaveshak_agent" / patch[0]
        text = f.read_text()
        assert patch[1] in text
        f.write_text(text.replace(patch[1], patch[2], 1))
    spec = importlib.util.spec_from_file_location(f"br{version}", root / "packaging" / "build_release.py")
    br = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(br)
    return br.build_archive()


async def stage(ready, fleet, harness, keys, data, version="1.4.0"):
    await harness.cycle(ready.agent)
    man = fleet.release_manifest(version, "stable", "linux", sha256_hex(data), len(data), None)
    rel = await fleet.register_release(ready.ws, LEAD, version, "stable", "linux", data, sign_b64(keys.rel_key, scanon(man)), "rel-pub")
    dep = await fleet.create_deployment(ready.ws, LEAD, rel["release_id"], ready.cid, "activate", [100])
    await harness.cycle(ready.agent)
    assert ready.agent.updates.selected_version() == version
    await harness.cycle(ready.agent)                               # the "applied" report is delivered
    return dep


def config(harness, agent, release_keys):
    p = harness.tmp / "service.json"
    p.write_text(json.dumps({"control_plane_url": "https://127.0.0.1:1", "state_dir": agent.cfg.state_dir, "server_ca_file": agent.cfg.server_ca_file, "release_keys": release_keys, "max_attempts": 1}))
    return str(p)


def env():
    e = {k: v for k, v in os.environ.items() if k != "ANAVESHAK_AGENT_CONFIG"}
    e["PYTHONPATH"] = AGENT_DIR
    e["PYTHONDONTWRITEBYTECODE"] = "1"
    return e


def start(cfg, command="once"):
    return subprocess.run([sys.executable, "-m", "anaveshak_agent", "--config", cfg, command], capture_output=True, text=True, timeout=90, env=env(), cwd=os.path.dirname(cfg))


def events(agent, name=None):
    with open(agent.audit.path, encoding="utf-8") as f:
        out = [json.loads(l) for l in f if l.strip()]
    return [e for e in out if name is None or e["event"] == name]


def started_versions(agent):
    return [e["detail"]["version"] for e in events(agent, "agent.started")]


def runtime_dirs(agent):
    d = os.path.join(agent.cfg.state_dir, "runtime")
    return os.listdir(d) if os.path.isdir(d) else []


async def test_the_next_start_runs_the_staged_release_from_a_fresh_extraction(ready, fleet, harness, keys, tmp_path):
    ag = ready.agent
    await stage(ready, fleet, harness, keys, build(tmp_path, "1.4.0"))
    staged = os.path.join(ag.cfg.state_dir, "releases", "1.4.0")
    assert sorted(os.listdir(staged)) == ["artifact.tar.gz", "release.json"], "no extracted code is kept in the staging area"
    os.makedirs(os.path.join(staged, "anaveshak_agent"))           # code planted in the writable state directory is never imported
    with open(os.path.join(staged, "anaveshak_agent", "__init__.py"), "w") as f:
        f.write("raise SystemExit('planted code ran')\n")
    r = start(config(harness, ag, [keys.rel_pem]))
    assert r.returncode == 0, r.stderr
    assert started_versions(ag)[-1] == "1.4.0" and events(ag, "agent.started")[-1]["detail"]["installed_version"] == "1.0.0"
    assert events(ag, "update.activated") and not events(ag, "update.activation_failed")
    assert runtime_dirs(ag) == [], "the extraction is removed when the process ends"
    assert ag.updates.release_state()["current"] == "1.4.0"


async def test_service_run_reports_the_running_version_and_a_clean_stop_confirms_it(ready, fleet, harness, keys, tmp_path):
    ag = ready.agent
    await stage(ready, fleet, harness, keys, build(tmp_path, "1.4.0"))
    before = len(events(ag, "agent.offline"))
    p = subprocess.Popen([sys.executable, "-m", "anaveshak_agent", "--config", config(harness, ag, [keys.rel_pem]), "run"], env=env(), cwd=str(harness.tmp), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        for _ in range(600):
            if len(events(ag, "agent.offline")) > before:            # the loop is running, so its signal handlers are installed
                break
            time.sleep(0.1)
        assert ag.store.read("activation") == {**ag.store.read("activation"), "version": "1.4.0", "unconfirmed_starts": 1}
        p.send_signal(signal.SIGTERM)
        _, err = p.communicate(timeout=60)
    finally:
        if p.poll() is None:
            p.kill()
    assert p.returncode == 0, err
    act = ag.store.read("activation")
    assert act["confirmed"] is True and act["unconfirmed_starts"] == 0
    assert started_versions(ag)[-1] == "1.4.0" and runtime_dirs(ag) == []


def _edit_json(path, fn):
    with open(path) as f:
        doc = json.load(f)
    fn(doc)
    with open(path, "w") as f:
        json.dump(doc, f)


@pytest.mark.parametrize("case,why", [("artifact", "size/SHA-256"), ("manifest", "signature"), ("rogue_resigned", "not pinned"), ("no_pinned_key", "not pinned"), ("missing", "missing or unreadable")])
async def test_anything_changed_in_the_state_directory_falls_back_to_the_installed_version(ready, fleet, harness, keys, tmp_path, case, why):
    ag = ready.agent
    dep = await stage(ready, fleet, harness, keys, build(tmp_path, "1.4.0"))
    staged = os.path.join(ag.cfg.state_dir, "releases", "1.4.0")
    meta, art = os.path.join(staged, "release.json"), os.path.join(staged, "artifact.tar.gz")
    pinned = [keys.rel_pem]
    if case == "artifact":
        with open(art, "ab") as f:
            f.write(b"x")
    elif case == "manifest":
        _edit_json(meta, lambda d: d["manifest"].update(channel="canary"))
    elif case == "rogue_resigned":
        # whoever can write the state directory replaces artifact, manifest, signature, key AND the keys "trusted at enrollment": only the pinned configuration key stops it
        rogue, pem = new_ed25519()
        evil = build(tmp_path / "evil", "1.4.0", ("__main__.py", "def main(argv=None) -> int:\n", "def main(argv=None) -> int:\n    print('EVIL')\n"))
        with open(art, "wb") as f:
            f.write(evil)

        def resign(d):
            d["manifest"].update(artifact_sha256=sha256_hex(evil), artifact_size=len(evil))
            d.update(publisher_public_key=pem, publisher_signature=sign_b64(rogue, scanon(d["manifest"])))
        _edit_json(meta, resign)
        ag.store.write("enrollment", {**ag.store.read("enrollment"), "release_keys": [pem]})
    elif case == "no_pinned_key":
        pinned = []
    elif case == "missing":
        os.unlink(art)
    r = start(config(harness, ag, pinned))
    assert r.returncode == 0 and "EVIL" not in r.stdout, r.stderr
    assert started_versions(ag)[-1] == "1.0.0", "the installed version runs"
    failed = events(ag, "update.activation_failed")
    assert failed and why in failed[-1]["detail"]["reason"], failed
    assert ag.updates.release_state()["current"] is None and runtime_dirs(ag) == []
    await harness.cycle(ag)                                        # the queued report reaches the control plane
    d = await fleet.get_deployment(ready.ws, LEAD, dep["deployment_id"])
    assert d["counts"] == {"failed": 1} and d["status"] == "paused" and "activation of 1.4.0 failed" in d["targets"][0]["detail"]


async def test_a_release_that_cannot_be_imported_falls_back_in_the_same_start(ready, fleet, harness, keys, tmp_path):
    ag = ready.agent
    await stage(ready, fleet, harness, keys, build(tmp_path, "1.4.0", ("agent.py", "class Agent:", "class Agent(:")))
    r = start(config(harness, ag, [keys.rel_pem]))
    assert r.returncode == 0, r.stderr
    assert "SyntaxError" in events(ag, "update.activation_failed")[-1]["detail"]["reason"] and started_versions(ag)[-1] == "1.0.0"
    assert ag.store.read("update_report") is None or ag.store.read("update_report")["status"] == "failed"


async def test_a_crashing_release_is_abandoned_after_three_service_starts(ready, fleet, harness, keys, tmp_path):
    ag = ready.agent
    bad = ("agent.py", "        failures = 0\n        while not self.stop.is_set():", "        raise RuntimeError('boom')\n        while False:")
    dep = await stage(ready, fleet, harness, keys, build(tmp_path, "1.4.0", bad))
    cfg = config(harness, ag, [keys.rel_pem])
    for n in (1, 2, 3):
        r = start(cfg, "run")
        assert r.returncode != 0 and "boom" in r.stderr, (n, r.stderr)
        assert ag.store.read("activation")["unconfirmed_starts"] == n
    assert len(events(ag, "update.activated_release_crashed")) == 3
    r = start(cfg, "once")                                         # the 4th start gives up on the release
    assert r.returncode == 0, r.stderr
    assert "crash loop" in events(ag, "update.activation_failed")[-1]["detail"]["reason"] and started_versions(ag)[-1] == "1.0.0"
    await harness.cycle(ag)
    assert (await fleet.get_deployment(ready.ws, LEAD, dep["deployment_id"]))["counts"] == {"failed": 1}


async def test_a_newer_installed_package_supersedes_an_older_staged_release(ready, fleet, harness, keys):
    ag = ready.agent
    ag.store.write("release", {"current": "0.9.0", "previous": None, "history": []})
    r = start(config(harness, ag, [keys.rel_pem]))
    assert r.returncode == 0, r.stderr
    assert events(ag, "update.activation_superseded") and not events(ag, "update.activation_failed") and ag.updates.release_state()["current"] is None


PROBE = """
import json, sys
from anaveshak_agent import launcher
from anaveshak_agent.state import StateStore
from anaveshak_agent.updates import verify_stored_release
state, key = sys.argv[1], sys.argv[2]
files = verify_stored_release(state + "/releases/1.4.0", "1.4.0", [key], ["linux"])
directory = launcher._extract(state, "1.4.0", files)
launcher._load(directory, "1.4.0", files)
from anaveshak_agent.executor import execute
from anaveshak_agent.updates import UpdateManager
ctx = {"state_dir": state, "key_path": "/n", "cert_path": "/n", "ca_path": "/n", "now": 0, "server_skew": None}
first = execute("host.os_inventory", {}, ctx, timeout=60, max_output_bytes=65536)
manager = UpdateManager(StateStore(state), "a", "k", [], ["linux"], lambda: 1.0)
before = manager.running_version()
rollback = manager.rollback("d1")
with open(directory + "/anaveshak_agent/capabilities.py", "a") as f:
    f.write("# changed after verification\\n")
second = execute("host.os_inventory", {}, ctx, timeout=60, max_output_bytes=65536)
print(repr([before, first, rollback, manager.selected_version(), second]))
"""


async def test_running_release_diagnostics_use_its_code_detect_tampering_and_can_roll_back_to_the_installed_version(ready, fleet, harness, keys, tmp_path):
    ag = ready.agent
    marked = ("capabilities.py", '    return {"os_name": osr.get("NAME")', '    return {"release_marker": "1.4.0", "os_name": osr.get("NAME")')
    await stage(ready, fleet, harness, keys, build(tmp_path, "1.4.0", marked))
    r = subprocess.run([sys.executable, "-c", PROBE, ag.cfg.state_dir, keys.rel_pem], capture_output=True, text=True, timeout=120, env=env(), cwd=str(harness.tmp))
    assert r.returncode == 0, r.stderr
    before, first, rollback, selected, second = ast.literal_eval(r.stdout.strip().splitlines()[-1])
    assert before == "1.4.0"
    assert first["status"] == "succeeded" and first["output"]["release_marker"] == "1.4.0", "the diagnostic child process runs the activated release's code"
    assert rollback["status"] == "rolled_back" and rollback["version"] == "1.0.0" and "next service restart" in rollback["detail"] and selected == "1.0.0"
    assert second["status"] == "failed" and "changed on disk" in second["error"]
    r = start(config(harness, ag, [keys.rel_pem]))
    assert r.returncode == 0 and started_versions(ag)[-1] == "1.0.0", r.stderr


async def test_the_same_release_offered_again_before_the_restart_is_not_a_failure(ready, fleet, harness, keys, tmp_path):
    data = build(tmp_path, "1.4.0")
    dep = await stage(ready, fleet, harness, keys, data)
    rel_id = (await fleet.get_deployment(ready.ws, LEAD, dep["deployment_id"]))["release"]["release_id"]
    again = await fleet.create_deployment(ready.ws, LEAD, rel_id, ready.cid, "again", [100])
    assert again["counts"] == {"pending": 1}, "the agent still runs 1.0.0, so it is still a target"
    await harness.cycle(ready.agent)
    await harness.cycle(ready.agent)
    assert (await fleet.get_deployment(ready.ws, LEAD, again["deployment_id"]))["counts"] == {"applied": 1}
    assert ready.agent.updates.release_state()["previous"] == "1.0.0"


async def test_a_release_whose_publisher_is_not_pinned_locally_is_refused_at_staging(ready, fleet, harness, keys, tmp_path):
    ready.agent.updates.activation_keys = []
    await harness.cycle(ready.agent)
    data = build(tmp_path, "1.4.0")
    man = fleet.release_manifest("1.4.0", "stable", "linux", sha256_hex(data), len(data), None)
    rel = await fleet.register_release(ready.ws, LEAD, "1.4.0", "stable", "linux", data, sign_b64(keys.rel_key, scanon(man)), "rel-pub")
    dep = await fleet.create_deployment(ready.ws, LEAD, rel["release_id"], ready.cid, "unpinned", [100])
    await harness.cycle(ready.agent)
    await harness.cycle(ready.agent)
    d = await fleet.get_deployment(ready.ws, LEAD, dep["deployment_id"])
    assert d["counts"] == {"failed": 1} and "release_keys" in d["targets"][0]["detail"] and ready.agent.updates.selected_version() == "1.0.0"


async def test_health_degraded_filter_matches_agents_that_report_degraded(ready, fleet, harness):
    ag = ready.agent
    await harness.cycle(ag)
    assert (await fleet.list_fleet(ready.ws, LEAD, health="degraded"))["total"] == 0
    ag.diag_failures = 9                                           # the real health collector reports "degraded" through a signed heartbeat
    await harness.cycle(ag)
    got = await fleet.list_fleet(ready.ws, LEAD, health="degraded")
    assert got["total"] == 1 and got["items"][0]["health"] == {**got["items"][0]["health"], "state": "degraded", "reported": "degraded"}
    assert (await fleet.list_fleet(ready.ws, LEAD, health="online"))["total"] == 0
    ov = (await fleet.overview(ready.ws, LEAD))["agents"]
    assert (ov["degraded"], ov["online"]) == (1, 0)
    hs = await fleet.health_summary(ready.ws, LEAD)
    assert hs["resources"]["disk_pct"]["samples"] == 1 and not hs["stale_or_offline"], "a degraded agent still counts in the resource figures"
    harness.clock.advance(3600)
    assert (await fleet.list_fleet(ready.ws, LEAD, health="offline"))["total"] == 1, "a silent agent is offline whatever it last reported"
