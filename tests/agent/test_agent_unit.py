"""Agent-side guarantees that do not need a control plane: the source contains no execution primitive, the catalog and schema validator match the server, the local policy engine refuses what it
must, configuration is HTTPS-only, the executor is bounded."""
import ast
import json
import os
import random
import re
import stat
import sys
import time

import jsonschema
import pytest

from anaveshak_agent import capabilities as caps
from anaveshak_agent import schema as aschema
from anaveshak_agent.agent import load_catalog
from anaveshak_agent.config import AgentConfig
from anaveshak_agent.executor import execute
from anaveshak_agent.policy import PolicyManager, PolicyRejected
from anaveshak_agent.protocol import canonical
from anaveshak_agent.sdk import register_capability
from anaveshak_agent.state import StateStore

from siorf.agentfleet.signing import sign_envelope
from siorf.campaigns.store import Signer
from siorf.validation.manifest import FORBIDDEN_PARAM_NAMES

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PKG = os.path.join(ROOT, "agent", "anaveshak_agent")
AID, WS = "agent-1", "ws-1"


# ---------------------------------------------------------------- no execution primitive in the source
def _sources():
    for f in sorted(os.listdir(PKG)):
        if f.endswith(".py"):
            yield f, open(os.path.join(PKG, f), encoding="utf-8").read()


def test_agent_package_has_no_shell_or_dynamic_execution_primitive():
    banned_modules = {"subprocess", "pty", "pexpect", "ctypes", "cffi", "winreg", "code", "codeop", "runpy", "importlib", "pickle", "marshal", "shelve", "telnetlib", "paramiko", "fabric"}
    banned_calls = {"eval", "exec", "compile", "__import__"}
    banned_attrs = {"system", "popen", "execv", "execve", "execl", "execlp", "execvp", "spawnl", "spawnv", "spawnlp", "startfile", "fork", "forkpty", "kill", "setuid", "setgid", "chroot", "ptrace"}
    bad = []
    for name, src in _sources():
        for node in ast.walk(ast.parse(src)):
            if isinstance(node, ast.Import):
                allowed = {"winreg"} if name == "winhost.py" else set()      # read-only registry access, checked separately below
                bad += [f"{name}: import {a.name}" for a in node.names if a.name.split(".")[0] in banned_modules - allowed]
            elif isinstance(node, ast.ImportFrom) and node.module and node.module.split(".")[0] in banned_modules:
                if node.module == "importlib" and [a.name for a in node.names] == ["metadata"]:
                    continue                                       # read-only listing of installed distributions (software inventory fallback)
                bad.append(f"{name}: from {node.module}")
            elif isinstance(node, ast.Call):
                f = node.func
                if isinstance(f, ast.Name) and f.id in banned_calls:
                    bad.append(f"{name}: {f.id}()")
                if isinstance(f, ast.Attribute) and f.attr in banned_attrs and isinstance(f.value, ast.Name) and f.value.id == "os":
                    bad.append(f"{name}: os.{f.attr}()")
    assert not bad, bad


def test_registry_access_is_confined_to_one_module_and_read_only():
    read_only = {"OpenKey", "QueryValueEx", "EnumKey", "CloseKey", "HKEY_LOCAL_MACHINE", "KEY_READ", "KEY_WOW64_32KEY", "KEY_WOW64_64KEY"}
    src = dict(_sources())["winhost.py"]
    tree = ast.parse(src)
    used = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == "winreg"}
    assert used and used <= read_only, used - read_only
    opens = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "OpenKey"]
    assert opens and all("KEY_READ" in ast.unparse(n.args[3]) and "WRITE" not in ast.unparse(n) and "ALL_ACCESS" not in ast.unparse(n) for n in opens)
    assert not [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "getattr"], "no indirect attribute access"


def test_agent_never_listens_and_never_reads_arbitrary_paths_from_inputs():
    for name, src in _sources():
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr in ("listen", "bind", "accept", "serve_forever"):
                raise AssertionError(f"{name}: agent opens a listening socket via .{node.attr}")
    # no capability schema accepts a path/command like parameter
    for c in load_catalog()["capabilities"]:
        names = []

        def walk(s):
            for k, v in (s.get("properties") or {}).items():
                names.append(k); walk(v)
        walk(c["input_schema"])
        assert not [n for n in names if FORBIDDEN_PARAM_NAMES.search(n)], (c["capability_id"], names)
        assert c["input_schema"].get("additionalProperties") is False


def test_agent_declares_no_persistence_or_self_hiding_code():
    text = "\n".join(src for _, src in _sources()).lower()
    for needle in ("crontab", "/etc/cron", "systemctl enable", "rc.local", "schtasks", "currentversion\\run", "ld_preload", "chattr", "setsid", "daemonize", "hide_process", "prctl"):
        assert needle not in text, needle


# ---------------------------------------------------------------- catalog / schema parity with the control plane
def test_agent_catalog_equals_the_server_catalog():
    a = open(os.path.join(PKG, "catalog.json"), "rb").read()
    s = open(os.path.join(ROOT, "siorf", "agentfleet", "catalog.json"), "rb").read()
    assert json.loads(a) == json.loads(s), "agent/anaveshak_agent/catalog.json must be a copy of siorf/agentfleet/catalog.json"


def test_every_catalog_capability_has_exactly_one_implementation():
    cat = {c["capability_id"] for c in load_catalog()["capabilities"]}
    assert cat == set(caps.REGISTRY), (cat ^ set(caps.REGISTRY))


def _samples(schema, rnd):
    props = schema.get("properties", {})
    base = {}
    for k, s in props.items():
        t = s.get("type")
        base[k] = {"string": "abc", "integer": 3, "number": 2.5, "boolean": True, "array": [], "object": {}}.get(t)
        if "enum" in s:
            base[k] = s["enum"][0]
        if "default" in s and rnd.random() < .3:
            base[k] = s["default"]
    outs = [base, {}, dict(base, extra="x")]
    for k, s in props.items():
        for bad in (None, True, -1, 10 ** 9, "", "x" * 400, [1], {"a": 1}, "not a number", 0, 65536):
            outs.append(dict(base, **{k: bad}))
        if s.get("type") == "array":
            outs.append(dict(base, **{k: ["linux"] * 5}))
            outs.append(dict(base, **{k: [s.get("items", {}).get("enum", ["x"])[0]] * 3}))
    return outs


def test_agent_schema_validator_agrees_with_jsonschema_on_every_catalog_schema():
    rnd = random.Random(7)
    checked = 0
    for c in load_catalog()["capabilities"]:
        sch = c["input_schema"]
        ref = jsonschema.Draft7Validator(sch)
        for v in _samples(sch, rnd):
            expect = not list(ref.iter_errors(v))
            try:
                aschema.validate(sch, v)
                got = True
            except aschema.SchemaError:
                got = False
            assert got == expect, (c["capability_id"], v, "agent said", got, "jsonschema said", expect)
            checked += 1
    assert checked > 100


def test_schema_validator_refuses_keywords_it_does_not_implement():
    with pytest.raises(aschema.SchemaError):
        aschema.validate({"type": "object", "oneOf": []}, {})


# ---------------------------------------------------------------- SDK
def test_sdk_refuses_unknown_and_dangerous_capabilities():
    cat = load_catalog()
    with pytest.raises(ValueError):
        register_capability("shell.exec", lambda c, p: {}, cat)
    bad = json.loads(json.dumps(cat))
    bad["capabilities"][0]["input_schema"]["properties"] = {"command": {"type": "string"}}
    with pytest.raises(ValueError):
        register_capability(bad["capabilities"][0]["capability_id"], lambda c, p: {}, bad)


# ---------------------------------------------------------------- configuration
def _cfg(tmp_path, **kw):
    ca = tmp_path / "ca.pem"
    ca.write_text("x")
    d = dict(control_plane_url="https://cp.example:8443", state_dir=str(tmp_path / "s"), server_ca_file=str(ca))
    d.update(kw)
    return AgentConfig(**d)


def test_config_is_https_only_and_bounded(tmp_path):
    _cfg(tmp_path).validate()
    for kw in ({"control_plane_url": "http://cp.example"}, {"heartbeat_seconds": 1}, {"sync_seconds": 99999}, {"max_attempts": 0}, {"server_ca_file": str(tmp_path / "missing.pem")}):
        with pytest.raises(ValueError):
            _cfg(tmp_path, **kw).validate()


def test_reconnect_backoff_is_bounded_jittered_and_recovers_within_about_a_minute():
    from anaveshak_agent.agent import Agent
    waits = [Agent.backoff_seconds(n, "network", rnd=lambda a, b: 1.0) for n in range(1, 12)]
    assert waits[:4] == [10.0, 20.0, 40.0, 60.0] and max(waits) == 60.0, waits
    worst = max(Agent.backoff_seconds(n, "network", rnd=lambda a, b: b) for n in range(1, 50))
    assert worst <= 72.0, "even with maximum jitter a recovered link is noticed within ~72 s"
    samples = {round(Agent.backoff_seconds(8, "network"), 3) for _ in range(30)}
    assert len(samples) > 5 and all(48.0 <= s <= 72.0 for s in samples), "jitter spreads a fleet's reconnects"
    assert all(Agent.backoff_seconds(n, "auth", rnd=lambda a, b: 0.8) >= 300.0 for n in (1, 2, 9)), "a rejected identity never polls faster than every 5 minutes"
    assert Agent.backoff_seconds(1, "tls") <= 12.0 and Agent.backoff_seconds(1, "http") <= 12.0


def test_config_file_cannot_widen_policy(tmp_path):
    p = tmp_path / "agent.json"
    ca = tmp_path / "ca.pem"
    ca.write_text("x")
    p.write_text(json.dumps({"control_plane_url": "https://cp:1", "state_dir": str(tmp_path), "server_ca_file": str(ca), "allowed_capabilities": ["shell.exec"], "extra": {"x": 1}}))
    cfg = AgentConfig.load(str(p))
    assert not hasattr(cfg, "allowed_capabilities") and cfg.extra == {}


# ---------------------------------------------------------------- local policy engine
class Clock:
    def __init__(self):
        self.t = 1_800_000_000.0

    def __call__(self):
        return self.t


@pytest.fixture
def world(tmp_path):
    clock = Clock()
    signer = Signer.load(str(tmp_path / "fleet.pem"))
    store = StateStore(str(tmp_path / "state"))
    cat = load_catalog()
    pm = PolicyManager(store, AID, WS, signer.public_pem, cat, clock, ["linux"])
    return clock, signer, pm, cat


def pol_payload(clock, cat, **kw):
    entries = {c["capability_id"]: c for c in cat["capabilities"]}
    p = {"agent_id": AID, "workspace_id": WS, "policy_id": "p1", "policy_version": 1,
         "allowed_capabilities": [{"capability_id": "agent.self_test", "version": "1.0.0", "manifest_sha256": "a" * 64, "platforms": ["linux"]},
                                  {"capability_id": "net.reachability", "version": "1.0.0", "manifest_sha256": "b" * 64, "platforms": ["linux"]}],
         "limits": {"max_concurrent": 1, "max_timeout_seconds": 30, "max_output_bytes": 65536}, "intervals": {"heartbeat_seconds": 60, "sync_seconds": 60, "inventory_seconds": 3600},
         "network_allowlist": ["*.example.com", "10.0.0.0/24:443"], "config": {"log_level": "INFO", "update_channel": "stable", "allow_downgrade": False, "offline_grace_seconds": 0},
         "valid_from": clock() - 10, "valid_until": clock() + 3600, "digest": "d" * 64}
    p.update(kw)
    return p


def task_payload(pm, clock, **kw):
    pol = pm.current()
    t = {"task_id": "t1", "agent_id": AID, "workspace_id": WS, "capability_id": "agent.self_test", "capability_version": "1.0.0", "capability_sha256": "a" * 64, "params": {},
         "policy_id": pol["policy_id"], "policy_version": pol["policy_version"], "policy_digest": pol["digest"], "issued_at": clock(), "not_after": clock() + 300,
         "limits": {"timeout_seconds": 10, "max_output_bytes": 4096}}
    t.update(kw)
    return t


def test_policy_applies_only_when_signed_bound_fresh_and_within_limits(world):
    clock, signer, pm, cat = world
    rogue = Signer.load(os.path.join(os.path.dirname(pm.store.dir), "rogue.pem"))
    ok = sign_envelope(signer, "policy", pol_payload(clock, cat))
    cases = [
        (sign_envelope(rogue, "policy", pol_payload(clock, cat)), "unsigned"),
        (sign_envelope(signer, "policy", pol_payload(clock, cat, agent_id="other")), "different agent"),
        (sign_envelope(signer, "policy", pol_payload(clock, cat, workspace_id="other")), "different agent or workspace"),
        (sign_envelope(signer, "policy", pol_payload(clock, cat, valid_until=clock() - 1)), "expired"),
        (sign_envelope(signer, "policy", pol_payload(clock, cat, valid_from=clock() + 99999, valid_until=clock() + 999999)), "not valid yet"),
        (sign_envelope(signer, "policy", pol_payload(clock, cat, limits={"max_concurrent": 50, "max_timeout_seconds": 30, "max_output_bytes": 65536})), "exceed"),
        (sign_envelope(signer, "policy", pol_payload(clock, cat, allowed_capabilities=[{"capability_id": "shell.exec", "version": "1.0.0", "manifest_sha256": "a" * 64}])), "does not implement"),
        ({**ok, "payload": {**ok["payload"], "limits": {"max_concurrent": 5, "max_timeout_seconds": 120, "max_output_bytes": 1048576}}}, "unsigned"),   # tampered after signing
        ({**ok, "kind": "task"}, "unsigned"),                                                                                                               # wrong envelope kind
        ("not-an-envelope", "unsigned"),
    ]
    for env, why in cases:
        with pytest.raises(PolicyRejected, match=why):
            pm.apply(env)
        assert pm.current() is None, why
    pm.apply(ok)
    assert pm.current()["policy_id"] == "p1"


def test_policy_rollback_is_refused_and_expiry_stops_all_work(world):
    clock, signer, pm, cat = world
    pm.apply(sign_envelope(signer, "policy", pol_payload(clock, cat, policy_version=3)))
    with pytest.raises(PolicyRejected, match="rollback"):
        pm.apply(sign_envelope(signer, "policy", pol_payload(clock, cat, policy_version=2)))
    assert pm.current()["policy_version"] == 3
    env = sign_envelope(signer, "task", task_payload(pm, clock, not_after=clock() + 99999))
    pm.authorize_task(env, 0, [])
    clock.t += 7200                                                # policy expired while the control plane is unreachable
    assert pm.current() is None
    with pytest.raises(PolicyRejected, match="no valid policy"):   # a still-valid signed task is refused: no current policy, no work
        pm.authorize_task(env, 0, [])


def test_authorize_task_enforces_every_local_rule(world):
    clock, signer, pm, cat = world
    pm.apply(sign_envelope(signer, "policy", pol_payload(clock, cat)))
    rogue = Signer.load(os.path.join(os.path.dirname(pm.store.dir), "rogue.pem"))

    def attempt(signer_=signer, seen=(), open_tasks=0, **kw):
        return pm.authorize_task(sign_envelope(signer_, "task", task_payload(pm, clock, **kw)), open_tasks, list(seen))
    attempt()
    bad = [
        (dict(signer_=rogue), "unsigned"),
        (dict(agent_id="other"), "different agent"),
        (dict(workspace_id="other"), "different agent"),
        (dict(not_after=clock() - 1), "expired"),
        (dict(issued_at=clock() + 99999), "future"),
        (dict(seen=["t1"]), "replay"),
        (dict(policy_digest="e" * 64), "has not applied"),
        (dict(policy_version=9), "has not applied"),
        (dict(capability_id="host.os_inventory", capability_sha256="a" * 64), "does not allow"),
        (dict(capability_sha256="f" * 64), "does not allow"),
        (dict(capability_version="2.0.0"), "does not allow"),
        (dict(capability_id="shell.exec"), "does not allow"),
        (dict(params={"command": "id"}), "parameters rejected"),
        (dict(params="id"), "params must be an object"),
        (dict(open_tasks=1), "concurrency"),
        (dict(limits={"timeout_seconds": 0, "max_output_bytes": 4096}), "limits"),
        (dict(limits={}), "limits"),
    ]
    for kw, why in bad:
        with pytest.raises(PolicyRejected, match=why):
            attempt(**kw)
    net = dict(capability_id="net.reachability", capability_sha256="b" * 64)
    attempt(params={"host": "app.example.com", "port": 443}, **net)
    attempt(params={"host": "10.0.0.7", "port": 443}, **net)
    for host, port in (("evil.org", 443), ("10.0.0.7", 22), ("10.0.1.7", 443), ("example.com.evil.org", 443), ("169.254.169.254", 80)):
        with pytest.raises(PolicyRejected, match="allowlist"):
            attempt(params={"host": host, "port": port}, **net)


def test_linux_only_capability_is_refused_on_a_windows_agent_by_its_own_policy_engine(tmp_path):
    clock = Clock()
    signer = Signer.load(str(tmp_path / "fleet.pem"))
    cat = load_catalog()
    # every shipped capability now supports Windows, so narrow one to show the agent enforces its OWN catalog's platform list
    next(c for c in cat["capabilities"] if c["capability_id"] == "host.software_inventory")["platforms"] = ["linux", "container"]
    pm = PolicyManager(StateStore(str(tmp_path / "state")), AID, WS, signer.public_pem, cat, clock, ["windows"])
    caps = [{"capability_id": "host.software_inventory", "version": "1.0.0", "manifest_sha256": "c" * 64}, {"capability_id": "agent.self_test", "version": "1.0.0", "manifest_sha256": "a" * 64}]
    pm.apply(sign_envelope(signer, "policy", pol_payload(clock, cat, allowed_capabilities=caps)))
    pm.authorize_task(sign_envelope(signer, "task", task_payload(pm, clock)), 0, [])                      # portable capability: allowed
    with pytest.raises(PolicyRejected, match="does not support this platform"):
        pm.authorize_task(sign_envelope(signer, "task", task_payload(pm, clock, capability_id="host.software_inventory", capability_sha256="c" * 64, params={"limit": 5})), 0, [])


def test_effective_limits_are_the_minimum_of_task_policy_catalog_and_hard_caps(world):
    clock, signer, pm, cat = world
    pm.apply(sign_envelope(signer, "policy", pol_payload(clock, cat)))
    _, eff = pm.authorize_task(sign_envelope(signer, "task", task_payload(pm, clock, limits={"timeout_seconds": 9999, "max_output_bytes": 10 ** 9})), 0, [])
    assert eff["timeout_seconds"] <= 30 and eff["max_output_bytes"] <= 65536


def test_revocation_notice_must_be_signed_and_addressed_to_this_agent(world):
    clock, signer, pm, cat = world
    pm.apply(sign_envelope(signer, "policy", pol_payload(clock, cat)))
    rogue = Signer.load(os.path.join(os.path.dirname(pm.store.dir), "rogue.pem"))
    with pytest.raises(PolicyRejected):
        pm.revoke(sign_envelope(rogue, "policy_revocation", {"agent_id": AID, "policy_id": "p1"}))
    with pytest.raises(PolicyRejected):
        pm.revoke(sign_envelope(signer, "policy_revocation", {"agent_id": "other", "policy_id": "p1"}))
    assert pm.current() is not None
    assert pm.revoke(sign_envelope(signer, "policy_revocation", {"agent_id": AID, "policy_id": "p1"})) is True
    assert pm.current() is None


# ---------------------------------------------------------------- executor
def test_executor_bounds_output_cancellation_and_time():
    ctx = {"state_dir": "/tmp", "key_path": "/nonexistent", "cert_path": "/nonexistent", "ca_path": "/nonexistent", "now": time.time(), "server_skew": None}
    ok = execute("host.os_inventory", {}, ctx, timeout=60, max_output_bytes=65536)
    assert ok["status"] == "succeeded" and ok["output"]["system"]
    big = execute("host.os_inventory", {}, ctx, timeout=60, max_output_bytes=10)
    assert big["status"] == "failed" and "exceeds" in big["error"] and big["output"] == {}, "an oversized result is a failure, never a truncated success"
    can = execute("host.os_inventory", {}, ctx, timeout=60, max_output_bytes=65536, cancelled=lambda: True)
    assert can["status"] == "cancelled"
    slow = execute("host.os_inventory", {}, ctx, timeout=0.01, max_output_bytes=65536)
    assert slow["status"] == "failed" and "timed out" in slow["error"], "a timeout is never reported as success"
    unk = execute("shell.exec", {}, ctx, timeout=30, max_output_bytes=65536)
    assert unk["status"] == "failed"


# ---------------------------------------------------------------- capabilities are read-only and bounded
def test_capabilities_only_read_fixed_locations_and_return_plain_data(tmp_path):
    ctx = {"state_dir": str(tmp_path), "key_path": str(tmp_path / "k"), "cert_path": str(tmp_path / "c"), "ca_path": str(tmp_path / "ca"), "now": time.time(), "server_skew": 0.5}
    before = set(os.listdir(tmp_path))
    for cid in ("agent.self_test", "host.os_inventory", "host.software_inventory", "host.config_posture", "host.service_health", "security.control_check"):
        params = {"checks": ["ssh_root_login"]} if cid == "host.config_posture" else {"controls": ["aslr", "syn_cookies"]} if cid == "security.control_check" else {"process_name": "init"} if cid == "host.service_health" else {}
        try:
            out = caps.run_capability(cid, params, ctx)
        except Exception as exc:
            pytest.fail(f"{cid}: {type(exc).__name__}: {exc}")
        json.dumps(out)
    assert set(os.listdir(tmp_path)) == before, "capabilities leave nothing behind"
