"""Phase 5 measurements (not a pytest module; run: python tests/agentfleet/bench_5.py > docs/phase5/benchmarks.json).

Everything reported is MEASURED in this process on this machine, against the real code: real Ed25519/ECDSA, real SQLite database, real enrollment/CSR signing, real signed gateway requests, real agent
runtime, real spawned executor. Nothing is extrapolated. The fleet here is N_AGENTS enrolled agents in ONE process with an in-process network (no TLS, no sockets) on SQLite, so the numbers are a
regression baseline for THIS environment and say nothing about PostgreSQL, a network, TLS handshakes or production hardware. No capacity claim is derived from them."""
import asyncio
import base64
import json
import os
import platform
import resource
import shutil
import statistics
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path[:0] = [ROOT, os.path.join(ROOT, "agent")]
os.environ.setdefault("REDTEAM_ALLOW_LOOPBACK_ENDPOINTS", "true")
N_AGENTS = int(os.environ.get("BENCH_AGENTS", "20"))
ROUNDS = int(os.environ.get("BENCH_ROUNDS", "5"))

from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402

from anaveshak_agent.executor import execute  # noqa: E402
from anaveshak_agent.policy import PolicyManager  # noqa: E402
from anaveshak_agent.protocol import canonical, request_message  # noqa: E402
from anaveshak_agent.state import StateStore  # noqa: E402
from siorf.agentfleet.signing import sign_envelope  # noqa: E402
from siorf.campaigns.store import Signer  # noqa: E402


def pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(p / 100 * (len(xs) - 1))))]


def stats(xs, unit="ms"):
    return {"n": len(xs), "mean": round(statistics.mean(xs), 3), "p50": round(pct(xs, 50), 3), "p95": round(pct(xs, 95), 3), "max": round(max(xs), 3), "unit": unit}


def rate(n, seconds):
    return round(n / seconds, 1) if seconds > 0 else None


def io_baseline(tmp):
    """Raw storage latency of THIS environment. The agent fsyncs its state and SQLite fsyncs every commit, so these dominate several figures below; without this baseline they cannot be interpreted."""
    import sqlite3
    p = os.path.join(tmp, "fsync_probe")
    lat = []
    for _ in range(300):
        s = time.perf_counter(); fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC); os.write(fd, b"x" * 512); os.fsync(fd); os.close(fd); lat.append((time.perf_counter() - s) * 1000)
    c = sqlite3.connect(os.path.join(tmp, "probe.db")); c.execute("PRAGMA journal_mode=WAL"); c.execute("CREATE TABLE t(a)")
    cm = []
    for _ in range(300):
        s = time.perf_counter(); c.execute("INSERT INTO t VALUES (1)"); c.commit(); cm.append((time.perf_counter() - s) * 1000)
    c.close()
    return {"raw_write_plus_fsync": stats(lat), "sqlite_wal_commit": stats(cm),
            "note": "p95 is dominated by storage stalls of this Docker Desktop/WSL2 setup, not by the code under test: a heartbeat performs several commits, so multi-second tails in the idle-cycle figures are stacked stalls"}


def crypto(tmp):
    from anaveshak_agent.protocol import verify_envelope
    signer = Signer.load(os.path.join(tmp, "k.pem"))
    payload = {"task_id": "t", "agent_id": "a", "params": {}, "limits": {"timeout_seconds": 10}, "policy_digest": "d" * 64, "x": "y" * 300}
    t, v = [], []
    for _ in range(500):
        s = time.perf_counter(); env = sign_envelope(signer, "task", payload); t.append((time.perf_counter() - s) * 1000)
    for _ in range(500):
        s = time.perf_counter(); assert verify_envelope(signer.public_pem, env, "task"); v.append((time.perf_counter() - s) * 1000)
    key = ec.generate_private_key(ec.SECP256R1())
    msg = request_message("agent", 1.0, "POST", "/api/v1/agent-fleet/gateway/sync", b"x" * 2048)
    sg, vf = [], []
    pub = key.public_key()
    for _ in range(500):
        s = time.perf_counter(); sig = key.sign(msg, ec.ECDSA(hashes.SHA256())); sg.append((time.perf_counter() - s) * 1000)
        s = time.perf_counter(); pub.verify(sig, msg, ec.ECDSA(hashes.SHA256())); vf.append((time.perf_counter() - s) * 1000)
    return {"control_plane_sign_task_envelope_ed25519": stats(t), "agent_verify_task_envelope_ed25519": stats(v), "agent_sign_request_ecdsa_p256": stats(sg), "control_plane_verify_request_ecdsa_p256": stats(vf)}


def policy_check(tmp):
    from siorf.agentfleet.base import load_catalog
    signer = Signer.load(os.path.join(tmp, "k2.pem"))
    cat = load_catalog()
    clock = lambda: 1_800_000_000.0  # noqa: E731
    pm = PolicyManager(StateStore(os.path.join(tmp, "pol")), "a", "w", signer.public_pem, cat, clock, ["linux"])
    pol = {"agent_id": "a", "workspace_id": "w", "policy_id": "p", "policy_version": 1, "allowed_capabilities": [{"capability_id": "agent.self_test", "version": "1.0.0", "manifest_sha256": "a" * 64}],
           "limits": {"max_concurrent": 2, "max_timeout_seconds": 60, "max_output_bytes": 65536}, "intervals": {"heartbeat_seconds": 60, "sync_seconds": 60, "inventory_seconds": 3600}, "network_allowlist": [],
           "config": {"update_channel": "stable", "allow_downgrade": False}, "valid_from": clock() - 1, "valid_until": clock() + 3600, "digest": "d" * 64}
    env = sign_envelope(signer, "policy", pol)
    applies = []
    for _ in range(300):
        s = time.perf_counter(); pm.apply(env); applies.append((time.perf_counter() - s) * 1000)
    task = sign_envelope(signer, "task", {"task_id": "t", "agent_id": "a", "workspace_id": "w", "capability_id": "agent.self_test", "capability_version": "1.0.0", "capability_sha256": "a" * 64, "params": {}, "policy_id": "p",
                                          "policy_version": 1, "policy_digest": "d" * 64, "issued_at": clock(), "not_after": clock() + 300, "limits": {"timeout_seconds": 10, "max_output_bytes": 4096}})
    ts = []
    for _ in range(500):
        s = time.perf_counter(); pm.authorize_task(task, 0, []); ts.append((time.perf_counter() - s) * 1000)
    return {"agent_apply_signed_policy_incl_disk_write": stats(applies), "agent_full_local_task_authorization": stats(ts)}


def executor_overhead(tmp):
    ctx = {"state_dir": tmp, "key_path": "/nonexistent", "cert_path": "/nonexistent", "ca_path": "/nonexistent", "now": time.time(), "server_skew": None}
    ws = []
    for _ in range(15):
        s = time.perf_counter(); r = execute("host.os_inventory", {}, ctx, timeout=60, max_output_bytes=65536); ws.append((time.perf_counter() - s) * 1000); assert r["status"] == "succeeded"
    return {"isolated_executor_spawn_and_run_os_inventory": stats(ws)}


async def mkworld(tmp):
    from tests.agentfleet.conftest import Keys, register_catalog
    from tests.campaigns.conftest import Clock
    from tests.intelligence.helpers import AuditSink, add_workspace, make_sources
    from tests.redteam_ops.conftest import build_world
    from siorf.agentfleet.service import FleetService
    from siorf.campaigns.agents import AgentCA
    from siorf.campaigns.service import CampaignService
    from siorf.campaigns.store import LocalStore
    from siorf.reasoning.service import ReasoningService
    from siorf.redteam_ops.service import OpsService
    from siorf.storage.database import Database
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    os.makedirs(tmp, exist_ok=True)
    d = Database(os.path.join(tmp, "b.db")); await d.connect()
    await make_sources(d)
    await d.execute("CREATE TABLE IF NOT EXISTS refresh_tokens (token TEXT PRIMARY KEY, user_id TEXT, expires_at INTEGER, created_at INTEGER)")
    await d.execute("CREATE TABLE IF NOT EXISTS user_sessions (session_id TEXT PRIMARY KEY, user_id TEXT, ip_address TEXT, user_agent TEXT, created_at REAL, last_activity REAL, expires_at REAL)")
    await add_workspace(d, "w1")
    for uid in ("lead", "op", "appr1", "appr2", "obs"):
        await d.execute("INSERT INTO users (user_id,username,password_hash,role,active,metadata,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?)", (uid, uid, "x", "viewer" if uid == "obs" else "operator", 1, "{}", 1.0, 1.0))
        await d.execute("INSERT INTO workspace_members (workspace_id,user_id,role,joined_at) VALUES (?,?,?,?)", ("w1", uid, "analyst", 1.0))
    await ReasoningService(d, audit=AuditSink()).ensure_schema()
    clock = Clock()
    cg = CampaignService(d, store=LocalStore(os.path.join(tmp, "blobs")), signer=Signer(Ed25519PrivateKey.generate()), ca=AgentCA.load(os.path.join(tmp, "ca")), audit=AuditSink(), clock=clock)
    await cg.ensure_schema()
    ops = OpsService(cg)
    fl = FleetService(ops, Signer.load(os.path.join(tmp, "fleet.pem")))
    await fl.ensure_schema()
    w = await build_world(cg, ops, clock, "w1")
    from tests.campaigns.conftest import LEAD as _LEAD
    big = await ops.register_endpoint("w1", _LEAD, w.ctl["controller_id"], "ep-bench", "https", "gw2.example.com", 8443, None, ["10.0.0.0/24"], {"max_token_ttl_seconds": 3600}, 500)   # the fixture endpoint admits 5 connections (enforced, correctly)
    w.ep = await ops.activate_endpoint("w1", _LEAD, big["endpoint_id"])
    keys = Keys()
    await register_catalog(fl, "w1", keys)
    return d, cg, ops, fl, clock, w, keys


async def single_agent(tmp):
    from tests.agentfleet.conftest import Harness, policy_body
    from tests.campaigns.conftest import LEAD, OP
    d, cg, ops, fl, clock, w, keys = await mkworld(os.path.join(tmp, "single"))
    pol = await fl.create_policy("w1", LEAD, w.cid, "bench", policy_body(), 30)
    await fl.assign_policy("w1", LEAD, pol["policy_id"])
    h = Harness(__import__("pathlib").Path(tmp), asyncio.get_running_loop(), fl, ops, clock)
    ag, aid = await h.enrolled_agent(w)
    await h.cycle(ag)
    idle = []
    for _ in range(100):
        clock.advance(30)
        s = time.perf_counter(); await asyncio.to_thread(ag.run_once); idle.append((time.perf_counter() - s) * 1000)
    create, e2e = [], []
    for _ in range(20):
        s = time.perf_counter()
        t = await fl.create_task("w1", OP, aid, "agent.self_test", {})
        create.append((time.perf_counter() - s) * 1000)
        await h.cycle(ag)
        e2e.append((time.perf_counter() - s) * 1000)
        assert (await fl.get_task("w1", OP, t["task_id"]))["status"] == "succeeded"
    s = time.perf_counter(); await fl.overview("w1", LEAD); ov = (time.perf_counter() - s) * 1000
    s = time.perf_counter(); await fl.list_fleet("w1", LEAD); lf = (time.perf_counter() - s) * 1000
    return {"idle_agent_cycle_heartbeat_plus_sync_incl_signing_and_db": stats(idle), "create_task_authorization_and_insert": stats(create),
            "task_create_to_result_stored_one_agent_two_cycles_incl_spawn": stats(e2e), "overview_query_one_agent_ms": round(ov, 3), "list_fleet_one_agent_ms": round(lf, 3)}


async def fleet_scale(tmp):
    """N_AGENTS really enrolled agents (own keys, CA-signed certificates, signed requests) exercising the real service layer concurrently."""
    from tests.agentfleet.conftest import policy_body
    from tests.campaigns.conftest import LEAD, OP
    from tests.reasoning.conftest import put_asset
    from tests.redteam_ops.conftest import beat
    from tests.campaigns.test_identity_agents_report import make_agent_key
    import hashlib
    d, cg, ops, fl, clock, w, keys = await mkworld(os.path.join(tmp, "scale"))
    out = {"agents": N_AGENTS, "rounds": ROUNDS}
    # ---- enrollment throughput (token issue + CSR signing + certificate mirroring + audit), sequential: the real enroll path
    agents = []
    times = []
    t0 = time.perf_counter()
    for i in range(N_AGENTS):
        aid_asset = f"bench-asset-{i}"
        await put_asset(d, "w1", aid_asset, "host", f"b{i}.example.com", f"b{i}.example.com")
        s = time.perf_counter()
        e = await ops.create_enrollment("w1", LEAD, w.cid, w.ctl["controller_id"], aid_asset, f"bench-{i}", w.ep["endpoint_id"], 900)
        key, csr = make_agent_key()
        res = await ops.enroll_agent(e["enrollment_token"], csr, f"h{i}", "linux", "1.0.0", "x86_64", "10.0.0.5")
        times.append((time.perf_counter() - s) * 1000)
        agents.append({"agent_id": res["agent_id"], "key": key})
    out["enrollment"] = {"per_agent_issue_token_plus_enroll": stats(times), "agents_per_second_sequential": rate(N_AGENTS, time.perf_counter() - t0)}
    # ---- heartbeat ingestion (signed, replay-protected, writes health + session + chain event), sequential and concurrent
    s = time.perf_counter(); n = 0
    for a in agents:
        await beat(ops, a["key"], a["agent_id"], advance=10.0); n += 1
    out["heartbeat_ingestion"] = {"sequential_per_second": rate(n, time.perf_counter() - s)}
    # ---- policy distribution: assignment to N agents, then each agent's first signed sync returns the policy envelope
    pol = await fl.create_policy("w1", LEAD, w.cid, "bench", policy_body(), 30)
    await fl.assign_policy("w1", LEAD, pol["policy_id"])

    def signed(a, body: dict, path="/api/v1/agent-fleet/gateway/sync", method="POST"):
        raw = canonical(body)
        ts = float(clock())
        sig = base64.b64encode(a["key"].sign(request_message(a["agent_id"], ts, method, path, raw), ec.ECDSA(hashes.SHA256()))).decode()
        return a["agent_id"], ts, sig, method, path, raw

    async def one_sync(a, state):
        aid, ts, sig, method, path, raw = signed(a, {"state": state})
        s = time.perf_counter()
        ag, cert = await fl.authenticate(aid, ts, sig, method, path, raw, "10.0.0.5")
        resp = await fl.sync(ag, cert, {"state": state}, "10.0.0.5")
        return (time.perf_counter() - s) * 1000, resp
    s = time.perf_counter()
    first = [await one_sync(a, {"platform": "linux", "agent_version": "1.0.0", "release_version": "1.0.0"}) for a in agents]
    pol_wall = time.perf_counter() - s
    assert all(r["policy"] for _, r in first), "every agent was handed the signed policy"
    out["policy_distribution"] = {"signed_policy_returned_to_all_agents_sequential_seconds": round(pol_wall, 3), "per_agent_sync_returning_policy": stats([t for t, _ in first])}
    states = {a["agent_id"]: {"platform": "linux", "agent_version": "1.0.0", "release_version": "1.0.0", "policy_id": r["policy"]["payload"]["policy_id"], "policy_version": 1, "policy_digest": r["policy"]["payload"]["digest"],
                               "policy_valid_until": r["policy"]["payload"]["valid_until"]} for a, (_, r) in zip(agents, first)}
    # ---- concurrent agent connections: N agents syncing at the same time, ROUNDS rounds (idle: no policy re-send, no tasks)
    lat, round_walls = [], []
    for _ in range(ROUNDS):
        clock.advance(30)
        s = time.perf_counter()
        res = await asyncio.gather(*[one_sync(a, states[a["agent_id"]]) for a in agents])
        round_walls.append(time.perf_counter() - s)
        lat += [t for t, _ in res]
    out["concurrent_sync"] = {"agents_syncing_at_once": N_AGENTS, "per_request_latency_under_that_concurrency": stats(lat), "round_wall_seconds": stats([x * 1000 for x in round_walls]), "syncs_per_second": rate(N_AGENTS * ROUNDS, sum(round_walls))}
    # ---- diagnostic scheduling: create a task for every agent, then deliver them all via sync
    s = time.perf_counter()
    for a in agents:
        await fl.create_task("w1", OP, a["agent_id"], "agent.self_test", {})
    sched = time.perf_counter() - s
    clock.advance(30)
    s = time.perf_counter()
    res = await asyncio.gather(*[one_sync(a, states[a["agent_id"]]) for a in agents])
    deliv = time.perf_counter() - s
    assert sum(len(r["tasks"]) for _, r in res) == N_AGENTS
    out["diagnostic_scheduling"] = {"create_authorized_tasks_per_second": rate(N_AGENTS, sched), "deliver_signed_tasks_to_all_agents_concurrent_seconds": round(deliv, 3)}
    # ---- update distribution: offer to every agent + artifact download to every agent
    from siorf.agentfleet.signing import canonical as scanon, sha256_hex
    from tests.agentfleet.conftest import sign_b64
    blob = os.urandom(1_000_000)
    man = fl.release_manifest("1.1.0", "stable", "linux", sha256_hex(blob), len(blob), None)
    rel = await fl.register_release("w1", LEAD, "1.1.0", "stable", "linux", blob, sign_b64(keys.rel_key, scanon(man)), "rel-pub")
    s = time.perf_counter()
    dep = await fl.create_deployment("w1", LEAD, rel["release_id"], w.cid, "bench", [100])
    create_dep = time.perf_counter() - s
    clock.advance(30)
    s = time.perf_counter()
    res = await asyncio.gather(*[one_sync(a, states[a["agent_id"]]) for a in agents])
    offers = time.perf_counter() - s
    got = sum(1 for _, r in res if r["update"])
    dl = []
    for a, (_, r) in zip(agents, res):
        if not r["update"]:
            continue
        ag = await d.fetchone("SELECT * FROM ro_agents WHERE agent_id=?", (a["agent_id"],))
        s = time.perf_counter(); art = await fl.release_artifact_for("w1", ag, rel["release_id"]); dl.append((time.perf_counter() - s) * 1000)
        assert hashlib.sha256(art["data"]).hexdigest() == man["artifact_sha256"]
    out["update_distribution"] = {"deployment_creation_with_targets_ms": round(create_dep * 1000, 2), "offers_returned": got, "offer_round_concurrent_seconds": round(offers, 3), "artifact_1MB_serve_and_digest_check": stats(dl) if dl else None,
                                  "note": "in-process: excludes network transfer and TLS"}
    # ---- revocation propagation (control-plane side): revoke every agent, then each next call is refused
    s = time.perf_counter()
    for a in agents:
        await fl.revoke_agent("w1", LEAD, a["agent_id"], "bench")
    rev = time.perf_counter() - s
    refused = 0
    for a in agents:
        clock.advance(1)
        try:
            await one_sync(a, states[a["agent_id"]])
        except Exception:
            refused += 1
    out["revocation"] = {"revoke_agent_per_second": rate(N_AGENTS, rev), "agents_refused_on_next_call": f"{refused}/{N_AGENTS}", "control_plane_propagation": "immediate (the next authenticate reads the revoked state from the same database); end-to-end seconds incl. the agent's poll interval are in docs/phase5/e2e_result.json"}
    return out


def main():
    tmp = tempfile.mkdtemp(prefix="p5bench")
    try:
        before = resource.getrusage(resource.RUSAGE_SELF)
        out = {"environment": {"python": platform.python_version(), "platform": platform.platform(), "cpu_count": os.cpu_count(), "database": "SQLite (aiosqlite), single process", "network": "in-process (no TLS, no socket)",
                               "note": "Docker Desktop on Windows 11; numbers are a baseline for this environment only. No PostgreSQL, network or TLS throughput was measured and no capacity is claimed."}}
        out["io_baseline_this_environment"] = io_baseline(tmp)
        out["crypto"] = crypto(tmp)
        out["agent_local_policy"] = policy_check(tmp)
        out["executor"] = executor_overhead(tmp)
        out["control_plane_single_agent"] = asyncio.run(single_agent(tmp))
        out["fleet"] = asyncio.run(fleet_scale(tmp))
        after = resource.getrusage(resource.RUSAGE_SELF)
        out["process"] = {"peak_rss_mb_of_this_benchmark_process_including_test_harness_and_control_plane": round(after.ru_maxrss / 1024, 1), "cpu_user_s": round(after.ru_utime - before.ru_utime, 2),
                          "note": "one process holding the control plane, N agents' keys and the harness: NOT the agent's footprint (agent footprint: docs/phase5/e2e_agent_stats.json, taken from docker stats of the real agent container)"}
        print(json.dumps(out, indent=2))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
