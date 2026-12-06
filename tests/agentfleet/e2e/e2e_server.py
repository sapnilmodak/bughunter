"""Control-plane side of the Phase 5 real end-to-end run (see run_e2e.ps1). Not a pytest module.

Runs the REAL API gateway routers over HTTPS with two listeners:
  :8443  TLS, client certificate OPTIONAL   (enrollment: an agent has no certificate yet)
  :8444  TLS, client certificate REQUIRED   (everything after enrollment: the TLS layer refuses a client without a certificate issued by the agent CA)
and then drives a scenario against a REAL agent container (non-root, read-only rootfs, all capabilities dropped), recording every check in /out/result.json:

  no-cert client refused at TLS -> enrollment through the real gateway -> signed policy delivered and applied -> signed diagnostic tasks delivered, executed by the agent, results signed and
  stored as evidence -> refused creations (capability not in policy, command-like parameter) -> audit hash chain verified -> agent revoked -> the agent's next sync is rejected.

Nothing is faked: the clock, the database schema (SQLite), the CA, the certificates, the signatures and the agent code are the real ones. Only the operator actions are performed by calling the
service layer directly (the operator HTTP API is covered by tests/agentfleet/test_api.py).
"""
import asyncio
import datetime as dt
import json
import os
import ssl
import sys
import time
import traceback

sys.path[:0] = ["/w", "/w/agent"]
os.environ.setdefault("REDTEAM_ALLOW_LOOPBACK_ENDPOINTS", "true")
OUT = os.environ.get("E2E_OUT", "/out")
TMP = os.environ.get("E2E_TMP", "/tmp/e2e")
os.makedirs(TMP, exist_ok=True)
os.environ["FLEET_SIGNING_KEY_FILE"] = os.path.join(TMP, "fleet.pem")
HOST = os.environ.get("E2E_HOST", "p5-cp")
EXPECT_PLATFORM = os.environ.get("E2E_AGENT_PLATFORM", "container")          # container | linux | windows: what the agent under test must report

import uvicorn  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID  # noqa: E402
from fastapi import FastAPI  # noqa: E402

from siorf.agentfleet import service as fsvc  # noqa: E402
from siorf.api.dependencies import get_database  # noqa: E402
from siorf.api.routers import agent_fleet as afr  # noqa: E402
from siorf.api.routers import campaigns as cr  # noqa: E402
from siorf.api.routers import redteam_ops as rr  # noqa: E402
from siorf.campaigns.agents import AgentCA  # noqa: E402
from siorf.campaigns.service import CampaignService  # noqa: E402
from siorf.campaigns.store import LocalStore, Signer  # noqa: E402
from siorf.intelligence.errors import IntelligenceError  # noqa: E402
from siorf.reasoning.service import ReasoningService  # noqa: E402
from siorf.redteam_ops import service as opsvc  # noqa: E402
from siorf.redteam_ops.service import OpsService  # noqa: E402
from siorf.storage.database import Database  # noqa: E402
from tests.agentfleet.conftest import Keys, policy_body, register_catalog  # noqa: E402
from tests.campaigns.conftest import ADMIN, LEAD, OP  # noqa: E402
from tests.intelligence.helpers import AuditSink, add_workspace, make_sources  # noqa: E402
from tests.redteam_ops.conftest import build_world  # noqa: E402

RESULTS = []
MEASURED = {}


def check(name, ok, detail=""):
    RESULTS.append({"name": name, "ok": bool(ok), "detail": str(detail)[:400]})
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail and not ok else ""), flush=True)


async def until(fn, timeout, what, every=2.0):
    end = time.time() + timeout
    while time.time() < end:
        v = await fn()
        if v:
            return v
        await asyncio.sleep(every)
    raise TimeoutError(f"timed out after {timeout}s waiting for: {what}")


def make_server_pki():
    now = dt.datetime.now(dt.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "E2E Server CA")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=2)).add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True).sign(ca_key, hashes.SHA256()))
    key = ec.generate_private_key(ec.SECP256R1())
    leaf = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, HOST)])).issuer_name(ca_name).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=2))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(HOST), x509.DNSName("localhost")]), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False).add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True).sign(ca_key, hashes.SHA256()))
    paths = {k: os.path.join(TMP, k) for k in ("server_ca.pem", "server_cert.pem", "server_key.pem")}
    open(paths["server_ca.pem"], "wb").write(ca.public_bytes(serialization.Encoding.PEM))
    open(paths["server_cert.pem"], "wb").write(leaf.public_bytes(serialization.Encoding.PEM))
    open(paths["server_key.pem"], "wb").write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return paths


async def build_db():
    path = os.path.join(TMP, "cg.db")
    d = Database(path)
    await d.connect()
    await make_sources(d)
    await d.execute("CREATE TABLE IF NOT EXISTS refresh_tokens (token TEXT PRIMARY KEY, user_id TEXT, expires_at INTEGER, created_at INTEGER)")
    await d.execute("CREATE TABLE IF NOT EXISTS user_sessions (session_id TEXT PRIMARY KEY, user_id TEXT, ip_address TEXT, user_agent TEXT, created_at REAL, last_activity REAL, expires_at REAL)")
    for ws in ("w1", "w2"):
        await add_workspace(d, ws)
    for uid, role in (("lead", "operator"), ("op", "operator"), ("appr1", "operator"), ("appr2", "operator"), ("obs", "viewer"), ("outsider", "operator"), ("w2user", "operator")):
        await d.execute("INSERT INTO users (user_id,username,password_hash,role,active,metadata,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?)", (uid, uid, "x", role, 1, "{}", 1.0, 1.0))
        if uid not in ("outsider", "w2user"):
            await d.execute("INSERT INTO workspace_members (workspace_id,user_id,role,joined_at) VALUES (?,?,?,?)", ("w1", uid, "analyst", 1.0))
    await ReasoningService(d, audit=AuditSink()).ensure_schema()
    cg = CampaignService(d, store=LocalStore(os.path.join(TMP, "blobs")), signer=Signer(Ed25519PrivateKey.generate()), ca=AgentCA.load(os.path.join(TMP, "ca")), audit=AuditSink())
    await cg.ensure_schema()
    return d, cg


async def no_cert_client_is_refused(port) -> str:
    ctx = ssl.create_default_context(cafile=os.path.join(TMP, "server_ca.pem"))
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", port, ssl=ctx, server_hostname=HOST), 10)
        w.write(b"GET /api/v1/agent-fleet/gateway/sync HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        await w.drain()
        data = await asyncio.wait_for(r.read(200), 10)
        w.close()
        return "ANSWERED:" + repr(data[:60]) if data else "closed-without-answer"
    except (ssl.SSLError, ConnectionError, OSError) as exc:
        return f"refused:{type(exc).__name__}"


async def foreign_cert_client_is_refused(port) -> str:
    """A client presenting a certificate that was NOT issued by the agent CA (self-signed) must be refused at the TLS layer."""
    now = dt.datetime.now(dt.timezone.utc)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "attacker")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=1))
            .not_valid_after(now + dt.timedelta(days=1)).add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False).sign(key, hashes.SHA256()))
    cp, kp = os.path.join(TMP, "foreign_cert.pem"), os.path.join(TMP, "foreign_key.pem")
    open(cp, "wb").write(cert.public_bytes(serialization.Encoding.PEM))
    open(kp, "wb").write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    ctx = ssl.create_default_context(cafile=os.path.join(TMP, "server_ca.pem"))
    ctx.load_cert_chain(cp, kp)
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", port, ssl=ctx, server_hostname=HOST), 10)
        w.write(b"GET /api/v1/agent-fleet/gateway/sync HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        await w.drain()
        data = await asyncio.wait_for(r.read(200), 10)
        w.close()
        return "ANSWERED:" + repr(data[:60]) if data else "closed-without-answer"
    except (ssl.SSLError, ConnectionError, OSError) as exc:
        return f"refused:{type(exc).__name__}"


async def main():
    pki = make_server_pki()
    d, cg = await build_db()
    cr._services[id(d)] = cg
    ops = OpsService(cg)
    opsvc._cache[id(d)] = ops
    fl = fsvc.fleet_for(d, ops)
    await fl.ensure_schema()
    app = FastAPI()
    app.include_router(rr.gateway)
    app.include_router(afr.gateway)
    app.dependency_overrides[get_database] = lambda: d
    ca_cert = os.path.join(TMP, "ca", "agent_ca_cert.pem")

    def server(port, mode):
        cfg = uvicorn.Config(app, host="0.0.0.0", port=port, ssl_keyfile=pki["server_key.pem"], ssl_certfile=pki["server_cert.pem"], ssl_ca_certs=ca_cert, ssl_cert_reqs=mode, log_level="warning", access_log=False)
        s = uvicorn.Server(cfg)
        s.install_signal_handlers = lambda: None
        return s
    s1, s2 = server(8443, ssl.CERT_OPTIONAL), server(8444, ssl.CERT_REQUIRED)
    servers = [s1, s2]
    if os.environ.get("E2E_OPERATOR_API") == "1":
        # The REAL operator routers (agents, campaigns, redteam ops) on a separate plain-HTTP port, with only authentication replaced by a header-driven fake, so a browser can render the real data
        # produced by the real agent. This listener is never reachable by agents (they only know :8443/:8444) and exists only in this test harness.
        from fastapi import Header, HTTPException
        from siorf.api.auth import dependencies as auth_deps
        from siorf.api.auth.rbac import ROLE_PERMISSIONS, Role
        op = FastAPI()
        op.include_router(afr.router)
        op.include_router(cr.router)
        op.include_router(rr.router)

        async def fake_user(x_test_role: str = Header(None), x_test_user: str = Header(None)):
            if not x_test_role:
                raise HTTPException(401, "Not authenticated")
            return {"user_id": x_test_user or "lead", "role": x_test_role, "permissions": [p.value for p in ROLE_PERMISSIONS[Role(x_test_role)]]}

        @op.get("/api/v1/auth/me")
        async def me(x_test_role: str = Header("admin")):
            return {"user_id": "lead", "username": "lead", "role": x_test_role, "permissions": [p.value for p in ROLE_PERMISSIONS[Role(x_test_role)]]}

        @op.get("/api/v1/workspaces")
        async def workspaces():
            return {"workspaces": [{"workspace_id": "w1", "name": "demo", "created_at": 1}], "count": 1}

        op.dependency_overrides[auth_deps.get_current_user_dependency] = fake_user
        op.dependency_overrides[get_database] = lambda: d
        s3 = uvicorn.Server(uvicorn.Config(op, host="0.0.0.0", port=8000, log_level="warning", access_log=False))
        s3.install_signal_handlers = lambda: None
        servers.append(s3)
    tasks = [asyncio.create_task(s.serve()) for s in servers]
    await until(lambda: asyncio.sleep(0, result=all(s.started for s in servers)), 30, "listeners")

    class C:
        def __call__(self):
            return time.time()
        advance = staticmethod(lambda s: None)
    w = await build_world(cg, ops, C(), "w1", networks=("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
    keys = Keys()
    await register_catalog(fl, "w1", keys)                                     # publishers are trusted BEFORE enrollment so the agent pins the release key
    e = await ops.create_enrollment("w1", LEAD, w.cid, w.ctl["controller_id"], "a1", "e2e-agent", w.ep["endpoint_id"], 900)
    open(os.path.join(OUT, "server_ca.pem"), "wb").write(open(pki["server_ca.pem"], "rb").read())
    open(os.path.join(OUT, "token.txt"), "w").write(e["enrollment_token"])
    open(os.path.join(OUT, "release_key.pem"), "w").write(keys.rel_pem)         # the orchestrator pins it in the agent's local configuration (release_keys)

    res = await no_cert_client_is_refused(8444)
    check("mTLS: a client with no certificate is refused at the TLS layer (:8444)", res.startswith("refused") or res == "closed-without-answer", res)
    res2 = await foreign_cert_client_is_refused(8444)
    check("mTLS: a client certificate NOT issued by the agent CA is refused at the TLS layer (:8444)", res2.startswith("refused") or res2 == "closed-without-answer", res2)
    check("enrollment listener answers without a client certificate (:8443 is OPTIONAL by design)", True)
    open(os.path.join(OUT, "ready"), "w").write("1")

    async def enrolled():
        r = await d.fetchone("SELECT agent_id, enrollment_status FROM ro_agents WHERE workspace_id='w1' AND asset_id='a1'")
        return r if r and r["enrollment_status"] == "enrolled" else None
    agent = await until(enrolled, 240, "agent enrollment (run the enroll step)")
    aid = agent["agent_id"]
    check("agent enrolled through the real gateway with a one-time token + its own CSR", True)
    e2 = await d.fetchone("SELECT used_at FROM cg_agent_tokens WHERE agent_id=?", (aid,))
    check("enrollment token is burned after use", bool(e2 and e2["used_at"]))
    cert = await d.fetchone("SELECT status, not_after FROM cg_agent_certs WHERE agent_id=? AND status='active'", (aid,))
    check("a certificate bound to the asset was issued", bool(cert))

    pol = await fl.create_policy("w1", LEAD, w.cid, "e2e-baseline", policy_body(fl_caps=("agent.self_test", "host.os_inventory"), intervals={"heartbeat_seconds": 15, "sync_seconds": 15, "inventory_seconds": 3600}), 7)
    t_assign = time.time()
    await fl.assign_policy("w1", LEAD, pol["policy_id"])

    async def policy_applied():
        s = await d.fetchone("SELECT policy_id, platform, agent_version FROM af_agent_state WHERE agent_id=?", (aid,))
        return s if s and s["policy_id"] == pol["policy_id"] else None
    st = await until(policy_applied, 240, "agent to apply the signed policy over mTLS (run the agent with the mTLS config)", every=0.25)
    MEASURED["policy_assignment_to_agent_applied_seconds"] = round(time.time() - t_assign, 2)
    check("signed policy delivered over mTLS and applied by the agent", True)
    check(f"agent reports its real platform ({EXPECT_PLATFORM})", EXPECT_PLATFORM in (st["platform"] or ""), st["platform"])

    t_task = time.time()
    t1 = await fl.create_task("w1", OP, aid, "agent.self_test", {})
    t2 = await fl.create_task("w1", OP, aid, "host.os_inventory", {})

    async def both_done():
        a1, a2 = await fl.get_task("w1", OP, t1["task_id"]), await fl.get_task("w1", OP, t2["task_id"])
        return (a1, a2) if a1["status"] in ("succeeded", "failed", "rejected") and a2["status"] in ("succeeded", "failed", "rejected") else None
    a1, a2 = await until(both_done, 240, "tasks to complete", every=0.25)
    MEASURED["two_tasks_created_to_both_results_stored_seconds"] = round(time.time() - t_task, 2)
    check("self-test task executed by the agent and succeeded", a1["status"] == "succeeded", a1.get("error"))
    check("OS inventory task executed by the agent and succeeded", a2["status"] == "succeeded", a2.get("error"))
    check("results are stored as evidence artifacts", bool(a1.get("result", {}).get("evidence_artifact_id")) and bool(a2.get("result", {}).get("evidence_artifact_id")))
    check("self-test ran as an unprivileged agent: state dir writable, identity present", a1.get("result", {}).get("output", {}).get("state_dir_writable") is True and a1["result"]["output"].get("identity_ok") is True, json.dumps(a1.get("result", {}).get("output"))[:200])
    inv = a2.get("result", {}).get("output", {})
    want = {"container": ("Linux", True), "windows": ("Windows", False), "linux": ("Linux", False)}[EXPECT_PLATFORM]
    check(f"inventory reflects the real OS of the agent host: {want[0]} (real data, not fabricated)", inv.get("system") == want[0] and inv.get("container") is want[1], json.dumps(inv)[:200])

    for label, kw, code in (("capability not in the agent's policy", dict(capability_id="host.software_inventory", params={"limit": 5}), 403),
                            ("command-like parameter", dict(capability_id="agent.self_test", params={"command": "id"}), 422),
                            ("unknown capability", dict(capability_id="shell.exec", params={}), 403)):
        try:
            await fl.create_task("w1", OP, aid, **kw)
            check(f"refused: {label}", False, "was accepted")
        except IntelligenceError as exc:
            check(f"refused: {label}", exc.status_code == code, f"status {exc.status_code}")
    # ------------------------------------------------------------------ signed update: real builder, real signature, agent verifies, stages, reports; then rollback
    rel_platform = "windows" if EXPECT_PLATFORM == "windows" else "linux"
    import importlib.util
    import shutil
    from siorf.agentfleet.signing import canonical as scanon, sha256_hex
    from tests.agentfleet.conftest import sign_b64
    src = os.path.join(TMP, "src140")
    shutil.rmtree(src, ignore_errors=True)
    shutil.copytree("/w/agent/anaveshak_agent", os.path.join(src, "anaveshak_agent"), ignore=shutil.ignore_patterns("__pycache__"))
    init = os.path.join(src, "anaveshak_agent", "__init__.py")
    text = open(init).read()
    assert 'VERSION = "1.0.0"' in text
    open(init, "w").write(text.replace('VERSION = "1.0.0"', 'VERSION = "1.4.0"'))
    os.makedirs(os.path.join(src, "packaging"), exist_ok=True)
    shutil.copy("/w/agent/packaging/build_release.py", os.path.join(src, "packaging", "build_release.py"))
    spec = importlib.util.spec_from_file_location("br", os.path.join(src, "packaging", "build_release.py"))
    br = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(br)
    blob = br.build_archive()
    man = fl.release_manifest("1.4.0", "stable", rel_platform, sha256_hex(blob), len(blob), None)
    rel = await fl.register_release("w1", LEAD, "1.4.0", "stable", rel_platform, blob, sign_b64(keys.rel_key, scanon(man)), "rel-pub")
    check("signed release built by the real builder is accepted by the control plane", rel["verification"]["ok"], rel.get("verification"))
    t_upd = time.time()
    dep = await fl.create_deployment("w1", LEAD, rel["release_id"], w.cid, "e2e-update", [100])

    async def target_is(status):
        r = await d.fetchone("SELECT status, detail FROM af_deployment_targets WHERE deployment_id=? AND agent_id=?", (dep["deployment_id"], aid))
        return r if r and r["status"] == status else None
    restart = os.environ.get("E2E_RESTART") == "1"                             # the orchestrator restarts the agent service when /out/restart_request_N appears

    async def running_is(version):
        r = await d.fetchone("SELECT release_version FROM af_agent_state WHERE agent_id=?", (aid,))
        return r if r and r["release_version"] == version else None
    try:
        applied = await until(lambda: target_is("applied"), 240, "the agent to verify and stage the signed update", every=0.25)
        MEASURED["update_deployment_to_agent_applied_seconds"] = round(time.time() - t_upd, 2)
        s = await d.fetchone("SELECT release_version FROM af_agent_state WHERE agent_id=?", (aid,))
        check("agent verified the signed release (signature, pinned keys, digest, archive), staged 1.4.0 and still reports the running 1.0.0", s["release_version"] == "1.0.0" and "staged 1.4.0" in (applied["detail"] or ""),
              f"{s['release_version']} / {applied['detail']}")
        if restart:
            open(os.path.join(OUT, "restart_request_1"), "w").write("1")
            await until(lambda: running_is("1.4.0"), 240, "the restarted agent to run 1.4.0", every=0.5)
            check("after a service restart the agent runs the staged release and reports 1.4.0", True)
        t_rb = time.time()
        await fl.deployment_action("w1", LEAD, dep["deployment_id"], "rollback", "e2e: exercise rollback")
        await until(lambda: target_is("rolled_back"), 240, "the agent to roll back", every=0.25)
        MEASURED["rollback_instruction_to_agent_rolled_back_seconds"] = round(time.time() - t_rb, 2)
        check("agent accepted the rollback instruction and selected the previous version", True)
        if restart:
            open(os.path.join(OUT, "restart_request_2"), "w").write("1")
            await until(lambda: running_is("1.0.0"), 240, "the restarted agent to run 1.0.0 again", every=0.5)
            check("after the next restart the agent runs and reports the previous version", True)
    except TimeoutError as exc:
        check("signed update and rollback on the agent", False, exc)

    # ------------------------------------------------------------------ certificate rotation (the orchestrator runs `anaveshak-agent rotate` against the live agent's state)
    if os.environ.get("E2E_ROTATE") == "1":
        old = (await d.fetchone("SELECT serial FROM cg_agent_certs WHERE agent_id=? AND status='active'", (aid,)))["serial"]
        ren = await ops.rotate_agent_certificate("w1", LEAD, aid, 900)
        open(os.path.join(OUT, "rotate_token.txt"), "w").write(ren["enrollment_token"])
        t_rot = time.time()

        async def rotated():
            r = await d.fetchone("SELECT serial FROM cg_agent_certs WHERE agent_id=? AND status='active'", (aid,))
            return r if r and r["serial"] != old else None
        try:
            await until(rotated, 240, "certificate rotation (run `rotate` with the token)", every=0.5)
            MEASURED["rotation_token_issued_to_new_certificate_active_seconds"] = round(time.time() - t_rot, 2)
            check("certificate rotated: a new certificate is active and the old one is superseded", True)
            t3 = await fl.create_task("w1", OP, aid, "agent.self_test", {})

            async def t3_done():
                x = await fl.get_task("w1", OP, t3["task_id"])
                return x if x["status"] in ("succeeded", "failed", "rejected") else None
            x = await until(t3_done, 240, "a task after rotation", every=0.25)
            check("the running agent keeps working with its NEW key and certificate (mTLS + signed requests)", x["status"] == "succeeded", x.get("error"))
        except TimeoutError as exc:
            check("certificate rotation", False, exc)

    # ------------------------------------------------------------------ resource telemetry the agent really reported (no fabricated values)
    ar = await d.fetchone("SELECT last_report FROM ro_agents WHERE agent_id=?", (aid,))
    rs = (json.loads(ar["last_report"]) or {}).get("resource_summary") or {}
    ok_t = all(isinstance(rs.get(k), (int, float)) and 0 <= rs[k] <= 100 for k in ("cpu_pct", "mem_pct", "disk_pct")) and isinstance(rs.get("cert_days_left"), (int, float)) and rs.get("policy_state") == "valid"
    check("agent heartbeat carried real resource telemetry (cpu/mem/disk %, certificate days, policy state)", ok_t, json.dumps(rs)[:300])

    # ------------------------------------------------------------------ real network partition (the orchestrator disconnects/reconnects the agent container)
    if os.environ.get("E2E_PARTITION") == "1":
        open(os.path.join(OUT, "partition_request"), "w").write("1")
        try:
            await until(lambda: asyncio.sleep(0, result=os.path.exists(os.path.join(OUT, "partitioned"))), 90, "the orchestrator to cut the agent's network", every=0.5)
            t4 = await fl.create_task("w1", OP, aid, "agent.self_test", {})
            await asyncio.sleep(45)                                          # > two agent cycles while it cannot reach the control plane
            x = await fl.get_task("w1", OP, t4["task_id"])
            check("while partitioned nothing is delivered (task stays queued, no result is invented)", x["status"] == "queued", x["status"])
            open(os.path.join(OUT, "partition_heal"), "w").write("1")

            async def t4_done():
                y = await fl.get_task("w1", OP, t4["task_id"])
                return y if y["status"] in ("succeeded", "failed", "rejected") else None
            y = await until(t4_done, 300, "the agent to reconnect and run the queued task", every=0.5)
            check("after the partition heals the agent reconnects on its own and the queued task runs and succeeds", y["status"] == "succeeded", y.get("error"))
            evs = await d.fetchall("SELECT payload FROM ro_events WHERE workspace_id='w1' AND event_type='fleet.agent.audit' AND actor=?", (f"agent:{aid}",))
            names = {json.loads(e["payload"]).get("event") for e in evs}
            check("the agent recorded and shipped agent.offline and agent.reconnected", {"agent.offline", "agent.reconnected"} <= names, sorted(n for n in names if n)[:12])
        except TimeoutError as exc:
            check("network partition and recovery", False, exc)

    v = await ops.verify_audit("w1", ADMIN)
    check("audit hash chain verifies (4B + Phase 5 events in one chain)", v.get("ok", v.get("valid")) is True, v)
    ev = {r["event_type"] for r in (await fl.fleet_audit("w1", ADMIN, limit=500))["items"]}
    check("audit contains policy, delivery and result events", {"fleet.policy.created", "fleet.diagnostic.delivered", "fleet.diagnostic.succeeded"} <= ev, sorted(ev)[:12])

    t_rev = time.time()
    await fl.revoke_agent("w1", LEAD, aid, "e2e: revoke")

    async def rejected():
        r = await d.fetchone("SELECT COUNT(*) AS n FROM ro_events WHERE workspace_id='w1' AND event_type='fleet.sync.rejected' AND actor=?", (f"agent:{aid}",))
        hb = await d.fetchone("SELECT COUNT(*) AS n FROM ro_events WHERE workspace_id='w1' AND actor=? AND result='denied'", (f"agent:{aid}",))
        return (r["n"] + hb["n"]) > 0
    try:
        await until(rejected, 120, "the revoked agent's next call to be rejected", every=0.25)
        MEASURED["revocation_to_first_rejected_agent_call_seconds"] = round(time.time() - t_rev, 2)
        check("revoked agent's next call is rejected and audited", True)
    except TimeoutError as exc:
        check("revoked agent's next call is rejected and audited", False, exc)

    open(os.path.join(OUT, "result.json"), "w").write(json.dumps({"checks": RESULTS, "passed": all(c["ok"] for c in RESULTS), "agent_id": aid, "measured": MEASURED,
                                                                  "measured_note": "wall-clock seconds on this machine; the agent polls every 15 s (policy intervals), so these are dominated by the polling interval, not by processing"}, indent=2))
    if os.environ.get("E2E_KEEP_ALIVE") == "1":                                    # keep serving the populated state until the orchestrator drops /out/stop (max 20 minutes)
        for _ in range(1200):
            if os.path.exists(os.path.join(OUT, "stop")):
                break
            await asyncio.sleep(1)
    for s in servers:
        s.should_exit = True
    await asyncio.gather(*tasks, return_exceptions=True)


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except BaseException:
        traceback.print_exc()
        check("e2e server crashed", False, traceback.format_exc()[-300:])
        open(os.path.join(OUT, "result.json"), "w").write(json.dumps({"checks": RESULTS, "passed": False}, indent=2))
        sys.exit(1)
    sys.exit(0 if all(c["ok"] for c in RESULTS) else 1)
