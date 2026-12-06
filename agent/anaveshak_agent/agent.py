"""The agent runtime: bootstrap, enrollment, heartbeat, policy/task/update sync, offline recovery and graceful shutdown.

Component map (specification section 2): AgentBootstrap = Agent.bootstrap, AgentIdentityManager = identity.py, AgentEnrollmentClient = Agent.enroll, AgentTransportClient = transport.py,
AgentPolicyManager = policy.py, AgentHealthCollector = health.py, AgentInventoryCollector = capabilities.os_inventory/software_inventory, AgentDiagnosticRegistry = capabilities.REGISTRY +
catalog.json, AgentDiagnosticExecutor = executor.py, AgentUpdateManager = updates.py, AgentCertificateManager = identity.py, AgentAuditLogger = audit.py, AgentShutdownManager = Agent.shutdown.
"""
from __future__ import annotations

import json
import os
import platform as _platform
import random
import signal
import socket
import threading
import time
from typing import Any, Callable, Dict, List, Optional

from anaveshak_agent import SDK_INTERFACE_VERSION, VERSION
from anaveshak_agent.audit import AgentAuditLogger
from anaveshak_agent.capabilities import in_container
from anaveshak_agent.config import AgentConfig
from anaveshak_agent.executor import execute
from anaveshak_agent.health import HealthCollector
from anaveshak_agent.identity import IdentityError, IdentityManager
from anaveshak_agent.policy import PolicyManager, PolicyRejected
from anaveshak_agent.protocol import canonical, result_message, sha256_hex
from anaveshak_agent.state import StateStore
from anaveshak_agent.transport import Transport, TransportError
from anaveshak_agent.updates import UpdateManager, confirm_activation, installed_version

SYNC = "/api/v1/agent-fleet/gateway/sync"
ENROLL = "/api/v1/redteam/gateway/enroll"
MAX_PENDING_RESULTS = 50
PROBATION_SECONDS = 120.0                      # how long a staged release must run (with a successful cycle) before its start counts as good


def platform_tags() -> List[str]:
    tags = [_platform.system().lower()]
    if in_container():
        tags.append("container")
    return tags


def load_catalog() -> Dict[str, Any]:
    with open(os.path.join(os.path.dirname(__file__), "catalog.json"), "r", encoding="utf-8") as f:
        return json.load(f)


class Agent:
    def __init__(self, cfg: AgentConfig, clock: Callable[[], float] = time.time, sleep: Callable[[float], None] = time.sleep, transport: Optional[Transport] = None,
                 tags: Optional[List[str]] = None):
        self.cfg, self.clock, self.sleep = cfg, clock, sleep
        self.store = StateStore(cfg.state_dir)
        self.identity = IdentityManager(self.store, clock)
        self.audit = AgentAuditLogger(cfg.state_dir, clock)
        self.catalog = load_catalog()
        self.tags = tags or platform_tags()
        self.started_at = clock()
        self.transport = transport or Transport(cfg.control_plane_url, self.identity, cfg.server_ca_file, connect_timeout=cfg.connect_timeout, read_timeout=cfg.read_timeout,
                                                max_attempts=cfg.max_attempts, clock=clock, sleep=sleep)
        self.stop = threading.Event()
        self.enrollment: Optional[Dict[str, Any]] = None
        self.policy: Optional[PolicyManager] = None
        self.updates: Optional[UpdateManager] = None
        self.health = HealthCollector(cfg.state_dir, self.started_at, clock)
        self.offline_since: Optional[float] = None
        self.server_skew: Optional[float] = None
        self.diag_failures = 0
        self._cancel_ids: set = set()
        self._last_cancel_poll = 0.0
        self.sync_seconds, self.heartbeat_seconds = cfg.sync_seconds, cfg.heartbeat_seconds

    # ------------------------------------------------------------------ bootstrap
    def bootstrap(self, announce: bool = True) -> bool:
        """Load persisted enrollment and wire the managers. Returns True when the agent is enrolled and can talk to the control plane.
        `announce` records `agent.started` in the audit log; read-only commands (status, health probes) must not write audit events."""
        self.enrollment = self.store.read("enrollment")
        if not self.enrollment or not self.identity.has_identity():
            return False
        self.identity.check_key_permissions()
        e = self.enrollment
        self.policy = PolicyManager(self.store, e["agent_id"], e["workspace_id"], e["fleet_signing_key_pem"], self.catalog, self.clock, self.tags)
        self.updates = UpdateManager(self.store, e["agent_id"], e["fleet_signing_key_pem"], e.get("release_keys", []), self.tags, self.clock, self.audit, activation_keys=self.cfg.release_keys)
        cur = self.policy.current()
        if cur:
            self.sync_seconds = max(15.0, float(cur["intervals"]["sync_seconds"]))
            self.heartbeat_seconds = max(15.0, float(cur["intervals"]["heartbeat_seconds"]))
        if announce:
            self.audit.emit("agent.started", {"version": VERSION, "installed_version": installed_version(), "agent_id": e["agent_id"], "policy": self.policy.status()})
        return True

    # ------------------------------------------------------------------ enrollment / rotation
    def enroll(self, token: str, rotate: bool = False) -> Dict[str, Any]:
        csr = self.identity.make_csr(rotate=rotate)
        body = {"token": token, "csr_pem": csr["csr_pem"], "hostname": (os.uname().nodename if hasattr(os, "uname") else socket.gethostname())[:100], "platform": "+".join(self.tags)[:100],
                "architecture": _platform.machine()[:50], "version": VERSION}
        res = self.transport.request("POST", ENROLL, body, signed=False, with_cert=False)
        try:
            self.identity.install_certificate(res["certificate_pem"], res["ca_pem"], csr["staged_key"])
        except Exception:
            if csr["staged_key"] and os.path.exists(csr["staged_key"]):
                os.unlink(csr["staged_key"])                      # a failed rotation keeps the working identity
            raise
        trust = res.get("fleet_trust") or {}
        old = self.store.read("enrollment")
        if not trust.get("fleet_signing_key_pem"):
            raise IdentityError("the control plane did not provide its signing key (fleet trust block)")
        if old and old.get("fleet_signing_key_pem") and old["fleet_signing_key_pem"] != trust["fleet_signing_key_pem"]:
            raise IdentityError("the control plane presented a DIFFERENT signing key than the one pinned at first enrollment; refusing (re-install the agent to change the trust root)")
        self.store.write("enrollment", {"agent_id": res["agent_id"], "workspace_id": res["workspace_id"], "fleet_signing_key_pem": trust["fleet_signing_key_pem"], "fleet_key_id": trust.get("fleet_key_id"),
                                        "release_keys": trust.get("release_keys", []), "enrolled_at": self.clock(), "serial": res.get("serial"), "not_after": res.get("not_after")})
        self.audit.emit("agent.rotated_certificate" if rotate else "agent.enrolled", {"agent_id": res["agent_id"], "serial": res.get("serial")})
        self.bootstrap(announce=False)
        return {"agent_id": res["agent_id"], "not_after": res.get("not_after")}

    # ------------------------------------------------------------------ one cycle
    def _ctx(self) -> Dict[str, Any]:
        return {"state_dir": self.store.dir, "key_path": self.identity.key_path, "cert_path": self.identity.cert_path, "ca_path": self.identity.ca_path, "now": self.clock(), "server_skew": self.server_skew}

    def _cert_days(self) -> Optional[float]:
        try:
            return self.identity.cert_info()["days_remaining"]
        except Exception:
            return None

    def heartbeat(self) -> Dict[str, Any]:
        e = self.enrollment
        offline = (self.clock() - self.offline_since) if self.offline_since else 0
        diag_ok = self.diag_failures < 5
        h = self.health.collect(cert_days=self._cert_days(), policy=self.policy.status(), release=self.updates.running_version(), offline_seconds=offline, diag_failures=self.diag_failures,
                                diag_ok=diag_ok, connection="recovering" if offline else "ok")
        report = {"health_status": h["health_status"], "agent_version": VERSION, "connection_status": "recovering" if offline else "ok", "resource_summary": h["resource_summary"], "reasons": h["reasons"]}
        return self.transport.heartbeat(e["agent_id"], report)

    def _results(self) -> List[Dict[str, Any]]:
        return self.store.read("pending_results", [])

    def sync(self) -> Dict[str, Any]:
        e = self.enrollment
        pol = self.policy.status()
        cur = self.policy._stored()
        state = {"platform": "+".join(self.tags), "agent_version": VERSION, "release_version": self.updates.running_version()}
        if cur:
            state.update({"policy_id": cur["policy_id"], "policy_version": cur["policy_version"], "policy_digest": cur["digest"], "policy_valid_until": cur["valid_until"]})
        pending_upd = self.store.read("update_report")
        if pending_upd:
            state["update"] = pending_upd
        results = self._results()[:10]
        body = {"state": state, "results": results, "audit": self.audit.drain(20)}
        inv_at = self.store.read("inventory_at", 0)
        if cur and self.clock() - inv_at >= cur["intervals"]["inventory_seconds"] and any(c["capability_id"] == "host.os_inventory" for c in cur["allowed_capabilities"]):
            from anaveshak_agent.capabilities import os_inventory
            body["inventory"] = {"os": os_inventory(self._ctx(), {}), "collected_at": self.clock()}
        try:
            resp = self.transport.request("POST", SYNC, body, agent_id=e["agent_id"])
        except TransportError as exc:
            self.audit.requeue(body["audit"])
            if self.offline_since is None:
                self.offline_since = self.clock()
                self.audit.emit("agent.offline", {"reason": exc.kind})
            raise
        if self.offline_since is not None:
            self.audit.emit("agent.reconnected", {"offline_seconds": round(self.clock() - self.offline_since)})
            self.offline_since = None
        if "inventory" in body:
            self.store.write("inventory_at", self.clock())
        if pending_upd:
            self.store.delete("update_report")
        self.server_skew = float(resp.get("server_time", self.clock())) - self.clock()
        acked = {o.get("task_id") for o in resp.get("results", []) if not o.get("error") or "rejected" in str(o.get("error"))}
        if results:
            keep = [r for r in self._results() if r["task_id"] not in acked]
            self.store.write("pending_results", keep)
        self._apply_policy(resp)
        for c in resp.get("cancel") or []:
            self._cancel_ids.add(c)
        for env in resp.get("tasks") or []:
            self._handle_task(env)
        if resp.get("update"):
            self._handle_update(resp["update"])
        if resp.get("next_sync_seconds"):
            self.sync_seconds = max(15.0, float(resp["next_sync_seconds"]))
        return resp

    def _apply_policy(self, resp: Dict[str, Any]) -> None:
        if resp.get("policy"):
            try:
                p = self.policy.apply(resp["policy"])
                self.sync_seconds = max(15.0, float(p["intervals"]["sync_seconds"]))
                self.heartbeat_seconds = max(15.0, float(p["intervals"]["heartbeat_seconds"]))
                self.audit.emit("policy.applied", {"policy_id": p["policy_id"], "version": p["policy_version"], "valid_until": p["valid_until"]})
            except PolicyRejected as exc:
                self.audit.emit("policy.rejected", {"reason": str(exc)})
        if resp.get("policy_revocation"):
            try:
                if self.policy.revoke(resp["policy_revocation"]):
                    self.audit.emit("policy.revoked", {"reason": resp["policy_revocation"]["payload"].get("reason")})
            except PolicyRejected as exc:
                self.audit.emit("policy.revocation_rejected", {"reason": str(exc)})

    # ------------------------------------------------------------------ tasks
    def _queue_result(self, task_id: str, status: str, output: Dict[str, Any], error: Optional[str], started: float, ended: float) -> None:
        res = {"task_id": task_id, "agent_id": self.enrollment["agent_id"], "status": status, "started_at": started, "ended_at": ended, "output": output, "error": error, "output_sha256": sha256_hex(canonical(output))}
        res["signature"] = self.identity.sign(result_message(res))
        pend = self._results() + [res]
        self.store.write("pending_results", pend[-MAX_PENDING_RESULTS:])

    def _cancel_poll(self, task_id: str) -> bool:
        if task_id in self._cancel_ids:
            return True
        now = time.monotonic()
        if now - self._last_cancel_poll >= 3.0:
            self._last_cancel_poll = now
            try:
                r = self.transport.request("POST", "/api/v1/agent-fleet/gateway/cancellations", {}, agent_id=self.enrollment["agent_id"])
                self._cancel_ids.update(r.get("cancel") or [])
            except TransportError:
                pass
        return task_id in self._cancel_ids

    def _handle_task(self, env: Dict[str, Any]) -> None:
        seen = self.store.read("seen_tasks", [])
        tid = (env.get("payload") or {}).get("task_id", "unknown") if isinstance(env, dict) else "unknown"
        now = self.clock()
        try:
            task, limits = self.policy.authorize_task(env, 0, seen)
        except PolicyRejected as exc:
            self.audit.emit("task.rejected", {"task_id": tid, "reason": str(exc)})
            self._queue_result(tid, "rejected", {}, f"agent refused the task: {exc}", now, now)
            return
        self.store.write("seen_tasks", (seen + [tid])[-500:])
        if tid in self._cancel_ids:
            self._queue_result(tid, "cancelled", {}, "cancelled before start", now, self.clock())
            return
        self.audit.emit("task.started", {"task_id": tid, "capability": task["capability_id"], "params": task["params"]})
        out = execute(task["capability_id"], task["params"], self._ctx(), timeout=limits["timeout_seconds"], max_output_bytes=limits["max_output_bytes"], cancelled=lambda: self._cancel_poll(tid), clock=self.clock)
        if out["status"] == "failed":
            self.diag_failures += 1
        elif out["status"] == "succeeded":
            self.diag_failures = 0
        self.audit.emit("task.finished", {"task_id": tid, "status": out["status"], "error": out["error"]})
        self._queue_result(tid, out["status"], out["output"], out["error"], out["started_at"], out["ended_at"])

    # ------------------------------------------------------------------ updates
    def _handle_update(self, env: Dict[str, Any]) -> None:
        def download(path: str) -> bytes:
            return self.transport.request("GET", path, None, agent_id=self.enrollment["agent_id"], raw=True)
        try:
            report = self.updates.handle(env, download, self.policy.current())
        except Exception as exc:
            report = {"deployment_id": (env.get("payload") or {}).get("deployment_id"), "status": "failed", "version": None, "detail": f"{type(exc).__name__}: {str(exc)[:200]}"}
        self.store.write("update_report", report)

    # ------------------------------------------------------------------ loop / shutdown
    def _mark_offline(self, exc: TransportError) -> None:
        """Connectivity loss (not an authentication rejection: the control plane answering 401 means it is reachable). Idempotent; the first loss is audited once."""
        if exc.kind != "auth" and self.offline_since is None:
            self.offline_since = self.clock()
            self.audit.emit("agent.offline", {"reason": exc.kind})

    def _mark_online(self) -> None:
        if self.offline_since is not None:
            self.audit.emit("agent.reconnected", {"offline_seconds": round(self.clock() - self.offline_since)})
            self.offline_since = None

    def run_once(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        try:
            out["heartbeat"] = self.heartbeat()                  # the heartbeat is the first call of a cycle, so it is usually the first to notice an outage and the first to see recovery
            self._mark_online()
            out["sync"] = self.sync()
            if self._results():
                out["sync2"] = self.sync()                       # flush the results of tasks just executed
        except TransportError as exc:
            self._mark_offline(exc)
            out["error"] = {"kind": exc.kind, "status": exc.status, "message": str(exc)}
        return out

    def shutdown(self, *_: Any) -> None:
        """AgentShutdownManager: stop accepting work, flush what we can, record the stop."""
        self.stop.set()

    @staticmethod
    def backoff_seconds(failures: int, kind: str, rnd: Callable[[float, float], float] = random.uniform) -> float:
        """Wait before the next attempt after `failures` consecutive failed cycles. Connectivity loss: exponential 10 s, 20 s, 40 s, capped at 60 s (a recovered link is noticed within about a minute),
        with +-20 % jitter so a whole fleet does not reconnect in the same second after a control plane outage. An authentication rejection means the identity is not accepted: at least 300 s,
        so a revoked or expired agent does not hammer the control plane."""
        wait = min(60.0, 5.0 * (2 ** min(failures, 6))) * rnd(0.8, 1.2)
        return max(wait, 300.0) if kind == "auth" else wait

    def run_forever(self) -> None:
        for sig in (signal.SIGTERM, signal.SIGINT):
            try:
                signal.signal(sig, self.shutdown)
            except (ValueError, OSError):
                pass
        failures = 0
        while not self.stop.is_set():
            res = self.run_once()
            if "error" in res:
                failures += 1
                wait = self.backoff_seconds(failures, res["error"]["kind"])
                if res["error"]["kind"] == "auth":
                    self.audit.emit("agent.auth_rejected", res["error"])
            else:
                failures, wait = 0, min(self.sync_seconds, self.heartbeat_seconds)
                if self.clock() - self.started_at >= PROBATION_SECONDS:
                    confirm_activation(self.store, VERSION)
            self.stop.wait(wait)
        try:
            if self._results():
                self.sync()
        except TransportError:
            pass
        self.audit.emit("agent.stopped", {"clean": True})

    def status(self) -> Dict[str, Any]:
        return {"version": VERSION, "installed_version": installed_version(), "activation": self.store.read("activation"), "sdk_interface": SDK_INTERFACE_VERSION, "enrolled": bool(self.enrollment), "agent_id": (self.enrollment or {}).get("agent_id"), "policy": self.policy.status() if self.policy else None,
                "certificate": self._cert_days(), "release": self.updates.release_state() if self.updates else None, "offline_since": self.offline_since, "pending_results": len(self._results()), "platform": self.tags}
