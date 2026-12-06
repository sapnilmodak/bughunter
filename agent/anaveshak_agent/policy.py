"""The agent's LOCAL policy engine: it is what actually lets or refuses work, independent of whatever the server asks.

A policy is only ever accepted as a control-plane-signed envelope (pinned Ed25519 key), bound to THIS agent and workspace, inside its validity window, and not older than the version already
trusted (rollback protection). The last trusted policy is persisted; an unsigned, expired, mis-bound or older policy is rejected and the previous trusted one stays. When the policy expires or is
revoked the agent stops accepting tasks: a disconnected agent never runs on a stale authorization. `authorize_task` re-validates everything a task claims against the agent's own copy.
"""
from __future__ import annotations

import ipaddress
import json
import re
from typing import Any, Dict, List, Optional, Tuple

from anaveshak_agent import schema
from anaveshak_agent.protocol import verify_envelope
from anaveshak_agent.state import StateStore

SKEW = 300.0
HARD_CAPS = {"timeout_seconds": 120, "max_output_bytes": 1_048_576, "max_concurrent": 5}


class PolicyRejected(Exception):
    pass


def host_allowed(allow: List[str], host: str, port: int) -> bool:
    for e in allow:
        pat, p = e, None
        m = re.match(r"^(.*):(\d{1,5})$", e)
        if m and not re.match(r"^[0-9a-fA-F:]+$", e):
            pat, p = m.group(1), int(m.group(2))
        if p is not None and p != port:
            continue
        if pat.startswith("*."):
            if host.lower().endswith(pat[1:].lower()):
                return True
        elif "/" in pat or re.match(r"^[0-9.]+$", pat) or ":" in pat:
            try:
                if ipaddress.ip_address(host) in ipaddress.ip_network(pat, strict=False):
                    return True
            except ValueError:
                continue
        elif pat.lower() == host.lower():
            return True
    return False


class PolicyManager:
    def __init__(self, store: StateStore, agent_id: str, workspace_id: str, fleet_key_pem: str, catalog: Dict[str, Any], clock, platform_tags: List[str]):
        self.store, self.agent_id, self.workspace_id, self.fleet_key, self.clock = store, agent_id, workspace_id, fleet_key_pem, clock
        self.catalog = {c["capability_id"]: c for c in catalog["capabilities"]}
        self.platform_tags = platform_tags

    # ------------------------------------------------------------------ policy lifecycle
    def _stored(self) -> Optional[Dict[str, Any]]:
        return self.store.read("policy")

    def current(self) -> Optional[Dict[str, Any]]:
        """The trusted policy payload if it is still inside its validity window; None when absent, expired or revoked (=> no capability is permitted)."""
        p = self._stored()
        if not p:
            return None
        now = self.clock()
        if not (p["valid_from"] - SKEW <= now < p["valid_until"]):
            return None
        return p

    def status(self) -> Dict[str, Any]:
        p = self._stored()
        if not p:
            return {"state": "none"}
        now = self.clock()
        return {"state": "valid" if self.current() else "expired", "policy_id": p["policy_id"], "version": p["policy_version"], "digest": p["digest"], "valid_until": p["valid_until"], "seconds_left": round(p["valid_until"] - now)}

    def apply(self, env: Any) -> Dict[str, Any]:
        if not verify_envelope(self.fleet_key, env, "policy"):
            raise PolicyRejected("policy is unsigned or its signature does not verify against the pinned control-plane key")
        p = env["payload"]
        for k in ("agent_id", "workspace_id", "policy_id", "policy_version", "allowed_capabilities", "limits", "intervals", "network_allowlist", "config", "valid_from", "valid_until", "digest"):
            if k not in p:
                raise PolicyRejected(f"policy is missing '{k}'")
        if p["agent_id"] != self.agent_id or p["workspace_id"] != self.workspace_id:
            raise PolicyRejected("policy is bound to a different agent or workspace")
        now = self.clock()
        if p["valid_until"] <= now:
            raise PolicyRejected("policy has already expired")
        if p["valid_from"] > now + SKEW:
            raise PolicyRejected("policy is not valid yet")
        cur = self._stored()
        if cur and cur["policy_id"] == p["policy_id"] and p["policy_version"] < cur["policy_version"]:
            raise PolicyRejected(f"policy version {p['policy_version']} is older than the trusted version {cur['policy_version']} (rollback refused)")
        lim = p["limits"]
        if not (1 <= lim.get("max_concurrent", 0) <= HARD_CAPS["max_concurrent"] and 1 <= lim.get("max_timeout_seconds", 0) <= HARD_CAPS["timeout_seconds"]
                and 1024 <= lim.get("max_output_bytes", 0) <= HARD_CAPS["max_output_bytes"]):
            raise PolicyRejected("policy limits exceed what this agent will ever accept")
        for c in p["allowed_capabilities"]:
            if c.get("capability_id") not in self.catalog:
                raise PolicyRejected(f"policy allows '{c.get('capability_id')}', which this agent does not implement")
        self.store.write("policy", p)
        return p

    def revoke(self, env: Any) -> bool:
        if not verify_envelope(self.fleet_key, env, "policy_revocation"):
            raise PolicyRejected("revocation notice is unsigned or does not verify")
        p = env["payload"]
        if p.get("agent_id") != self.agent_id:
            raise PolicyRejected("revocation is for another agent")
        cur = self._stored()
        if cur and cur["policy_id"] == p.get("policy_id"):
            self.store.delete("policy")
            return True
        return False

    # ------------------------------------------------------------------ per-task authorization
    def authorize_task(self, env: Any, open_tasks: int, seen_task_ids: List[str]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """Returns (task payload with defaults applied, effective limits) or raises PolicyRejected with the reason. Nothing the server states is trusted beyond the signature."""
        if not verify_envelope(self.fleet_key, env, "task"):
            raise PolicyRejected("task envelope is unsigned or its signature does not verify")
        t = env["payload"]
        now = self.clock()
        if t.get("agent_id") != self.agent_id or t.get("workspace_id") != self.workspace_id:
            raise PolicyRejected("task is bound to a different agent or workspace")
        if not isinstance(t.get("not_after"), (int, float)) or t["not_after"] <= now:
            raise PolicyRejected("task authorization has expired")
        if t.get("issued_at", 0) > now + SKEW:
            raise PolicyRejected("task is dated in the future")
        if t.get("task_id") in seen_task_ids:
            raise PolicyRejected("task was already received (replay)")
        pol = self.current()
        if not pol:
            raise PolicyRejected("no valid policy: the agent performs no operation without a current signed policy")
        if t.get("policy_id") != pol["policy_id"] or t.get("policy_version") != pol["policy_version"] or t.get("policy_digest") != pol["digest"]:
            raise PolicyRejected("task refers to a policy this agent has not applied")
        cap = next((c for c in pol["allowed_capabilities"] if c["capability_id"] == t.get("capability_id") and c["version"] == t.get("capability_version")), None)
        if not cap or cap.get("manifest_sha256") != t.get("capability_sha256"):
            raise PolicyRejected("the local policy does not allow this capability version")
        local = self.catalog.get(t["capability_id"])
        if local is None:
            raise PolicyRejected("capability is not implemented by this agent")
        if self.platform_tags and not set(self.platform_tags) & set(local["platforms"]) & set(cap.get("platforms") or local["platforms"]):
            raise PolicyRejected("capability does not support this platform")
        params = t.get("params")
        if not isinstance(params, dict):
            raise PolicyRejected("params must be an object")
        try:
            schema.validate(local["input_schema"], params)
        except schema.SchemaError as exc:
            raise PolicyRejected(f"parameters rejected by the agent's own schema: {exc}")
        params = schema.with_defaults(local["input_schema"], params)
        if t["capability_id"] == "net.reachability" and not host_allowed(pol["network_allowlist"], str(params["host"]), int(params["port"])):
            raise PolicyRejected("the target is not on the local policy's network allowlist")
        if t["capability_id"] == "net.port_scan" and not all(host_allowed(pol["network_allowlist"], str(params["host"]), int(p)) for p in params["ports"]):
            raise PolicyRejected("the target is not on the local policy's network allowlist")
        lim = t.get("limits") or {}
        eff = {"timeout_seconds": min(int(lim.get("timeout_seconds", 0) or 0), pol["limits"]["max_timeout_seconds"], local["limits"]["timeout_seconds"], HARD_CAPS["timeout_seconds"]),
               "max_output_bytes": min(int(lim.get("max_output_bytes", 0) or 0), pol["limits"]["max_output_bytes"], local["limits"]["max_output_bytes"], HARD_CAPS["max_output_bytes"])}
        if eff["timeout_seconds"] < 1 or eff["max_output_bytes"] < 1024:
            raise PolicyRejected("task limits are missing or too small")
        if open_tasks >= pol["limits"]["max_concurrent"]:
            raise PolicyRejected("the policy's concurrency limit is reached")
        return {**t, "params": params}, eff
