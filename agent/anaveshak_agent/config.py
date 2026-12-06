"""Local agent configuration (installation-level: where the control plane is, where state lives, which CA to trust). Operational configuration (intervals, limits, allowed capabilities, update
channel) arrives only inside a signed policy; a local file can never widen what the policy permits.

`release_keys` is the trust anchor for running an updated release (see launcher.py): Ed25519 public keys (PEM) the administrator accepts code from. It must live here, in a file the agent's own
account cannot write, because everything in the state directory can be rewritten by that account. Empty (the default) = no update is ever activated. It only narrows: an offer still has to be
trusted by the enrollment or the signed policy as well. `log_level` is accepted but currently unused."""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


def default_config_path() -> str:
    if os.name == "nt":
        return os.path.join(os.environ.get("ProgramData", "C:\\ProgramData"), "Anaveshak", "agent.json")
    return "/etc/anaveshak/agent.json"


@dataclass
class AgentConfig:
    control_plane_url: str
    state_dir: str
    server_ca_file: str
    heartbeat_seconds: float = 60.0
    sync_seconds: float = 60.0
    connect_timeout: float = 5.0
    read_timeout: float = 30.0
    max_attempts: int = 4
    log_level: str = "INFO"
    release_keys: List[str] = field(default_factory=list)
    extra: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def load(cls, path: Optional[str] = None) -> "AgentConfig":
        path = path or os.getenv("ANAVESHAK_AGENT_CONFIG") or default_config_path()
        with open(path, "r", encoding="utf-8") as f:
            raw = json.load(f)
        known = {k for k in cls.__dataclass_fields__}
        cfg = cls(**{k: v for k, v in raw.items() if k in known and k != "extra"})
        cfg.validate()
        return cfg

    def validate(self) -> None:
        if not self.control_plane_url.startswith("https://"):
            raise ValueError("control_plane_url must be https://")
        for k in ("heartbeat_seconds", "sync_seconds"):
            if not 15 <= float(getattr(self, k)) <= 3600:
                raise ValueError(f"{k} must be between 15 and 3600")
        if not 1 <= int(self.max_attempts) <= 10:
            raise ValueError("max_attempts must be between 1 and 10")
        k = self.release_keys
        if not isinstance(k, list) or len(k) > 10 or any(not isinstance(x, str) or "BEGIN PUBLIC KEY" not in x or len(x) > 600 for x in k):
            raise ValueError("release_keys must be a list of at most 10 public keys (PEM)")
        if not os.path.isfile(self.server_ca_file):
            raise ValueError(f"server_ca_file {self.server_ca_file} does not exist")
