"""Command line: anaveshak-agent enroll --token T | run | once | status | rotate --token T | uninstall (state removal helper)."""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys

from anaveshak_agent import VERSION, launcher
from anaveshak_agent.agent import Agent, platform_tags
from anaveshak_agent.config import AgentConfig
from anaveshak_agent.transport import TransportError


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="anaveshak-agent", description="ANAVESHAK agent (authorized inventory, health and diagnostics only)")
    p.add_argument("--config", help="path to agent.json (default: $ANAVESHAK_AGENT_CONFIG, else /etc/anaveshak/agent.json or %%ProgramData%%\\Anaveshak\\agent.json)")
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("enroll", "rotate"):
        s = sub.add_parser(name, help="enroll with a one-time token issued by the control plane" if name == "enroll" else "renew the certificate with a one-time renewal token")
        s.add_argument("--token", required=True)
    sub.add_parser("run", help="run the agent service loop")
    sub.add_parser("once", help="one heartbeat + sync cycle, print the outcome")
    sub.add_parser("status", help="print local status (no network)")
    sub.add_parser("version")
    u = sub.add_parser("uninstall-state", help="delete this agent's local state and keys (does NOT contact the control plane; ask an administrator to revoke the agent)")
    u.add_argument("--yes", action="store_true")
    a = p.parse_args(argv)
    if a.cmd == "version":
        print(VERSION)
        return 0
    cfg = AgentConfig.load(a.config)
    if a.cmd == "uninstall-state":
        if not a.yes:
            print("refusing without --yes")
            return 2
        shutil.rmtree(cfg.state_dir, ignore_errors=True)
        print(f"removed {cfg.state_dir}")
        return 0
    launch = getattr(sys.modules["anaveshak_agent"], "LAUNCH", None)             # set when THIS code is already the activated release
    events: list = (launch or {}).get("events", [])
    if launch is None and a.cmd in ("run", "once"):
        code, events = launcher.run_staged(cfg, list(sys.argv[1:] if argv is None else argv), a.cmd, platform_tags())
        if code is not None:
            return code
    agent = Agent(cfg)
    agent.audit.requeue(events)                                                   # an activation failure is shipped with the next sync
    enrolled = agent.bootstrap(announce=a.cmd in ("run", "once"))                 # status/enroll/rotate do not write `agent.started` (a health probe must not write audit events)
    try:
        if a.cmd in ("enroll", "rotate"):
            print(json.dumps(agent.enroll(a.token, rotate=a.cmd == "rotate")))
            return 0
        if not enrolled:
            print("this agent is not enrolled: run `anaveshak-agent enroll --token <token>`", file=sys.stderr)
            return 3
        if a.cmd == "status":
            print(json.dumps(agent.status(), indent=2, default=str))
            return 0
        if a.cmd == "once":
            print(json.dumps(agent.run_once(), indent=2, default=str))
            return 0
        agent.run_forever()
        return 0
    except TransportError as exc:
        print(f"control plane error ({exc.kind}): {exc}", file=sys.stderr)
        return 4


if __name__ == "__main__":
    sys.exit(main())
