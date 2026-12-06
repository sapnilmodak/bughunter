"""
Credentialed SSH evidence collector - connects with an explicit, caller-
supplied username/password and runs a FIXED, hardcoded set of read-only
inventory commands (never an arbitrary command taken from scan config),
returning evidence in the exact shape _scan_credentialed_infrastructure
already consumes (os_release_content, package_inventory_content,
ssh_config_content). Live-collected evidence flows through the identical
analysis pipeline paste-in evidence already uses, including the real
OSV.dev CVE matching added in _match_packages_to_cves.

Gating (kill switch, authorized_targets, credential encryption) all happen
at the call site in engine.py - this module is pure "given credentials,
collect evidence" and has no opinion about whether it should run.
"""

import asyncio
from typing import Dict, Optional

# Fixed, non-configurable. Never accept a caller-supplied command string -
# that would turn a read-only inventory collector into a remote command
# execution primitive.
_COMMANDS = {
    "os_release_content": "cat /etc/os-release 2>/dev/null",
    "package_inventory_content": "dpkg -l 2>/dev/null || rpm -qa 2>/dev/null",
    "ssh_config_content": "cat /etc/ssh/sshd_config 2>/dev/null",
}

_MAX_OUTPUT_BYTES = 2_000_000  # per command


def _collect_sync(host: str, port: int, username: str, password: str, timeout: float) -> Dict[str, str]:
    import paramiko

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    evidence: Dict[str, str] = {}
    try:
        client.connect(
            hostname=host, port=port, username=username, password=password,
            timeout=timeout, banner_timeout=timeout, auth_timeout=timeout,
            look_for_keys=False, allow_agent=False,
        )
        for key, command in _COMMANDS.items():
            try:
                _stdin, stdout, _stderr = client.exec_command(command, timeout=timeout)
                evidence[key] = stdout.read(_MAX_OUTPUT_BYTES).decode("utf-8", errors="ignore")
            except Exception:
                evidence[key] = ""
    finally:
        client.close()
    return evidence


async def collect_ssh_evidence(
    host: str, port: int, username: str, password: str, timeout_seconds: float = 15.0
) -> Optional[Dict[str, str]]:
    """Returns the collected evidence dict, or None if connection/auth failed."""
    try:
        return await asyncio.to_thread(_collect_sync, host, port, username, password, timeout_seconds)
    except Exception:
        return None
