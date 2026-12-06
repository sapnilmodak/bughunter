"""SSHD config linter - static hardening audit of an sshd_config file.

This is the static counterpart to a live `ssh-audit`: it flags the dangerous
sshd_config directives that let the shared AI-workspace SSH service be brute-
forced, logged into as root, or negotiated down to weak crypto - each with a
reproducible proof-of-concept so a reviewer can confirm it against the live
service by hand.

Reuses the ``ComposeFinding`` shape (service field holds the config context)
so it renders through the same UI as the compose container-escape findings.
"""

import re
from typing import Dict, List, Tuple

from siorf.container.models import ComposeFinding
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

_WEAK_CIPHERS = ("3des", "arcfour", "blowfish", "cast128", "-cbc", "des-cbc")
_WEAK_MACS = ("hmac-md5", "hmac-sha1 ", "hmac-sha1,", "umac-64", "-96")
_WEAK_KEX = ("diffie-hellman-group1-", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1")


def _directives(content: str) -> List[Tuple[int, str, str]]:
    """Return (line_no, key_lower, value) for each effective directive."""
    out: List[Tuple[int, str, str]] = []
    for i, raw in enumerate(content.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if not parts:
            continue
        key = parts[0].lower()
        val = parts[1].strip() if len(parts) > 1 else ""
        out.append((i, key, val))
    return out


def _poc(confirm: List[str], expected: str, manual: List[str]) -> Dict:
    return {
        "summary": "Confirm against the live SSH service.",
        "confirm": confirm,
        "expected": expected,
        "exploit": [],
        "destructive": False,
        "manual_steps": manual,
    }


class SshdConfigLinter:
    def lint(self, content: str) -> List[ComposeFinding]:
        directives = _directives(content)
        seen = {k: (ln, v) for ln, k, v in directives}
        out: List[ComposeFinding] = []

        def add(rule_id, severity, path, snippet, description, impact, remediation, poc):
            out.append(ComposeFinding(
                rule_id=rule_id, severity=severity, service="sshd_config",
                description=description, path=path, snippet=snippet,
                impact=impact, remediation=remediation,
                references=["https://www.ssh.com/academy/ssh/sshd_config", "https://github.com/jtesta/ssh-audit"],
                poc=poc,
            ))

        # Root login over SSH
        ln, v = seen.get("permitrootlogin", (0, ""))
        if v.lower() in ("yes", "prohibit-password", "without-password"):
            sev = "high" if v.lower() == "yes" else "medium"
            add("ssh_permit_root_login", sev, f"PermitRootLogin:{ln}", f"PermitRootLogin {v}",
                f"SSH allows root login (PermitRootLogin {v}). Developers should never log in as root directly.",
                "Direct root SSH widens the blast radius of a stolen key/password and removes per-user attribution.",
                "Set `PermitRootLogin no`; use a normal account + sudo.",
                _poc(["sshd -T 2>/dev/null | grep -i permitrootlogin",
                      "ssh -o PreferredAuthentications=none -o BatchMode=yes root@<host>  # observe if root is accepted"],
                     "`permitrootlogin yes/prohibit-password` from `sshd -T` confirms it.",
                     ["1. On the host run `sshd -T | grep permitrootlogin`.", "2. Or attempt a root SSH and see if it is offered."]))

        # Password authentication (brute-forceable; devs should use keys)
        ln, v = seen.get("passwordauthentication", (0, ""))
        if v.lower() == "yes" or "passwordauthentication" not in seen:
            add("ssh_password_auth_enabled", "medium",
                f"PasswordAuthentication:{ln or '?'}", f"PasswordAuthentication {v or '(default yes)'}",
                "SSH password authentication is enabled - the shared workspace SSH is brute-forceable and phishable.",
                "Passwords can be guessed/sprayed/phished; key-only auth removes that whole class.",
                "Set `PasswordAuthentication no` and `KbdInteractiveAuthentication no`; require SSH keys (+ ideally MFA).",
                _poc(["sshd -T 2>/dev/null | grep -i passwordauthentication",
                      "ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no <user>@<host>  # a password prompt = enabled"],
                     "A password prompt (not 'Permission denied (publickey)') confirms password auth is on.",
                     ["1. `sshd -T | grep passwordauthentication`.", "2. Or force password auth and see if prompted."]))

        # Empty passwords
        ln, v = seen.get("permitemptypasswords", (0, ""))
        if v.lower() == "yes":
            add("ssh_permit_empty_passwords", "critical", f"PermitEmptyPasswords:{ln}", f"PermitEmptyPasswords {v}",
                "SSH permits empty passwords - any account with a blank password is open.",
                "An account with no password is directly loginnable by anyone.",
                "Set `PermitEmptyPasswords no`.",
                _poc(["sshd -T 2>/dev/null | grep -i permitemptypasswords"],
                     "`permitemptypasswords yes` confirms it.",
                     ["Run `sshd -T | grep permitemptypasswords` on the host."]))

        # Protocol 1
        ln, v = seen.get("protocol", (0, ""))
        if v.strip() == "1" or "1" in v.split(","):
            add("ssh_protocol_1", "critical", f"Protocol:{ln}", f"Protocol {v}",
                "SSH protocol 1 is enabled - cryptographically broken.",
                "SSHv1 is trivially attackable (MITM, key recovery).",
                "Remove `Protocol 1`; use protocol 2 only (default on modern OpenSSH).",
                _poc(["ssh -1 <user>@<host>  # a v1 handshake succeeding = enabled"],
                     "A successful `-1` handshake confirms protocol 1.",
                     ["Attempt `ssh -1 <host>`; modern servers refuse it."]))

        # Weak algorithms
        for key, bad, rule, label in (
            ("ciphers", _WEAK_CIPHERS, "ssh_weak_ciphers", "ciphers"),
            ("macs", _WEAK_MACS, "ssh_weak_macs", "MACs"),
            ("kexalgorithms", _WEAK_KEX, "ssh_weak_kex", "key-exchange algorithms"),
        ):
            ln, v = seen.get(key, (0, ""))
            low = v.lower()
            hit = [b.strip() for b in bad if b in low]
            if hit:
                add(rule, "high" if key != "macs" else "medium", f"{key}:{ln}", f"{key} {v}",
                    f"SSH offers weak {label}: {', '.join(sorted(set(hit)))}.",
                    f"Weak {label} allow downgrade / cryptographic attacks on the session.",
                    f"Restrict `{key}` to modern values only (e.g. chacha20-poly1305, aes-256-gcm, curve25519-sha256, hmac-sha2-512-etm).",
                    _poc([f"ssh -vv <user>@<host> 2>&1 | grep -i 'kex\\|cipher\\|mac'",
                          "nmap --script ssh2-enum-algos -p 22 <host>", "ssh-audit <host>"],
                         f"The negotiated/offered {label} list includes the weak entries above.",
                         ["1. Run `ssh-audit <host>` (or nmap ssh2-enum-algos).", "2. Check the offered algorithm list."]))

        # No per-user/group restriction (relates to cross-tenant isolation)
        if not any(k in seen for k in ("allowusers", "allowgroups", "match")):
            add("ssh_no_user_restriction", "low", "AllowUsers", "(no AllowUsers/AllowGroups/Match)",
                "sshd has no AllowUsers/AllowGroups/Match restriction - every system account that can authenticate may reach SSH.",
                "Without an allowlist, a stray/service account becomes an SSH entry point; per-tenant scoping is not enforced here.",
                "Add `AllowUsers`/`AllowGroups` (or `Match` blocks) to scope SSH to the intended developers only.",
                _poc(["sshd -T 2>/dev/null | grep -iE 'allowusers|allowgroups'"],
                     "Empty allowusers/allowgroups confirms no restriction.",
                     ["Run `sshd -T | grep -i allowusers` - empty = unrestricted."]))

        # X11 / agent / TCP forwarding (tunneling / lateral movement aids)
        ln, v = seen.get("x11forwarding", (0, ""))
        if v.lower() == "yes":
            add("ssh_x11_forwarding", "low", f"X11Forwarding:{ln}", f"X11Forwarding {v}",
                "X11 forwarding is enabled - expands the attack surface for a compromised client.",
                "A malicious X11 client/server can capture input or escalate on the peer.",
                "Set `X11Forwarding no` unless explicitly required.",
                _poc(["sshd -T 2>/dev/null | grep -i x11forwarding"], "`x11forwarding yes` confirms it.",
                     ["Run `sshd -T | grep x11forwarding`."]))

        return out

    def count_documents(self, content: str) -> int:
        return 1 if content.strip() else 0
