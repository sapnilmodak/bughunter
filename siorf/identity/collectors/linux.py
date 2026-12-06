"""Linux identity collector (read-only, file-content based).

Input: {"host": "name", "passwd": "<text of /etc/passwd>", "group": "<text of /etc/group>", "sudoers": ["<text of /etc/sudoers>", "<text of
a /etc/sudoers.d/* file>", ...], "services": [{"unit": "app.service", "user": "svc-app"}]}. Reading those files needs read access only.

Never stored: the password field of /etc/passwd (a non-'x' value is counted in a warning, not kept), shadow data, SSH private keys.
Not collected (caveats): PAM stacks, LDAP/SSSD-provided identities, file ACL analysis, authorized_keys content.
Sudoers support is deliberately limited to User/Cmnd/Runas aliases and the `who host=(runas) [TAGS:] commands` form; unsupported
constructs are reported as warnings so a rule is never silently dropped.
"""
from __future__ import annotations

import re
import time
from typing import Any, Dict, List, Optional

from siorf.identity.model import Attachment, Bundle, CollectorError, Edge, Evidence, Node, Policy, need

CAVEATS = ["PAM configuration, LDAP/SSSD identities and file ACLs were not collected",
           "Sudo rules are parsed from file text; `Defaults` options, Host_Alias matching and negation (!) are not evaluated"]
NOLOGIN = ("nologin", "false")


def collect(payload: Any, collected_at: Optional[float] = None) -> Bundle:
    need(isinstance(payload, dict) and isinstance(payload.get("passwd"), str), "expected {'host','passwd','group','sudoers'} with passwd as text")
    host = str(payload.get("host") or "host")
    ts = collected_at or time.time()
    b = Bundle("linux", host, ts, caveats=list(CAVEATS))
    hostkey = f"linux:{host}"
    b.add_node(Node(hostkey, "host", host, "linux", {}, Evidence("linux:collector", "host", ts, scope=host)))

    def ev(src: str, line: int) -> Evidence:
        return Evidence(f"linux:{src}", f"line {line}", ts, scope=host)

    uid_to_user: Dict[str, str] = {}
    gid_to_group: Dict[str, str] = {}
    hashed = 0
    for n, line in enumerate(payload["passwd"].splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        f = line.split(":")
        if len(f) < 7:
            b.warnings.append(f"/etc/passwd line {n} is malformed and was skipped")
            continue
        name, pw, uid, gid, _gecos, home, shell = f[0], f[1], f[2], f[3], f[4], f[5], f[6]
        if pw not in ("x", "*", "!", "!!", ""):
            hashed += 1                                        # counted, NOT stored
        svc = shell.rsplit("/", 1)[-1] in NOLOGIN or (uid.isdigit() and 0 < int(uid) < 1000)
        key = f"{hostkey}:user:{name}"
        b.add_node(Node(key, "service_account" if svc else "user", name, "linux", {"uid": int(uid) if uid.isdigit() else None, "gid": gid, "home": home, "shell": shell,
                                                                                  "interactive_login": shell.rsplit('/', 1)[-1] not in NOLOGIN, "uid0": uid == "0"}, ev("/etc/passwd", n)))
        uid_to_user[name] = key
        uid_to_user[f"gid:{gid}:{name}"] = key
    if hashed:
        b.warnings.append(f"{hashed} /etc/passwd entries carry a password hash field; it was not read into the graph (hashes belong in /etc/shadow)")
    members: List[tuple] = []
    for n, line in enumerate((payload.get("group") or "").splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        f = line.split(":")
        if len(f) < 4:
            b.warnings.append(f"/etc/group line {n} is malformed and was skipped")
            continue
        gkey = f"{hostkey}:group:{f[0]}"
        b.add_node(Node(gkey, "group", f[0], "linux", {"gid": f[2]}, ev("/etc/group", n)))
        gid_to_group[f[2]] = gkey
        for m in [x for x in f[3].split(",") if x]:
            members.append((m, gkey, n))
    for m, gkey, n in members:
        ukey = uid_to_user.get(m)
        if ukey:
            b.add_edge(Edge("MEMBER_OF", ukey, gkey, "observed", [], "configuration", ev("/etc/group", n)))
        else:
            b.warnings.append(f"/etc/group lists member {m!r} that is not in /etc/passwd")
    for k, ukey in list(uid_to_user.items()):                  # primary group membership
        if k.startswith("gid:"):
            _, gid, _name = k.split(":", 2)
            if gid in gid_to_group:
                b.add_edge(Edge("MEMBER_OF", ukey, gid_to_group[gid], "observed", [], "configuration", Evidence("linux:/etc/passwd", f"primary gid {gid}", ts, scope=host)))
    _sudoers(b, host, payload.get("sudoers") or [], uid_to_user, ts)
    for i, s in enumerate(payload.get("services") or []):
        if isinstance(s, dict) and s.get("unit") and s.get("user") in uid_to_user:
            ukey = uid_to_user[s["user"]]
            skey = f"{hostkey}:service/{s['unit']}"
            b.add_node(Node(skey, "k8s_resource", s["unit"], "linux", {"service": True}, Evidence("linux:systemd", f"services[{i}]", ts, scope=host)))
            b.add_edge(Edge("RUNS_AS", skey, ukey, "observed", [], "configuration", Evidence("linux:systemd", f"services[{i}]", ts, scope=host)))
    return b


_TAG = re.compile(r"\b(?:NO)?(?:PASSWD|EXEC|SETENV|LOG_INPUT|LOG_OUTPUT|MAIL|FOLLOW|INTERCEPT):\s*")
_RULE = re.compile(r"^(?P<who>\S+)\s+(?P<host>[^=\s]+)\s*=\s*(?:\((?P<runas>[^)]*)\))?\s*(?P<rest>.+)$")


def _sudoers(b: Bundle, host: str, files: List[str], users: Dict[str, str], ts: float) -> None:
    aliases: Dict[str, Dict[str, List[str]]] = {"User_Alias": {}, "Cmnd_Alias": {}, "Runas_Alias": {}, "Host_Alias": {}}
    rule_no = 0
    for fi, text in enumerate(files if isinstance(files, list) else [files]):
        logical: List[tuple] = []
        buf, start = "", 0
        for n, raw in enumerate(str(text).splitlines(), 1):
            line = raw.split("#", 1)[0].rstrip() if not raw.lstrip().startswith("#include") else ""
            if line.endswith("\\"):
                buf, start = buf + line[:-1] + " ", start or n
                continue
            logical.append((start or n, (buf + line).strip()))
            buf, start = "", 0
        for n, line in logical:
            if not line or line.startswith("Defaults"):
                continue
            head = line.split(None, 1)[0]
            if head in aliases:
                for part in line.split(":"):
                    m = re.match(r"\s*(?:\w+_Alias\s+)?(\w+)\s*=\s*(.+)", part)
                    if m:
                        aliases[head][m.group(1)] = [x.strip() for x in m.group(2).split(",")]
                continue
            m = _RULE.match(line)
            if not m:
                b.warnings.append(f"sudoers file {fi} line {n}: unsupported construct skipped: {line[:60]!r}")
                continue
            who, runas, rest = m.group("who"), (m.group("runas") or "root").split(":")[0].strip() or "root", m.group("rest")
            tags = {t.strip() for t in re.findall(r"(\w+):", rest)}
            # only real tags are removed, and escapes undone, so that arguments such as `user\:group` survive for argument matching
            cmds = [re.sub(r"\\([,:=\\])", r"\1", c.strip()) for c in re.split(r"(?<!\\),", _TAG.sub("", rest)) if c.strip()]
            cmds = [x for c in cmds for x in (aliases["Cmnd_Alias"].get(c) or [c])]
            negated = [c for c in cmds if c.startswith("!")]
            if negated:                     # a negation can narrow a grant in ways this parser does not model: say so instead of guessing
                b.warnings.append(f"sudoers file {fi} line {n}: unsupported construct: command negation {negated} is not evaluated (the rule is treated as granting only its non-negated commands)")
                cmds = [c for c in cmds if not c.startswith("!")]
            runas_l = [x for r in runas.split(",") for x in (aliases["Runas_Alias"].get(r.strip()) or [r.strip()])]
            for w in (aliases["User_Alias"].get(who) or [who]):
                rule_no += 1
                pkey = f"linux:{host}:sudo/{rule_no}"
                loc = f"sudoers[{fi}] line {n}"
                evd = Evidence("linux:/etc/sudoers", loc, ts, scope=host)
                b.policies[pkey] = Policy(pkey, f"sudo rule {rule_no}: {line[:80]}", "linux", "sudo", {"who": w, "runas": runas_l, "commands": cmds, "nopasswd": "NOPASSWD" in tags, "line": line}, evd)
                if w.startswith("%"):
                    pk = next((k for k, nd in b.nodes.items() if nd.kind == "group" and nd.name == w[1:]), None)
                else:
                    pk = users.get(w)
                if pk is None:
                    pk = f"linux:{host}:principal/{w}"
                    b.add_node(Node(pk, "group" if w.startswith("%") else "user", w.lstrip("%"), "linux", {"referenced_by_sudoers_only": True}, evd))
                b.attachments.append(Attachment(pk, pkey, "identity", evd))
