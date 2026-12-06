"""Active Directory collector (read-only, LDAP-attribute based).

Input (what an authorised read-only LDAP search returns, as plain JSON):
  {"domain": "corp.local", "domain_sid": "S-1-5-21-...", "entries": [ {"dn", "objectClass": [...], "objectSid", "sAMAccountName", "memberOf": [dn],
   "member": [dn], "primaryGroupID", "userAccountControl", "servicePrincipalName": [...], "msDS-AllowedToDelegateTo": [...], "adminCount",
   "nTSecurityDescriptor": "<SDDL string>", "trustPartner", "trustDirection", "trustAttributes", "lastLogonTimestamp", "pwdLastSet", "distinguishedName"} ]}.
`fetch_live` performs that search with ldap3 and the attributes listed in ATTRS (never password/hash/key attributes); the credential is read from the
environment variable NAMED by the connector's credential_ref, never from stored config. The live path has not been run against a real domain here.

Never requested or stored: unicodePwd, dBCSPwd, supplementalCredentials, ntPwdHistory, tickets, LAPS passwords, BitLocker keys.
Not collected (caveats): ACL inheritance/propagation flags and object-type scoping beyond the known GUIDs, GPO contents, Kerberos ticket/policy runtime state,
SID history, cross-forest objects not in the export.
"""
from __future__ import annotations

import os
import re
import time
from typing import Any, Dict, List, Optional, Set, Tuple

from siorf.identity.model import Bundle, CollectorError, Edge, Evidence, Node, as_list, need

SOURCE = "ldap:active-directory"
ATTRS = ["distinguishedName", "objectClass", "objectSid", "sAMAccountName", "memberOf", "member", "primaryGroupID", "userAccountControl", "servicePrincipalName",
         "msDS-AllowedToDelegateTo", "adminCount", "nTSecurityDescriptor", "trustPartner", "trustDirection", "trustAttributes", "lastLogonTimestamp", "pwdLastSet", "description"]
CAVEATS = ["ACL inheritance/propagation flags and object-type scoping beyond the known GUIDs are not evaluated",
           "GPO contents, Kerberos runtime policy/ticket state and SID history were not collected",
           "Only objects present in the export are analysed; cross-forest and deleted objects are unknown"]
UAC = {"DISABLED": 0x2, "SERVER_TRUST": 0x2000, "NOT_DELEGATED": 0x100000, "DONT_EXPIRE": 0x10000, "TRUSTED_FOR_DELEGATION": 0x80000, "DONT_REQ_PREAUTH": 0x400000,
       "TRUSTED_TO_AUTH_FOR_DELEGATION": 0x1000000, "PASSWD_NOTREQD": 0x20}
PRIV_RIDS = {512: ("Domain Admins", "critical"), 518: ("Schema Admins", "critical"), 519: ("Enterprise Admins", "critical"), 544: ("Administrators", "critical"),
             548: ("Account Operators", "high"), 549: ("Server Operators", "high"), 550: ("Print Operators", "high"), 551: ("Backup Operators", "high")}
GUID_MEMBER = "bf9679c0-0de6-11d0-a285-00aa003049e2"
GUID_FORCE_CHANGE_PW = "00299570-246d-11d0-a768-00aa006e0529"
GUID_DS_REPL = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
GUID_DS_REPL_ALL = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
SDDL_ALIAS = {"SY": "S-1-5-18", "BA": "S-1-5-32-544", "AU": "S-1-5-11", "WD": "S-1-1-0", "CO": "S-1-3-0", "PS": "S-1-5-10", "AO": "S-1-5-32-548", "PO": "S-1-5-32-550",
              "BO": "S-1-5-32-551", "SO": "S-1-5-32-549", "ED": "S-1-5-9", "RS": "S-1-5-32-575"}
DOMAIN_RID_ALIAS = {"DA": 512, "DU": 513, "DG": 514, "DC": 515, "DD": 516, "EA": 519, "SA": 518, "CA": 517, "LA": 500, "RO": 498}
RIGHT_TOKENS = {"GA": "GenericAll", "GW": "GenericWrite", "WD": "WriteDacl", "WO": "WriteOwner", "WP": "WriteProperty", "CR": "ControlAccess", "SD": "Delete", "DT": "DeleteTree", "RP": "ReadProperty", "SW": "Self"}


def fetch_live(server: str, base_dn: str, bind_dn: str, credential_ref: str, use_ssl: bool = True, page_size: int = 500, timeout: int = 60) -> Dict[str, Any]:
    """Read-only paged LDAP search. The bind password comes from os.environ[credential_ref] (the connector stores only that NAME)."""
    secret = os.environ.get(credential_ref)
    if not secret:
        raise CollectorError(f"environment variable {credential_ref!r} (the credential reference) is not set on the server")
    from ldap3 import ALL, NTLM, SUBTREE, Connection, Server  # lazy: parsers and tests do not need it
    conn = Connection(Server(server, use_ssl=use_ssl, get_info=ALL, connect_timeout=timeout), user=bind_dn, password=secret, authentication=NTLM, auto_bind=True, receive_timeout=timeout)
    try:
        entries: List[Dict[str, Any]] = []
        gen = conn.extend.standard.paged_search(base_dn, "(|(objectClass=user)(objectClass=group)(objectClass=computer)(objectClass=trustedDomain)(objectClass=domainDNS))", search_scope=SUBTREE,
                                                attributes=ATTRS, paged_size=page_size, generator=True)
        for item in gen:
            if item.get("type") == "searchResEntry":
                entries.append({"dn": item["dn"], **{k: v for k, v in item["attributes"].items() if k in ATTRS}})
        dom = ".".join(p.split("=", 1)[1] for p in base_dn.split(",") if p.lower().startswith("dc="))
        sid = next((e.get("objectSid") for e in entries if "domainDNS" in as_list(e.get("objectClass"))), None)
        return {"domain": dom, "domain_sid": sid, "entries": entries}
    finally:
        conn.unbind()


# ------------------------------------------------------------------------------------------------ SDDL
def parse_sddl(sddl: str, domain_sid: str) -> Tuple[Optional[str], List[Dict[str, Any]]]:
    """Returns (owner_sid, aces). Each ace: {type: 'allow'|'deny', trustee, rights:[names], mask, object_type}. Inherit-only ACEs are skipped."""
    owner = None
    m = re.search(r"O:(.+?)(?=G:|D:|S:|$)", sddl)          # owner runs up to the next section marker ("O:DAG:..." = owner DA, group-marker G:)
    if m:
        owner = _sid(m.group(1), domain_sid)
    aces: List[Dict[str, Any]] = []
    for body in re.findall(r"\(([^()]*)\)", sddl):
        f = body.split(";")
        if len(f) < 6 or f[0] not in ("A", "D", "OA", "OD"):
            continue
        if "IO" in f[1]:
            continue
        rights, mask = _rights(f[2])
        aces.append({"type": "allow" if f[0] in ("A", "OA") else "deny", "trustee": _sid(f[5], domain_sid), "rights": rights, "mask": mask, "object_type": f[3].lower() or None})
    return owner, aces


def _sid(tok: str, domain_sid: str) -> str:
    tok = tok.strip()
    if tok in SDDL_ALIAS:
        return SDDL_ALIAS[tok]
    if tok in DOMAIN_RID_ALIAS:
        return f"{domain_sid}-{DOMAIN_RID_ALIAS[tok]}"
    return tok


def _rights(s: str) -> Tuple[List[str], int]:
    if s.lower().startswith("0x"):
        mask = int(s, 16)
        names: Set[str] = set()
        if mask & 0x10000000 or (mask & 0xF01FF) == 0xF01FF:          # GENERIC_ALL, or AD "Full control" (0xF01FF: no SYNCHRONIZE bit in directory ACEs)
            names.add("GenericAll")
        if mask & 0x40000000:
            names.add("GenericWrite")
        if mask & 0x40000:
            names.add("WriteDacl")
        if mask & 0x80000:
            names.add("WriteOwner")
        if mask & 0x20:
            names.add("WriteProperty")
        if mask & 0x100:
            names.add("ControlAccess")
        if mask & 0x8:
            names.add("Self")
        return sorted(names), mask
    toks = [s[i:i + 2] for i in range(0, len(s), 2)]
    return sorted({RIGHT_TOKENS[t] for t in toks if t in RIGHT_TOKENS}), 0


# ------------------------------------------------------------------------------------------------ collection
def _one(v: Any) -> Any:
    return v[0] if isinstance(v, (list, tuple)) and v else v


def collect(payload: Any, collected_at: Optional[float] = None) -> Bundle:
    need(isinstance(payload, dict) and isinstance(payload.get("entries"), list) and payload.get("domain"), "expected {'domain','domain_sid','entries':[...]} (LDAP search result)")
    ts = collected_at or time.time()
    dom, dsid = str(payload["domain"]).lower(), str(payload.get("domain_sid") or "")
    b = Bundle("active_directory", dom, ts, caveats=list(CAVEATS))
    b.warnings += ["domain_sid not supplied: well-known domain RIDs in ACLs cannot be resolved"] if not dsid else []
    domkey = f"ad:{dom}"
    b.add_node(Node(domkey, "account", dom, "active_directory", {"domain": dom, "domain_sid": dsid, "kind_detail": "domain"}, Evidence(SOURCE, "domain", ts, scope=dom)))
    sid_key: Dict[str, str] = {}
    dn_key: Dict[str, str] = {}
    rid_group: Dict[int, str] = {}
    raw: List[Tuple[str, Dict[str, Any], int]] = []

    def ev(i: int, attr: str) -> Evidence:
        return Evidence(SOURCE, f"entries[{i}].{attr}", ts, scope=dom)
    for i, e in enumerate(payload["entries"]):
        if not isinstance(e, dict):
            b.warnings.append(f"entries[{i}] is not an object and was skipped")
            continue
        classes = {str(c).lower() for c in as_list(e.get("objectClass"))}
        dn, sid = str(e.get("dn") or e.get("distinguishedName") or ""), str(_one(e.get("objectSid")) or "")
        name = str(_one(e.get("sAMAccountName")) or dn.split(",")[0].split("=", 1)[-1] or "?")
        if "trusteddomain" in classes:
            tkey = f"ad:{str(_one(e.get('trustPartner')) or name).lower()}"
            attrs = {"external": True, "domain": str(_one(e.get("trustPartner")) or name).lower()}
            b.add_node(Node(tkey, "account", attrs["domain"], "active_directory", attrs, ev(i, "trustPartner")))
            direction = int(_one(e.get("trustDirection")) or 0)
            tattr = int(_one(e.get("trustAttributes")) or 0)
            conds = [] if tattr & 0x4 else ["SID filtering (quarantine) is not enabled on this trust"]
            if direction in (2, 3):     # 2 = outbound, 3 = bidirectional: our domain TRUSTS the partner's principals
                b.add_edge(Edge("TRUSTS", domkey, tkey, "observed", conds, "configuration", ev(i, "trustAttributes"), {"trust_direction": direction, "trust_attributes": tattr, "transitive": bool(tattr & 0x8), "forest": bool(tattr & 0x8)}))
            if direction in (1, 3):
                b.add_edge(Edge("TRUSTS", tkey, domkey, "observed", [], "configuration", ev(i, "trustDirection"), {"trust_direction": direction, "direction_note": "partner trusts this domain"}))
            continue
        if "domaindns" in classes:
            b.nodes[domkey].attrs["distinguished_name"] = dn
            raw.append((domkey, e, i))
            dn_key[dn.lower()] = domkey
            continue
        if not sid:
            b.warnings.append(f"entries[{i}] ({dn[:60]}) has no objectSid and was skipped")
            continue
        uac = int(_one(e.get("userAccountControl")) or 0)
        spns = [str(x) for x in as_list(e.get("servicePrincipalName"))]
        is_group, is_comp = "group" in classes, "computer" in classes
        kind = "group" if is_group else ("host" if is_comp else ("service_account" if (spns or "msds-managedserviceaccount" in classes or "msds-groupmanagedserviceaccount" in classes) else "user"))
        key = f"ad:{dom}:{sid}"
        rid = int(sid.rsplit("-", 1)[-1]) if sid.rsplit("-", 1)[-1].isdigit() else None
        attrs: Dict[str, Any] = {"sid": sid, "dn": dn, "domain": dom, "enabled": not (uac & UAC["DISABLED"]), "uac": uac, "spn": spns[:20], "admin_count": int(_one(e.get("adminCount")) or 0),
                                 "delegation_unconstrained": bool(uac & UAC["TRUSTED_FOR_DELEGATION"]) and not (uac & UAC["SERVER_TRUST"]), "delegation_protocol_transition": bool(uac & UAC["TRUSTED_TO_AUTH_FOR_DELEGATION"]),
                                 "delegation_targets": [str(x) for x in as_list(e.get("msDS-AllowedToDelegateTo"))][:20], "no_preauth": bool(uac & UAC["DONT_REQ_PREAUTH"]), "password_never_expires": bool(uac & UAC["DONT_EXPIRE"]),
                                 "password_not_required": bool(uac & UAC["PASSWD_NOTREQD"]), "is_dc": bool(uac & UAC["SERVER_TRUST"]) or int(_one(e.get("primaryGroupID")) or 0) == 516, "sensitive_not_delegated": bool(uac & UAC["NOT_DELEGATED"]),
                                 "last_logon": _one(e.get("lastLogonTimestamp")), "pwd_last_set": _one(e.get("pwdLastSet")), "description": (str(_one(e.get("description")) or ""))[:200] or None}
        if is_group and rid in PRIV_RIDS and sid.startswith(dsid or "S-"):
            attrs["privileged_group"], attrs["privileged_severity"] = PRIV_RIDS[rid][0], PRIV_RIDS[rid][1]
        if is_group and name.lower() in ("dnsadmins", "gpo creator owners", "group policy creator owners"):
            attrs["privileged_group"], attrs["privileged_severity"] = name, "high"
        if sid == "S-1-5-32-544":
            attrs["privileged_group"], attrs["privileged_severity"] = "Administrators", "critical"
        b.add_node(Node(key, kind, name, "active_directory", attrs, ev(i, "objectSid")))
        sid_key[sid], dn_key[dn.lower()] = key, key
        if is_group and rid:
            rid_group[rid] = key
        raw.append((key, e, i))
        if kind != "host":
            b.add_edge(Edge("BELONGS_TO", key, domkey, "observed", [], "configuration", ev(i, "dn")))
    # group membership (nesting is just chained MEMBER_OF edges; primary group via primaryGroupID)
    seen_member: Set[Tuple[str, str]] = set()
    for key, e, i in raw:
        if key == domkey:
            continue
        for gdn in as_list(e.get("memberOf")):
            g = dn_key.get(str(gdn).lower())
            if g and (key, g) not in seen_member:
                seen_member.add((key, g))
                b.add_edge(Edge("MEMBER_OF", key, g, "observed", [], "configuration", ev(i, "memberOf")))
            elif not g:
                b.warnings.append(f"{b.nodes[key].name} is memberOf {str(gdn)[:60]} which is not in the export (nested exposure through it is UNKNOWN)")
        pg = e.get("primaryGroupID")
        if pg is not None and int(_one(pg)) in rid_group and (key, rid_group[int(_one(pg))]) not in seen_member:
            seen_member.add((key, rid_group[int(_one(pg))]))
            b.add_edge(Edge("MEMBER_OF", key, rid_group[int(_one(pg))], "observed", [], "configuration", ev(i, "primaryGroupID")))
    for key, e, i in raw:
        for mdn in as_list(e.get("member")):
            m = dn_key.get(str(mdn).lower())
            if m and key != domkey and (m, key) not in seen_member:
                seen_member.add((m, key))
                b.add_edge(Edge("MEMBER_OF", m, key, "observed", [], "configuration", ev(i, "member")))
    # delegation targets
    host_by_name = {n.name.lower().rstrip("$"): k for k, n in b.nodes.items() if n.kind == "host"}
    for key, e, i in raw:
        for spn in as_list(e.get("msDS-AllowedToDelegateTo")):
            host = str(spn).split("/", 1)[-1].split(":")[0].split(".")[0].lower()
            t = host_by_name.get(host)
            if t:
                b.add_edge(Edge("DELEGATES_TO", key, t, "observed", [], "configuration", ev(i, "msDS-AllowedToDelegateTo"), {"spn": str(spn), "protocol_transition": b.nodes[key].attrs.get("delegation_protocol_transition")}))
    # ACLs: owner + escalation-primitive edges + per-object ACE summary (used by findings / evaluator)
    unresolved = 0
    for key, e, i in raw:
        sd = _one(e.get("nTSecurityDescriptor"))
        if not isinstance(sd, str) or not sd.startswith(("O:", "G:", "D:")):
            continue
        owner, aces = parse_sddl(sd, dsid)
        tnode = b.nodes[key]
        tnode.attrs["acl"] = [{"trustee": a["trustee"], "type": a["type"], "rights": a["rights"], "object_type": a["object_type"]} for a in aces[:200]]
        if owner in sid_key:
            b.add_edge(Edge("MANAGES", sid_key[owner], key, "observed", [], "configuration", ev(i, "nTSecurityDescriptor.Owner"), {"relationship": "owner", "note": "the owner can always rewrite the DACL"}))
        for a in aces:
            if a["type"] != "allow":
                continue
            src = sid_key.get(a["trustee"])
            if src is None:
                unresolved += 1
                continue
            if src == key:
                continue
            r, ot = set(a["rights"]), a["object_type"]
            loc = ev(i, "nTSecurityDescriptor.DACL")
            kind = tnode.kind
            full = "GenericAll" in r
            repl = ot in (GUID_DS_REPL, GUID_DS_REPL_ALL)
            if key == domkey and (full or "WriteDacl" in r or "WriteOwner" in r or repl):
                b.nodes[src].attrs.setdefault("domain_acl_rights", [])
                if (full or "WriteDacl" in r or "WriteOwner" in r):
                    b.nodes[src].attrs["domain_acl_rights"].append("GenericAll/WriteDacl/WriteOwner on the domain object")
                if repl:
                    b.nodes[src].attrs.setdefault("dcsync_guids", [])
                    b.nodes[src].attrs["dcsync_guids"].append(ot)
                continue
            if kind == "group" and (full or "GenericWrite" in r or (("WriteProperty" in r or "Self" in r) and ot in (None, GUID_MEMBER)) ):
                b.add_edge(Edge("CAN_MODIFY", src, key, "inferred", [], "escalation-primitive", loc, {"gives_access_as_target": True, "mechanism": f"ACL grants {sorted(r)} on group {tnode.name}: can add itself to the group (AddMember)", "action": "AddMember", "right": sorted(r)}))
            elif kind in ("user", "service_account") and (full or ("ControlAccess" in r and ot in (None, GUID_FORCE_CHANGE_PW))):
                b.add_edge(Edge("CAN_IMPERSONATE", src, key, "inferred", [], "escalation-primitive", loc, {"gives_access_as_target": True, "mechanism": f"ACL grants {sorted(r)} on user {tnode.name}: can reset the password (ForceChangePassword)", "action": "ForceChangePassword", "right": sorted(r)}))
            elif kind in ("user", "service_account", "group", "host") and ("WriteDacl" in r or "WriteOwner" in r or (full and kind == "host") or ("GenericWrite" in r and kind != "group")):
                b.add_edge(Edge("CAN_MODIFY", src, key, "inferred", [], "escalation-primitive", loc, {"gives_access_as_target": True, "mechanism": f"ACL grants {sorted(r)} on {tnode.name}: can grant itself full control over it", "action": "WriteDacl/WriteOwner/GenericWrite", "right": sorted(r)}))
    if unresolved:
        b.warnings.append(f"{unresolved} ACEs name trustees that are not in the export (e.g. SIDs of other domains); their effect is UNKNOWN")
    return b
