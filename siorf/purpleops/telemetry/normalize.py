"""Pure functions: one source record (dict, or a syslog line) -> the unified ANAVESHAK security event. Field names follow ECS where one exists.

Rules: a record without a usable timestamp, or one that cannot be classified as a mapping, is REJECTED (the caller dead-letters it); nothing is guessed silently. Every assumption made (e.g. a naive
timestamp read as UTC) is listed in `notes`. The whole (redacted) source record is preserved by the caller, so fields this module does not understand are not lost."""
from __future__ import annotations

import math
import re
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

CATEGORIES = ("authentication", "identity", "process", "network", "dns", "firewall", "endpoint_alert", "ids_alert", "cloud_audit", "application", "configuration", "control_action", "other")
OUTCOMES = ("success", "failure", "blocked", "allowed", "unknown")
SEVERITIES = ("info", "low", "medium", "high", "critical")
FORMATS = ("generic", "ecs", "suricata_eve", "zeek", "wazuh", "syslog", "otlp", "splunk", "ms_defender", "ms_sentinel", "crowdstrike_falcon", "pan_os", "fortinet")
STRINGS = ("source_event_id", "event_type", "asset_ref", "identity_ref", "rule_ref", "src_ip", "dst_ip", "host", "user_name", "process_name", "correlation_ref")
TECH = re.compile(r"^T\d{4}(\.\d{3})?$")
MAX_FUTURE = 86400.0


class Rejected(ValueError):
    pass


def dig(d: Any, path: str) -> Any:
    """`a.b` from either {"a.b": ..} or {"a": {"b": ..}}."""
    if isinstance(d, dict) and path in d:
        return d[path]
    for part in path.split("."):
        if not isinstance(d, dict) or part not in d:
            return None
        d = d[part]
    return d


def first(d: Any, *paths: str) -> Any:
    for p in paths:
        v = dig(d, p)
        if v not in (None, "", []):
            return v
    return None


def parse_time(v: Any, notes: List[str]) -> float:
    if isinstance(v, bool) or v is None or v == "":
        raise Rejected("event has no timestamp")
    if isinstance(v, str) and re.fullmatch(r"\d{9,19}(\.\d+)?", v.strip()):
        v = float(v)
    if isinstance(v, (int, float)):
        x = float(v)
        if not math.isfinite(x) or x <= 0:
            raise Rejected("timestamp is not a positive number")
        for limit, div in ((1e17, 1e9), (1e14, 1e6), (1e11, 1e3)):
            if x >= limit:
                return x / div
        return x
    s = str(v).strip().replace("Z", "+00:00")
    s = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", s)
    s = re.sub(r"(\.\d{6})\d+", r"\1", s)
    try:
        d = datetime.fromisoformat(s)
    except ValueError:
        raise Rejected(f"unreadable timestamp: {str(v)[:60]}")
    if d.tzinfo is None:
        notes.append("timestamp had no time zone; read as UTC")
        d = d.replace(tzinfo=timezone.utc)
    return d.timestamp()


def severity_of(v: Any) -> str:
    s = str(v).strip().lower() if v is not None else ""
    return {"informational": "info", "information": "info", "debug": "info", "notice": "low", "warning": "medium", "warn": "medium", "error": "high", "err": "high", "fatal": "critical",
            "crit": "critical", "alert": "critical", "emerg": "critical"}.get(s, s if s in SEVERITIES else "info")


def outcome_of(v: Any) -> str:
    s = str(v).strip().lower() if v is not None else ""
    return {"allow": "allowed", "accept": "allowed", "pass": "allowed", "permitted": "allowed", "deny": "blocked", "denied": "blocked", "drop": "blocked", "dropped": "blocked", "block": "blocked",
            "reject": "blocked", "prevented": "blocked", "quarantined": "blocked", "succeeded": "success", "ok": "success", "failed": "failure", "fail": "failure"}.get(s, s if s in OUTCOMES else "unknown")


def techniques_of(*values: Any) -> List[str]:
    out: List[str] = []
    for v in values:
        for item in (v if isinstance(v, list) else [v]):
            t = str(item or "").strip().upper()
            if TECH.match(t) and t not in out:
                out.append(t)
    return out[:20]


def _generic(r: Dict[str, Any]) -> Dict[str, Any]:
    out = {k: r.get(k) for k in STRINGS}
    out.update(category=r.get("category"), event_time=r.get("event_time", r.get("timestamp")), severity=r.get("severity"), outcome=r.get("outcome"), techniques=r.get("techniques"),
               validation_id=r.get("validation_id"), campaign_id=r.get("campaign_id"))
    return out


_ECS_CATEGORY = {"authentication": "authentication", "iam": "identity", "process": "process", "network": "network", "intrusion_detection": "ids_alert", "malware": "endpoint_alert",
                 "configuration": "configuration", "web": "application", "database": "application", "session": "authentication", "driver": "process", "file": "other", "host": "configuration"}


def _ecs(r: Dict[str, Any]) -> Dict[str, Any]:
    cats = first(r, "event.category") or []
    cats = cats if isinstance(cats, list) else [cats]
    category = next((_ECS_CATEGORY[c] for c in cats if c in _ECS_CATEGORY), "other")
    if first(r, "dns.question.name"):
        category = "dns"
    elif first(r, "cloud.provider") and category in ("other", "configuration", "identity"):
        category = "cloud_audit"
    elif first(r, "event.kind") == "alert" and category == "process":
        category = "endpoint_alert"
    return dict(category=category, event_time=r.get("@timestamp"), source_event_id=first(r, "event.id"), event_type=first(r, "event.action", "event.code", "event.type"),
                severity=first(r, "log.level", "event.severity_name"), outcome=first(r, "event.outcome", "network.action"), rule_ref=first(r, "rule.id", "rule.name"), src_ip=first(r, "source.ip"),
                dst_ip=first(r, "destination.ip"), host=first(r, "host.name", "host.hostname"), user_name=first(r, "user.name"), process_name=first(r, "process.name", "process.executable"),
                techniques=first(r, "threat.technique.id"), correlation_ref=first(r, "labels.anaveshak_correlation", "trace.id"), validation_id=first(r, "labels.anaveshak_validation"))


def _suricata(r: Dict[str, Any]) -> Dict[str, Any]:
    kind = str(r.get("event_type") or "")
    if not kind:
        raise Rejected("not a Suricata EVE record (no event_type)")
    alert = r.get("alert") or {}
    sev = {1: "high", 2: "medium", 3: "low"}.get(alert.get("severity"), "info")
    category = "ids_alert" if kind == "alert" else "dns" if kind == "dns" else "application" if kind in ("http", "tls", "smtp") else "network"
    meta = alert.get("metadata") or {}
    return dict(category=category, event_time=r.get("timestamp"), event_type=kind, severity=sev, outcome=alert.get("action"), rule_ref=str(alert["signature_id"]) if alert.get("signature_id") else None,
                src_ip=r.get("src_ip"), dst_ip=r.get("dest_ip"), host=r.get("host") if isinstance(r.get("host"), str) else None, correlation_ref=str(r["flow_id"]) if r.get("flow_id") else None,
                source_event_id=None, techniques=meta.get("mitre_technique_id"))


def _zeek(r: Dict[str, Any]) -> Dict[str, Any]:
    path = str(r.get("_path") or "")
    if not path:
        path = "dns" if "query" in r else "http" if "method" in r else "notice" if "note" in r else "conn" if "id.orig_h" in r else ""
    if not path:
        raise Rejected("not a recognised Zeek JSON record")
    category = {"dns": "dns", "notice": "ids_alert", "http": "application", "ssl": "application", "ssh": "authentication"}.get(path, "network")
    ok = r.get("auth_success")
    return dict(category=category, event_time=r.get("ts"), event_type=path, source_event_id=None, correlation_ref=r.get("uid"), src_ip=dig(r, "id.orig_h"), dst_ip=dig(r, "id.resp_h"),
                rule_ref=r.get("note"), severity="medium" if path == "notice" else "info", outcome=None if ok is None else ("success" if ok else "failure"), user_name=r.get("user") or r.get("username"))


def _wazuh(r: Dict[str, Any]) -> Dict[str, Any]:
    rule = r.get("rule")
    if not isinstance(rule, dict) or not rule.get("id"):
        raise Rejected("not a Wazuh alert (no rule.id)")
    level = int(rule.get("level") or 0)
    sev = "critical" if level >= 15 else "high" if level >= 12 else "medium" if level >= 7 else "low" if level >= 4 else "info"
    groups = " ".join(rule.get("groups") or [])
    category = "authentication" if "authentication" in groups else "ids_alert" if "ids" in groups else "firewall" if "firewall" in groups else "endpoint_alert"
    outcome = "failure" if "authentication_fail" in groups else "success" if "authentication_success" in groups else "blocked" if "firewall_drop" in groups else None
    return dict(category=category, event_time=r.get("timestamp"), source_event_id=r.get("id"), event_type=rule.get("description"), severity=sev, rule_ref=str(rule["id"]), outcome=outcome,
                host=first(r, "agent.name"), src_ip=first(r, "data.srcip"), dst_ip=first(r, "data.dstip"), user_name=first(r, "data.dstuser", "data.srcuser", "data.win.eventdata.targetUserName"),
                process_name=first(r, "data.win.eventdata.image"), techniques=first(r, "rule.mitre.id"))


def _splunk(r: Dict[str, Any]) -> Dict[str, Any]:
    """One result row of a Splunk `/services/search/jobs/{sid}/results` read (the adapter asks for a fixed field list with `| fields`, so these names are stable even though Splunk data is schema-less)."""
    if "_time" not in r:
        raise Rejected("not a Splunk search result (no _time)")
    sourcetype = str(r.get("sourcetype") or "")
    category = "authentication" if "auth" in sourcetype or "ssh" in sourcetype else "network" if "firewall" in sourcetype or "traffic" in sourcetype else "other"
    return dict(category=category, event_time=r.get("_time"), event_type=sourcetype or r.get("source"), severity=r.get("severity"), outcome=r.get("action"), host=r.get("host"),
                user_name=r.get("user"), src_ip=r.get("src_ip"), dst_ip=r.get("dest_ip"), rule_ref=r.get("signature"), source_event_id=None)


_MS_DEFENDER_CATEGORY = {"malware": "endpoint_alert", "ransomware": "endpoint_alert", "phishing": "application", "initialaccess": "endpoint_alert", "persistence": "endpoint_alert",
                         "credentialaccess": "identity", "lateralmovement": "network", "exfiltration": "network", "commandandcontrol": "network", "unwantedsoftware": "endpoint_alert"}


def _ms_defender(r: Dict[str, Any]) -> Dict[str, Any]:
    """One record of the Microsoft Graph Security API's `/v1.0/security/alerts_v2` list (alertId/createdDateTime/severity/category/techniques/evidence)."""
    if not r.get("id"):
        raise Rejected("not a Microsoft Graph security alert (no id)")
    evidence = r.get("evidence") or []
    host = next((e.get("deviceDnsName") for e in evidence if isinstance(e, dict) and e.get("deviceDnsName")), None)
    user = next((e.get("userPrincipalName") for e in evidence if isinstance(e, dict) and e.get("userPrincipalName")), None)
    ip = next((e.get("ipAddress") for e in evidence if isinstance(e, dict) and e.get("ipAddress")), None)
    outcome = "blocked" if r.get("classification") == "truePositive" and r.get("status") in ("resolved", "contained") else None
    return dict(category=_MS_DEFENDER_CATEGORY.get(str(r.get("category") or "").lower(), "endpoint_alert"), event_time=r.get("createdDateTime"), source_event_id=r.get("id"),
                event_type=r.get("title") or r.get("category"), severity=r.get("severity"), outcome=outcome, rule_ref=r.get("detectorId") or r.get("id"), host=host, user_name=user, src_ip=ip,
                techniques=r.get("techniques"))


def _ms_sentinel(r: Dict[str, Any]) -> Dict[str, Any]:
    """One flattened row of a Log Analytics `SecurityAlert` table result (the adapter turns the API's columns/rows table into one dict per row with the real column names)."""
    if "TimeGenerated" not in r:
        raise Rejected("not a Log Analytics SecurityAlert row (no TimeGenerated)")
    techniques = r.get("Techniques")
    if isinstance(techniques, str):
        techniques = re.split(r"[;,]\s*", techniques)
    return dict(category="endpoint_alert", event_time=r.get("TimeGenerated"), event_type=r.get("AlertName"), severity=r.get("AlertSeverity"), host=r.get("CompromisedEntity"),
                rule_ref=r.get("VendorName") or r.get("ProviderName"), source_event_id=r.get("SystemAlertId"), techniques=techniques, outcome="blocked" if r.get("Status") == "Resolved" else None)


def _crowdstrike_falcon(r: Dict[str, Any]) -> Dict[str, Any]:
    """One record of the Falcon Alerts API's `/alerts/entities/alerts/v2` detail (id/created_timestamp/severity_name/device/tactic/technique)."""
    if not r.get("id"):
        raise Rejected("not a CrowdStrike Falcon alert (no id)")
    device = r.get("device") or {}
    blocking = ((r.get("pattern_disposition_details") or {}).get("blocking_level") if isinstance(r.get("pattern_disposition_details"), dict) else None)
    outcome = "blocked" if blocking else ("success" if r.get("status") == "closed" else None)
    return dict(category="endpoint_alert", event_time=r.get("created_timestamp"), source_event_id=r.get("id"), event_type=r.get("tactic") or r.get("type"), severity=r.get("severity_name"),
                outcome=outcome, host=device.get("hostname"), src_ip=device.get("local_ip") or device.get("external_ip"), user_name=r.get("user_name"), rule_ref=r.get("id"),
                techniques=r.get("technique_id") or r.get("technique"))


def _pan_timestamp(v: Any) -> Any:
    """PAN-OS logs render `time_generated`/`receive_time` as `YYYY/MM/DD HH:MM:SS` (device-local time, slash-separated), not ISO-8601; make it ISO so `parse_time` can read it."""
    if isinstance(v, str) and re.match(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}$", v):
        return v.replace("/", "-", 2).replace(" ", "T", 1)
    return v


def _pan_os(r: Dict[str, Any]) -> Dict[str, Any]:
    """One `<entry>` of a PAN-OS XML API log job result (`type=log`, threat/traffic log fields: src/dst/action/rule/app/severity), flattened to a dict of attribute/child text by the adapter."""
    if not (r.get("src") or r.get("dst")):
        raise Rejected("not a PAN-OS log entry (no src/dst)")
    return dict(category="ids_alert" if r.get("threatid") else "firewall", event_time=_pan_timestamp(r.get("receive_time") or r.get("time_generated")), event_type=r.get("app") or r.get("subtype"),
                severity=r.get("severity") or "info", outcome=r.get("action"), src_ip=r.get("src"), dst_ip=r.get("dst"), user_name=r.get("srcuser"), host=r.get("device_name"),
                rule_ref=r.get("rule") or r.get("threatid"))


def _fortinet(r: Dict[str, Any]) -> Dict[str, Any]:
    """One record of a FortiGate/FortiAnalyzer monitor API log read (`/api/v2/monitor/log/...`): common FortiOS log fields (srcip/dstip/action/level/subtype/policyid)."""
    if not (r.get("srcip") or r.get("dstip")):
        raise Rejected("not a FortiOS log entry (no srcip/dstip)")
    when = r.get("itime") or r.get("eventtime")
    if when is None and r.get("date") and r.get("time"):
        when = f"{r['date']}T{r['time']}Z"
    category = "ids_alert" if r.get("attack") else "firewall"
    return dict(category=category, event_time=when, event_type=r.get("attack") or r.get("subtype") or r.get("service"), severity=r.get("level"), outcome=r.get("action"), src_ip=r.get("srcip"),
                dst_ip=r.get("dstip"), user_name=r.get("srcuser") or r.get("user"), host=r.get("devname"), rule_ref=str(r["policyid"]) if r.get("policyid") is not None else None)


_SYSLOG5424 = re.compile(r"^<(\d{1,3})>1 (\S+) (\S+) (\S+) (\S+) (\S+) (-|(?:\[(?:[^\]\\]|\\.)*\])+) ?(.*)$", re.S)
_SYSLOG3164 = re.compile(r"^<(\d{1,3})>([A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d) (\S+) ([^:\[\s]+)(?:\[(\d+)\])?:? ?(.*)$", re.S)


def parse_syslog(line: str, now: float, notes: List[str]) -> Dict[str, Any]:
    m = _SYSLOG5424.match(line.strip())
    if m:
        pri, ts, host, app, _pid, msgid, sd, msg = m.groups()
        when: Any = None if ts == "-" else ts
    else:
        m = _SYSLOG3164.match(line.strip())
        if not m:
            raise Rejected("not an RFC 5424 or RFC 3164 syslog line")
        pri, ts, host, app, _pid, msg = m.groups()
        msgid, sd = None, None
        year = datetime.fromtimestamp(now, timezone.utc).year
        try:
            d = datetime.strptime(f"{year} {ts}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
            if d.timestamp() > now + MAX_FUTURE:
                d = d.replace(year=year - 1)
        except ValueError:
            raise Rejected("unreadable syslog timestamp")
        when = d.timestamp()
        notes.append("RFC 3164 has no year or time zone; assumed UTC and the most recent matching year")
    severity = ["critical", "critical", "critical", "high", "medium", "low", "info", "info"][int(pri) % 8]
    facility = int(pri) // 8
    text = msg or ""
    user = re.search(r"\b(?:for(?: invalid user)?|user[= ])\s*([A-Za-z0-9._\\$@-]+)", text)
    ip = re.search(r"\bfrom (\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]{3,39})\b", text)
    auth = facility in (4, 10) or app.startswith(("sshd", "su", "sudo", "login"))
    outcome = "failure" if auth and re.search(r"fail|invalid|denied", text, re.I) else "success" if auth and re.search(r"accepted|session opened", text, re.I) else None
    return dict(category="authentication" if auth else "other", event_time=when, event_type=(msgid if msgid and msgid != "-" else app), severity=severity, outcome=outcome,
                host=None if host == "-" else host, process_name=None if app == "-" else app, user_name=user.group(1) if auth and user else None, src_ip=ip.group(1) if ip else None, message=text,
                structured_data=None if sd in (None, "-") else sd)


def _attrs(items: Any) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for a in items or []:
        v = a.get("value") or {}
        out[str(a.get("key"))] = next(iter(v.values()), None) if isinstance(v, dict) else v
    return out


def flatten_otlp(payload: Dict[str, Any]) -> List[Dict[str, Any]]:
    """OTLP/JSON logs export -> one flat record per log record (resource attributes merged)."""
    out = []
    for rl in payload.get("resourceLogs") or []:
        res = _attrs((rl.get("resource") or {}).get("attributes"))
        for sl in rl.get("scopeLogs") or []:
            for lr in sl.get("logRecords") or []:
                body = lr.get("body") or {}
                out.append({**res, **_attrs(lr.get("attributes")), "timeUnixNano": lr.get("timeUnixNano") or lr.get("observedTimeUnixNano"), "severityText": lr.get("severityText"),
                            "body": next(iter(body.values()), None) if isinstance(body, dict) else body, "traceId": lr.get("traceId")})
    return out


def _otlp(r: Dict[str, Any]) -> Dict[str, Any]:
    return dict(category=r.get("event.category") or "application", event_time=r.get("timeUnixNano"), event_type=r.get("event.name") or r.get("service.name"), severity=r.get("severityText"),
                outcome=r.get("event.outcome"), host=r.get("host.name"), user_name=r.get("user.name") or r.get("enduser.id"), src_ip=r.get("source.address") or r.get("client.address"),
                dst_ip=r.get("destination.address") or r.get("server.address"), correlation_ref=r.get("traceId") or None, validation_id=r.get("anaveshak.validation_id"))


_PARSERS: Dict[str, Callable[[Dict[str, Any]], Dict[str, Any]]] = {"generic": _generic, "ecs": _ecs, "suricata_eve": _suricata, "zeek": _zeek, "wazuh": _wazuh, "otlp": _otlp, "splunk": _splunk,
                                                                    "ms_defender": _ms_defender, "ms_sentinel": _ms_sentinel, "crowdstrike_falcon": _crowdstrike_falcon, "pan_os": _pan_os,
                                                                    "fortinet": _fortinet}


def normalize(fmt: str, record: Any, now: float) -> Tuple[Dict[str, Any], List[str]]:
    notes: List[str] = []
    if fmt == "syslog":
        line = record.get("message") if isinstance(record, dict) else record
        if not isinstance(line, str):
            raise Rejected("syslog records must be text lines")
        ev = parse_syslog(line, now, notes)
    else:
        if fmt not in _PARSERS:
            raise Rejected(f"unknown format {fmt}")
        if not isinstance(record, dict) or not record:
            raise Rejected("record is not a JSON object")
        try:
            ev = _PARSERS[fmt](record)
        except Rejected:
            raise
        except (TypeError, ValueError, AttributeError, KeyError) as exc:
            raise Rejected(f"record does not match the {fmt} format ({type(exc).__name__})")
    ev["event_time"] = parse_time(ev.get("event_time"), notes)
    if ev["event_time"] > now + MAX_FUTURE:
        raise Rejected("event time is more than one day in the future")
    cat = str(ev.get("category") or "").lower()
    if cat not in CATEGORIES:
        if fmt == "generic":
            raise Rejected(f"category must be one of {list(CATEGORIES)}")
        notes.append(f"unknown category '{cat[:40]}' recorded as other")
        cat = "other"
    ev["category"] = cat
    ev["severity"], ev["outcome"] = severity_of(ev.get("severity")), outcome_of(ev.get("outcome"))
    ev["techniques"] = techniques_of(ev.get("techniques"))
    for k in STRINGS + ("validation_id", "campaign_id"):
        v = ev.get(k)
        ev[k] = None if v in (None, "") or isinstance(v, (dict, list)) else str(v)[:512]
    ev["event_type"] = ev["event_type"] or cat
    return ev, notes
