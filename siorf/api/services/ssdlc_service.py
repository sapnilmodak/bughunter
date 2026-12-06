"""Persistent SSDLC orchestration, evidence, and AI/ML assurance workflow."""
from __future__ import annotations

import ipaddress
import json
import os
import posixpath
import time
import uuid
import asyncio
import re
from collections import Counter
from typing import Any, Dict, List, Optional
from urllib.parse import unquote, urljoin, urlparse

from siorf.storage.database import Database
from siorf.storage.postgres import PostgreSQLDatabase

PHASES = [
    ("requirements", "Requirements & scope", ["security_requirements", "data_classification", "written_authorization"]),
    ("design", "Design & threat modeling", ["threat_model", "trust_boundaries", "risk_register"]),
    ("build", "Build & supply chain", ["sast", "sca_sbom", "secrets", "iac_container"]),
    ("verify", "Security verification", ["authenticated_testing", "api_authorization", "evidence"]),
    ("ai_ml", "AI/ML assurance", ["framework_inventory", "model_integrity", "ai_security_tests"]),
    ("release", "Release approval", ["remediation_gate", "release_approval", "signed_artifact"]),
    ("operate", "Operate & retest", ["monitoring", "retest_plan", "incident_readiness"]),
]

VALID_CONTROLS = {pid: {c for c in controls} for pid, _name, controls in PHASES}

# Controls that can only be satisfied by platform-produced evidence (a completed
# scan, a deterministic validator, a recorded approval). A caller can never mark
# these "passed" through the manual evidence endpoint.
SYSTEM_ONLY_CONTROLS = {
    ("build", "sast"), ("build", "sca_sbom"), ("build", "secrets"), ("build", "iac_container"),
    ("verify", "authenticated_testing"),
    ("ai_ml", "framework_inventory"), ("ai_ml", "ai_security_tests"),
    ("release", "release_approval"), ("release", "remediation_gate"),
}
# Manual attestation is allowed for the rest, but a signed artifact must at least
# cite the sha256 digest that was signed.
_SHA256_RE = re.compile(r"^(?:sha256:)?[0-9a-fA-F]{64}$")
# How each system-satisfied control gets its evidence, surfaced to the UI so it can
# offer the right action ("attach a SAST scan") instead of a manual attest button
# that the API would reject. Presentation metadata only: never persisted.
CONTROL_SATISFIED_BY = {
    ("build", "sast"): "scan:sast",
    ("build", "sca_sbom"): "scan:sca",
    ("build", "secrets"): "scan:secrets",
    ("build", "iac_container"): "scan:container",
    ("verify", "authenticated_testing"): "scan:scanner_module",
    ("ai_ml", "framework_inventory"): "ai:inventory",
    ("ai_ml", "ai_security_tests"): "ai:codebase",
    ("release", "remediation_gate"): "derived:findings",
    ("release", "release_approval"): "derived:approval",
}
CONTROL_STATUSES = {"passed", "failed", "pending"}
FINDING_SEVERITIES = {"critical", "high", "medium", "low", "info"}
GATE_BLOCKING_SEVERITIES = ("critical", "high")
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# Remediation SLA by severity (days from creation) when no explicit due date is set.
SLA_DAYS = {"critical": 7, "high": 30, "medium": 90, "low": 180, "info": 365}
SLA_DUE_SOON_DAYS = 3
# Workflow states an owner can move a finding through. "closed" is deliberately
# absent: a finding only closes through a verified retest (see ``retest``).
WORKFLOW_STATUSES = ("open", "in_progress", "fixed")
DAY = 86400.0

SOURCE_LABELS = {"sast": "SAST", "sca": "SCA / SBOM", "secrets": "Secrets", "container": "Container / IaC", "scanner_module": "Authenticated DAST / API"}
# Fallback title of a finding whose scan record carried nothing to name it by. Such a
# title says nothing about which issue it is, so it never proves presence or absence.
GENERIC_TITLES = {f"{label} finding" for label in SOURCE_LABELS.values()}
# The only scanner modules whose completed runs can evidence ``verify:authenticated_testing``
# and retest its findings: live web/API testing engines. Imports (SARIF), reporting,
# inventory and passive posture modules prove nothing about an application under test.
AUTH_TESTING_MODULES = frozenset({
    "authenticated-browser-dast", "api-security", "graphql-advanced", "graphql-authz-deep", "authz-write-diff",
    "business-logic", "business-logic-abuse", "session-management", "auth-attack-jwt-oauth-saml", "password-reset-flow",
    "brute-force-protection", "captcha-bypass", "nuclei-templates", "nuclei-compatible-runner", "nuclei-native-templates",
    "sqlmap-injection", "command-injection-deep", "path-traversal-lfi", "xxe-injection", "ssrf-deep", "open-redirect",
    "http-parameter-pollution", "race-condition", "file-upload-security", "websocket-security", "shadow-api-discovery",
    "llm-api-prompt-injection",
})
# Scanner config keys that change what is actually tested (they override or extend ``target``).
TARGET_OVERRIDE_KEYS = frozenset({
    "target_url", "target_host", "domain", "root_domain", "graphql_url", "websocket_url", "api_url", "ldap_url",
    "login_url", "spec_url", "issuer_url", "jwks_url", "docker_host", "reset_request_url", "endpoint", "endpoints",
    "authorize_url", "sso_endpoint", "checkout_endpoint", "workflow_steps",
})
_CONTAINER_LISTS = (("dockerfile", "dockerfile_findings"), ("k8s", "k8s_findings"), ("compose", "compose_findings"), ("image", "image_findings"))


def _raw_findings(source: str, results: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Every finding of a scan record. Container scans use one list per scan mode."""
    findings = list(results.get("findings") or [])
    if source == "container":
        for kind, key in _CONTAINER_LISTS:
            findings.extend({**f, "_kind": kind} for f in results.get(key) or [])
    return findings


def _finding_identity(source: str, raw: Dict[str, Any]) -> Optional[str]:
    """Stable identity of a finding across re-scans; ``None`` means the title is all there is.

    Shared by import, retest and compare so the three can never disagree.
    """
    def key(prefix, *names):
        values = [str(raw.get(n) or "").strip() for n in names]
        if not all(values): return None
        if "package" in names: values[names.index("package")] = values[names.index("package")].lower()
        return "|".join([prefix, *values])

    if source == "sca":
        return key("sca", "vulnerability_id", "package", "manifest_file")
    if source == "container":
        kind = raw.get("_kind")
        if kind == "image": return key("container|image", "vulnerability_id", "package")
        if kind == "dockerfile": return key("container|dockerfile", "rule_id")
        if kind == "k8s": return key("container|k8s", "rule_id", "resource_kind", "resource_name")
        if kind == "compose":
            rule = str(raw.get("rule_id") or "").strip()
            return f"container|compose|{rule}|{raw.get('service') or ''}" if rule else None
    return None


def _finding_title(source: str, raw: Dict[str, Any]) -> str:
    title = raw.get("title") or raw.get("message")
    if not title and _finding_identity(source, raw):
        kind = raw.get("_kind")
        if source == "sca":
            title = f"{raw['vulnerability_id']}: {raw['package']} {raw.get('installed_version') or ''} ({raw['manifest_file']})"
        elif kind == "image":
            title = f"{raw['vulnerability_id']}: {raw['package']} {raw.get('installed_version') or ''}".strip()
        else:
            where = f"{raw.get('resource_kind')}/{raw.get('resource_name')}" if kind == "k8s" else raw.get("service") if kind == "compose" else ""
            title = f"{raw['rule_id']}: {raw.get('description') or 'container hardening finding'}" + (f" ({where})" if where else "")
    return str(title or raw.get("rule_id") or f"{SOURCE_LABELS.get(source, source)} finding")


def _normalize_location(value: str) -> str:
    """Comparable form of a URL / repository / host, with any embedded credentials removed."""
    value = value.strip()
    parsed = urlparse(value)
    if parsed.netloc:
        query = f"?{parsed.query}" if parsed.query else ""
        return f"{parsed.scheme.lower()}://{parsed.netloc.rsplit('@', 1)[-1].lower()}{parsed.path.rstrip('/')}{query}"
    return value.rstrip("/").lower()


def _target_identity(source: str, scan: Dict[str, Any]) -> Optional[str]:
    """What a scan record actually looked at; ``None`` when the record does not say."""
    if source == "scanner_module":
        target = str(scan.get("target") or "").strip()
        if not target: return None
        config = scan.get("config") or {}
        parts = [_normalize_location(target)]
        for k in sorted(TARGET_OVERRIDE_KEYS):
            v = config.get(k)
            if v: parts.append(f"{k}={_normalize_location(v) if isinstance(v, str) else json.dumps(v, sort_keys=True)}")
        return " ".join(parts)
    path = str(scan.get("file_path") or "").strip()
    if not path: return None
    if path.startswith("git:"):
        # "git:<url>@<ref>": the ref changes between releases, the repository does not.
        repo = _normalize_location(path[4:].rsplit("@", 1)[0])
        name = "git:" + (repo[:-4] if repo.endswith(".git") else repo)
    else:
        name = path.replace("\\", "/").rsplit("/", 1)[-1]
    return f"{scan.get('scan_mode') or ''}:{name}" if source == "container" else name


def _parse_scope(value: str):
    """(host, path) of a scope entry or target given as URL, host[:port][/path] or *.domain."""
    value = value.strip()
    if "\\" in value: return "", ""  # URL parsers disagree about backslashes
    try:
        parsed = urlparse(value if "://" in value else "//" + value)
        if "@" in parsed.netloc: return "", ""  # userinfo can disguise the contacted host
        host = (parsed.hostname or "").rstrip(".")
    except ValueError:
        return "", ""
    path = posixpath.normpath("/" + unquote(parsed.path).lstrip("/")) if parsed.path else ""
    return host, path


def _is_out_of_scope(value: str, entries: List[str]) -> bool:
    host, path = _parse_scope(value)
    for entry in entries:
        entry = str(entry or "").strip()
        if not entry: continue
        if entry.lower() == value.strip().lower(): return True
        try:
            if ipaddress.ip_address(host) in ipaddress.ip_network(entry, strict=False): return True
        except ValueError:
            pass
        if entry.startswith("/"):
            ehost, epath = host, entry
        else:
            ehost, epath = _parse_scope(entry)
        if not ehost or not (host == ehost or (ehost.startswith("*.") and host.endswith(ehost[1:]))): continue
        prefix = epath.rstrip("*").rstrip("/")
        if not prefix or path == prefix or path.startswith(prefix + "/"): return True
    return False


def _config_targets(value: Any, key: Optional[str] = None):
    """Every string in a scanner config that names something to be tested, at any depth."""
    if isinstance(value, dict):
        for k, v in value.items():
            yield from _config_targets(v, k if k in TARGET_OVERRIDE_KEYS or k == "url" else None)
    elif isinstance(value, list):
        for v in value: yield from _config_targets(v, key)
    elif key and isinstance(value, str) and value.strip():
        yield value.strip()


# Scanner-module findings that report the check never ran.
_NOT_RUN_RE = re.compile(r"(configuration[_-]required|config[_-]required|unavailable|unreachable|connection[_-]failed|handshake[_-]failed|bind-failed|resolution-failed|no-url-params)$")
# Work counters of scanner-module results: reported as zero (or empty), nothing was exercised.
_MODULE_WORK_COUNTERS = ("requests_sent", "endpoints_tested", "tests_run", "templates_executed", "payloads_tested",
                         "attempts_sent", "forms_tested", "upload_forms_found", "parameters_tested", "protocols_tested")


def _scan_gap(source: str, scan: Dict[str, Any]) -> Optional[str]:
    """Why a completed scan record proves less than a full scan; ``None`` when nothing says so.

    Such a record can neither pass a control nor prove that a finding is gone. Only what the
    record itself states counts: an absent counter is not read as zero.
    """
    results = scan.get("results") or {}
    if not results: return "the scan record holds no results"
    summary = results.get("execution_summary") or {}
    statistics = results.get("statistics") or {}
    if results.get("truncated") or summary.get("truncated"): return "results were truncated"
    if results.get("dependencies_unchecked"): return f"{results['dependencies_unchecked']} dependencies could not be checked"
    zero = lambda record, key: key in record and record[key] in (0, [])
    if source == "sast" and zero(results, "files_scanned"): return "no files were scanned"
    if source == "secrets" and zero(results, "files_scanned") and not results.get("blobs_scanned"): return "no files were scanned"
    if source == "sca" and zero(results, "dependencies_scanned"): return "no dependencies were scanned"
    if source == "container":
        mode = results.get("scan_mode") or scan.get("scan_mode")
        if mode == "image" and zero(results, "packages_scanned"): return "no image packages were scanned"
        if mode in ("k8s_manifest", "compose") and zero(results, "documents_parsed"): return "nothing in the file could be parsed"
    if source == "scanner_module":
        if summary.get("skipped_reason"): return f"the module skipped the target ({summary['skipped_reason']})"
        for flag in ("enabled", "supported", "connected", "bola_tested"):
            if summary.get(flag) is False: return f"the module did not run its checks ({flag} is false)"
        for record in (summary, statistics):
            for key in _MODULE_WORK_COUNTERS:
                if zero(record, key): return f"nothing was tested ({key} is 0)"
        ids = [str(f.get("id") or "") for f in results.get("findings") or []]
        if ids and all(_NOT_RUN_RE.search(i) for i in ids): return "the module reported only that it could not run"
    return None


class SSDLCError(ValueError):
    """Business-rule violation (maps to HTTP 409)."""


class SSDLCNotFound(SSDLCError):
    """Referenced sub-resource does not exist (maps to HTTP 404)."""


class SSDLCForbidden(SSDLCError):
    """The caller may not take this decision (maps to HTTP 403)."""


# Separation of duties: whoever created a workspace, submitted any of its evidence or ran a
# closing retest cannot record "approved" or "exception" for it ("rejected" stays allowed).
# Enforced unless SIORF_SSDLC_SEPARATION_OF_DUTIES is one of the values below (for installs with
# a single administrator); every approval's audit entry says which mode applied.
SEPARATION_OF_DUTIES_ENV = "SIORF_SSDLC_SEPARATION_OF_DUTIES"
_SEPARATION_OFF = frozenset({"off", "false", "0", "no", "disabled"})
# Longest lifetime of a risk exception, in days, counted from when it is recorded.
MAX_EXCEPTION_DAYS_ENV = "SIORF_SSDLC_MAX_EXCEPTION_DAYS"
DEFAULT_MAX_EXCEPTION_DAYS = 90.0


def separation_of_duties_enforced() -> bool:
    return os.getenv(SEPARATION_OF_DUTIES_ENV, "enforced").strip().lower() not in _SEPARATION_OFF


def max_exception_days() -> float:
    """A missing, unparsable or non-positive setting means the default, never "unlimited"."""
    try:
        days = float(os.getenv(MAX_EXCEPTION_DAYS_ENV, ""))
    except ValueError:
        return DEFAULT_MAX_EXCEPTION_DAYS
    return days if 0 < days < float("inf") else DEFAULT_MAX_EXCEPTION_DAYS


async def _ensure_column(db, table: str, column: str) -> None:
    """Add a nullable TEXT column to a table created before it existed (SQLite and PostgreSQL)."""
    probe = f"SELECT {column} FROM {table} LIMIT 1"
    try:
        await db.fetchone(probe)
        return
    except Exception:
        pass
    try:
        await db.execute(f"ALTER TABLE {table} ADD COLUMN {column} TEXT")
    except Exception:
        await db.fetchone(probe)  # another worker added it first; anything else raises here


def _webhook_allowlist() -> List[str]:
    return [a.strip() for a in os.getenv("SIORF_SSDLC_WEBHOOK_ALLOWLIST", "").split(",") if a.strip()]


def _url_origin_and_path(url: str):
    """((scheme, host, port), decoded path) of an unambiguous http(s) URL, else None."""
    if "\\" in url or any(c.isspace() or ord(c) < 32 for c in url):
        return None
    try:
        parsed = urlparse(url)
        port = parsed.port or {"https": 443, "http": 80}[parsed.scheme]
    except (ValueError, KeyError):
        return None
    path = unquote(parsed.path) or "/"
    if not parsed.hostname or "@" in parsed.netloc or "\\" in path or {".", ".."} & set(path.split("/")):
        return None
    return (parsed.scheme, parsed.hostname.rstrip("."), port), path


def _url_within(url: str, entry: str) -> bool:
    """Same origin as the allow-list entry and at or below its path (whole segments only)."""
    candidate, allowed = _url_origin_and_path(url), _url_origin_and_path(entry)
    if not candidate or not allowed or candidate[0] != allowed[0]:
        return False
    if urlparse(entry).query:
        return url == entry
    prefix = allowed[1]
    return candidate[1] == prefix or candidate[1].startswith(prefix.rstrip("/") + "/")


async def _post_webhook(url: str, body: Dict[str, Any]) -> int:
    """POST without redirects to addresses that were checked and then pinned (no DNS rebinding)."""
    from siorf.utils import safe_http

    if not _webhook_allowlist():
        return (await safe_http.SafeHTTPClient({"timeout": 10}).post(url, json=body)).status_code
    # Operator-listed destinations may be on a private network, never link-local or cloud metadata.
    import aiohttp
    import socket

    parsed = urlparse(url)
    infos = await asyncio.get_running_loop().getaddrinfo(
        parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
    addresses = list(dict.fromkeys((i[0], i[4][0]) for i in infos))
    for _family, address in addresses:
        ip = ipaddress.ip_address(address.split("%")[0])
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
            raise safe_http.OutboundBlocked("the destination resolves to a forbidden address")
    connector = aiohttp.TCPConnector(resolver=safe_http._Pinned(addresses), use_dns_cache=False, force_close=True)
    async with aiohttp.ClientSession(connector=connector, timeout=aiohttp.ClientTimeout(total=10)) as session:
        async with session.post(url, json=body, allow_redirects=False) as response:
            return response.status


def validate_webhook_destination(url: str) -> str:
    """Reject notification targets that would let the server reach internal hosts.

    Only https URLs whose every resolved address is public are accepted, unless
    SIORF_SSDLC_WEBHOOK_ALLOWLIST (comma separated URLs) is set: then a destination
    must have the same scheme, host and port as an entry and lie at or below its path.
    """
    import ipaddress
    import socket
    from urllib.parse import urlparse

    allow = _webhook_allowlist()
    if allow:
        if any(_url_within(url, a) for a in allow):
            return url
        raise SSDLCError("Notification destination is not in SIORF_SSDLC_WEBHOOK_ALLOWLIST")
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise SSDLCError("Notification destination must be an https URL without credentials")
    try:
        infos = socket.getaddrinfo(parsed.hostname, parsed.port or 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise SSDLCError("Notification destination does not resolve") from exc
    for info in infos:
        addr = ipaddress.ip_address(info[4][0].split("%")[0])
        if not addr.is_global:
            raise SSDLCError("Notification destination resolves to a non-public address")
    return url


class SSDLCService:
    def __init__(self, db: "Database | PostgreSQLDatabase"):
        self.db = db
        self._columns_ready = False

    async def _ready(self):
        if hasattr(self.db, "__await__"): self.db = await self.db
        if hasattr(self.db, "connect"):
            try:
                if getattr(self.db, "_conn", True) is None or getattr(self.db, "_pool", True) is None: await self.db.connect()
            except Exception: pass
        await self.db.execute("""CREATE TABLE IF NOT EXISTS ssdlc_workspaces (
            workspace_id TEXT PRIMARY KEY, intake_id TEXT, name TEXT NOT NULL, status TEXT NOT NULL,
            release_name TEXT, framework_inventory TEXT NOT NULL, phases TEXT NOT NULL,
            risk_summary TEXT NOT NULL, created_by TEXT, updated_by TEXT, created_at REAL NOT NULL, updated_at REAL NOT NULL)""")
        await self.db.execute("""CREATE TABLE IF NOT EXISTS ssdlc_evidence (
            evidence_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, phase_id TEXT NOT NULL, control_id TEXT NOT NULL,
            status TEXT NOT NULL, evidence_type TEXT NOT NULL, reference TEXT, notes TEXT, created_by TEXT, created_at REAL NOT NULL)""")
        await self.db.execute("""CREATE TABLE IF NOT EXISTS ssdlc_findings (
            finding_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, title TEXT NOT NULL, severity TEXT NOT NULL,
            status TEXT NOT NULL, mappings TEXT NOT NULL, evidence_ids TEXT NOT NULL, remediation TEXT, retest_status TEXT NOT NULL,
            created_by TEXT, created_at REAL NOT NULL, updated_at REAL NOT NULL)""")
        await self.db.execute("CREATE INDEX IF NOT EXISTS ix_ssdlc_evidence_workspace ON ssdlc_evidence(workspace_id)")
        await self.db.execute("CREATE INDEX IF NOT EXISTS ix_ssdlc_findings_workspace ON ssdlc_findings(workspace_id)")
        # Side table (not ALTER TABLE) so existing databases upgrade with no destructive
        # or dialect-specific migration. One optional row per finding.
        await self.db.execute("""CREATE TABLE IF NOT EXISTS ssdlc_finding_workflow (
            finding_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, owner TEXT, due_at REAL,
            workflow_status TEXT NOT NULL, updated_by TEXT, updated_at REAL NOT NULL)""")
        await self.db.execute("CREATE INDEX IF NOT EXISTS ix_ssdlc_finding_workflow_workspace ON ssdlc_finding_workflow(workspace_id)")
        await self.db.execute("""CREATE TABLE IF NOT EXISTS ssdlc_approvals (approval_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, decision TEXT NOT NULL, approver TEXT NOT NULL, reason TEXT, expires_at REAL, created_at REAL NOT NULL)""")
        await self.db.execute("""CREATE TABLE IF NOT EXISTS ssdlc_notifications (notification_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, channel TEXT NOT NULL, event TEXT NOT NULL, destination TEXT NOT NULL, status TEXT NOT NULL, payload TEXT NOT NULL, created_at REAL NOT NULL)""")
        # Every retest with its user: a later retest must not erase who closed a finding.
        await self.db.execute("""CREATE TABLE IF NOT EXISTS ssdlc_retests (retest_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, finding_id TEXT NOT NULL, status TEXT NOT NULL, user_id TEXT, created_at REAL NOT NULL)""")
        await self.db.execute("CREATE INDEX IF NOT EXISTS ix_ssdlc_retests_workspace ON ssdlc_retests(workspace_id)")
        if not self._columns_ready:
            # Here "workspace_id" already means the SSDLC workspace, so the owning tenant has its own name.
            await _ensure_column(self.db, "ssdlc_workspaces", "tenant_workspace_id")
            await _ensure_column(self.db, "ssdlc_approvals", "approver_user_id")
            await self.db.execute("CREATE INDEX IF NOT EXISTS ix_ssdlc_workspaces_tenant ON ssdlc_workspaces(tenant_workspace_id)")
            self._columns_ready = True

    def _phases(self):
        return [{"id": pid, "name": name, "status": "not_started", "controls": [{"id": c, "status": "missing", "required": True} for c in controls]} for pid, name, controls in PHASES]

    def _decode(self, row):
        return {"id": row["workspace_id"], "tenant_workspace_id": row.get("tenant_workspace_id"), "intake_id": row.get("intake_id"),"name": row["name"], "status": row["status"], "release_name": row.get("release_name"), "framework_inventory": json.loads(row["framework_inventory"]), "phases": json.loads(row["phases"]), "risk_summary": json.loads(row["risk_summary"]), "created_at": row["created_at"], "updated_at": row["updated_at"]}

    async def create(self, payload: Dict[str, Any], user_id=None, scope=None):
        """``scope`` (a TenantScope) owns the new workspace; the HTTP API always passes it."""
        await self._ready()
        tenant = scope.workspace_id if scope else None
        if scope and payload.get("intake_id"):
            from siorf.api.services.saas_intake_service import get_saas_intake_service
            intake = await (await get_saas_intake_service()).get_profile(payload["intake_id"])
            if not intake or not self._same_tenant(intake.get("tenant_workspace_id"), tenant, scope): raise SSDLCNotFound("SaaS intake profile not found in this workspace")
        now=time.time(); item={"id":str(uuid.uuid4()), "tenant_workspace_id":tenant,"name":payload["name"], "intake_id":payload.get("intake_id"), "release_name":payload.get("release_name", ""), "status":"planning", "framework_inventory":payload.get("framework_inventory", []), "phases":self._phases(), "risk_summary":{"open_findings":0,"release_blocked":True,"coverage_percent":0}}
        await self.db.execute("INSERT INTO ssdlc_workspaces (workspace_id, intake_id, name, status, release_name, framework_inventory, phases, risk_summary, created_by, updated_by, created_at, updated_at, tenant_workspace_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (item["id"],item["intake_id"],item["name"],item["status"],item["release_name"],json.dumps(item["framework_inventory"]),json.dumps(item["phases"]),json.dumps(item["risk_summary"]),user_id,user_id,now,now,tenant)); item.update(created_at=now,updated_at=now); return item

    @staticmethod
    def _same_tenant(owner: Optional[str], tenant: Optional[str], scope=None) -> bool:
        """May a record owned by ``owner`` be used from a workspace owned by ``tenant``?

        ``None`` is a legacy row with no tenant: mixing it in is for administrators only (an
        internal call with no scope may only pair two legacy rows).
        """
        if owner and tenant: return owner == tenant
        if scope is None: return owner is None and tenant is None
        return scope.is_admin

    async def visible(self, wid: str, scope) -> bool:
        item = await self.get(wid)
        return bool(item) and scope.allows(item["tenant_workspace_id"])

    async def _require_scan_tenant(self, item, source: str, scan: Dict[str, Any], scope, message: str, actor=None) -> None:
        """Refuse a scan record that belongs to another tenant.

        SAST, SCA, secrets and container records name their tenant; one with no tenant (created
        before tenant isolation) may only be used by an administrator. Scanner-module runs say who
        they belong to through their workspace, the SSDLC workspace or campaign named in their
        config, or their creator (``actor``); one with none of these is for administrators only.
        """
        if source != "scanner_module":
            if not self._same_tenant(scan.get("tenant_workspace_id"), item["tenant_workspace_id"], scope): raise SSDLCNotFound(message)
            return
        config = scan.get("config") or {}
        tenant, linked = scan.get("tenant_workspace_id"), False
        if tenant and not self._same_tenant(tenant, item["tenant_workspace_id"], scope): raise SSDLCNotFound(message)
        for key, query in (("ssdlc_workspace_id", "SELECT tenant_workspace_id AS owner FROM ssdlc_workspaces WHERE workspace_id=?"),
                           ("campaign_id", "SELECT workspace_id AS owner FROM cg_campaigns WHERE campaign_id=?")):
            if not config.get(key): continue
            try:
                row = await self.db.fetchone(query, (str(config[key]),))
            except Exception as exc:
                if "no such table" in str(exc) or "does not exist" in str(exc): continue  # campaigns never used here
                raise
            if row and not self._same_tenant(row["owner"], item["tenant_workspace_id"], scope): raise SSDLCNotFound(message)
            linked = linked or bool(row)
        if scope is None or scope.is_admin or tenant or linked: return
        if not actor or scan.get("created_by") != actor: raise SSDLCNotFound(message)

    @staticmethod
    def _annotate(item):
        """Add read-only ``system_only`` / ``satisfied_by`` hints to each control (not persisted)."""
        for phase in item["phases"]:
            for control in phase["controls"]:
                key = (phase["id"], control["id"])
                control["system_only"] = key in SYSTEM_ONLY_CONTROLS
                control["satisfied_by"] = CONTROL_SATISFIED_BY.get(key, "manual")
        return item

    @staticmethod
    def _approval_valid(approval, now):
        return bool(approval) and approval["decision"] in ("approved","exception") and (approval.get("expires_at") is None or approval["expires_at"] > now)

    def _live(self, item, approval, now):
        """Single source of truth for platform-derived state; mutates ``item`` and returns the gate.

        Two release controls are never recorded as evidence because they are derived:
        ``remediation_gate`` (a scan ran and no critical/high finding is open) and
        ``release_approval`` (the latest approval is valid and unexpired). They are
        resolved here so coverage, phase status, ``release_blocked`` and the release
        gate can never disagree, and coverage can actually reach 100%.
        ``item["findings"]`` needs only ``status`` and ``severity``.
        """
        open_f=[f for f in item["findings"] if f["status"]!="closed"]
        blocking=[f for f in open_f if f["severity"] in GATE_BLOCKING_SEVERITIES]
        # "No open critical/high finding" only means something once something looked for them.
        scanned=any(c["status"]=="passed" for p in item["phases"] for c in p["controls"] if CONTROL_SATISFIED_BY.get((p["id"],c["id"]),"").startswith("scan:"))
        approved=self._approval_valid(approval,now)
        derived={("release","remediation_gate"):"passed" if scanned and not blocking else "missing",
                 ("release","release_approval"):"passed" if approved else ("failed" if approval and approval["decision"]=="rejected" else "missing")}
        for phase in item["phases"]:
            for c in phase["controls"]:
                if (phase["id"],c["id"]) in derived: c["status"]=derived[(phase["id"],c["id"])]
            states=[c["status"] for c in phase["controls"]]
            phase["status"]="passed" if all(s=="passed" for s in states) else "in_progress" if any(s!="missing" for s in states) else "not_started"
        missing=[f"{p['id']}:{c['id']}" for p in item["phases"] if p["id"]!="operate" for c in p["controls"] if c["required"] and c["status"]!="passed"]
        reasons=[]
        if not approval: reasons.append("no release approval recorded")
        elif approval["decision"]=="rejected": reasons.append("latest approval decision is 'rejected'")
        elif not approved: reasons.append("latest approval has expired")
        # An approval of any kind can only release when evidence is complete, unless it is an explicit, expiring exception.
        exception=approved and approval["decision"]=="exception"
        evidence_complete=not [m for m in missing if m!="release:release_approval"]
        decision="approved" if approved and (evidence_complete or exception) else "blocked"
        total=sum(len(p["controls"]) for p in item["phases"]); passed=sum(c["status"]=="passed" for p in item["phases"] for c in p["controls"])
        item["risk_summary"]={"open_findings":len(open_f),"coverage_percent":round(passed*100/total) if total else 0,"release_blocked":decision!="approved"}
        return {"decision":decision,"missing_controls":missing,"blocking_findings":blocking,"approval":approval,"approval_reasons":reasons,"exception_applied":exception and decision=="approved","coverage_percent":item["risk_summary"]["coverage_percent"]}

    async def list(self, scope=None):
        await self._ready(); now=time.time()
        where,params=scope.sql() if scope else ("1=1",())
        items=[self._decode(r) for r in await self.db.fetchall(f"SELECT * FROM ssdlc_workspaces WHERE {where} ORDER BY updated_at DESC",params)]
        # Two batched queries rather than N+1: only open findings and the latest approval are needed.
        open_by={}
        for r in await self.db.fetchall("SELECT workspace_id, severity, status FROM ssdlc_findings WHERE status != 'closed'"): open_by.setdefault(r["workspace_id"],[]).append({"severity":r["severity"],"status":r["status"]})
        latest={r["workspace_id"]:dict(r) for r in await self.db.fetchall("SELECT * FROM ssdlc_approvals ORDER BY created_at ASC")}
        for item in items:
            item["findings"]=open_by.get(item["id"],[]); self._live(item,latest.get(item["id"]),now); del item["findings"]; self._annotate(item)
        return items
    async def get(self, wid):
        await self._ready(); r=await self.db.fetchone("SELECT * FROM ssdlc_workspaces WHERE workspace_id = ?",(wid,)); return self._decode(r) if r else None
    async def detail(self,wid):
        item,_gate=await self._detail_gate(wid)
        return item
    async def _detail_gate(self,wid):
        item=await self.get(wid)
        if not item:return None,None
        item["evidence"]=[dict(r) for r in await self.db.fetchall("SELECT * FROM ssdlc_evidence WHERE workspace_id=? ORDER BY created_at DESC",(wid,))]
        meta={r["finding_id"]:dict(r) for r in await self.db.fetchall("SELECT * FROM ssdlc_finding_workflow WHERE workspace_id=?",(wid,))}
        now=time.time()
        item["findings"]=[self._finding(r,meta.get(r["finding_id"]),now) for r in await self.db.fetchall("SELECT * FROM ssdlc_findings WHERE workspace_id=? ORDER BY updated_at DESC",(wid,))]
        gate=self._live(item,await self._latest_approval(wid),now)
        return self._annotate(item),gate
    def _finding(self,r,meta=None,now=None):
        """Decode a finding row and attach its workflow (owner, due date, SLA state)."""
        x=dict(r); x["mappings"]=json.loads(x["mappings"]); x["evidence_ids"]=json.loads(x["evidence_ids"])
        meta=meta or {}; closed=x["status"]=="closed"; now=now or time.time()
        due=meta.get("due_at") or x["created_at"]+SLA_DAYS.get(x["severity"],SLA_DAYS["medium"])*DAY
        x["owner"]=meta.get("owner"); x["due_at"]=due; x["due_is_default"]=not meta.get("due_at")
        x["workflow_status"]="closed" if closed else (meta.get("workflow_status") or "open")
        if closed: x["sla_state"]="closed"; x["days_remaining"]=None
        else:
            remaining=(due-now)/DAY; x["days_remaining"]=round(remaining,1)
            x["sla_state"]="overdue" if remaining<0 else "due_soon" if remaining<=SLA_DUE_SOON_DAYS else "on_track"
        return x

    async def _upsert_workflow(self,wid,fid,user_id=None,**fields):
        """Create or patch the workflow row; only keys present in ``fields`` change."""
        now=time.time(); row=await self.db.fetchone("SELECT * FROM ssdlc_finding_workflow WHERE finding_id=? AND workspace_id=?",(fid,wid))
        if row:
            merged={**dict(row),**fields}
            await self.db.execute("UPDATE ssdlc_finding_workflow SET owner=?, due_at=?, workflow_status=?, updated_by=?, updated_at=? WHERE finding_id=? AND workspace_id=?",(merged.get("owner"),merged.get("due_at"),merged.get("workflow_status") or "open",user_id,now,fid,wid))
        else:
            await self.db.execute("INSERT INTO ssdlc_finding_workflow (finding_id, workspace_id, owner, due_at, workflow_status, updated_by, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",(fid,wid,fields.get("owner"),fields.get("due_at"),fields.get("workflow_status") or "open",user_id,now))

    async def update_finding(self,wid,fid,payload,user_id=None):
        """Assign an owner, set a due date, or move a finding through its workflow.

        Closing is not allowed here: ``closed`` only results from a passing retest, so
        a finding can never leave the release gate by assertion.
        """
        if not await self.get(wid):return None
        row=await self.db.fetchone("SELECT * FROM ssdlc_findings WHERE finding_id=? AND workspace_id=?",(fid,wid))
        if not row: raise SSDLCNotFound("Finding not found in this workspace")
        if row["status"]=="closed": raise SSDLCError("Closed findings are immutable; re-open through a failed retest")
        fields={}
        if "owner" in payload and payload["owner"] is not None:
            owner=str(payload["owner"]).strip()
            if len(owner)>120: raise SSDLCError("owner must be 120 characters or fewer")
            fields["owner"]=owner or None
        if "due_at" in payload and payload["due_at"] is not None:
            due=float(payload["due_at"])
            if due<=0: raise SSDLCError("due_at must be a positive unix timestamp")
            fields["due_at"]=due
        if payload.get("workflow_status") is not None:
            if payload["workflow_status"] not in WORKFLOW_STATUSES: raise SSDLCError(f"workflow_status must be one of {', '.join(WORKFLOW_STATUSES)}; findings close only via a verified retest")
            fields["workflow_status"]=payload["workflow_status"]
        if not fields: raise SSDLCError("Nothing to update")
        await self._upsert_workflow(wid,fid,user_id,**fields)
        try: await self.db.add_audit(str(user_id or "unknown"),"ssdlc:finding_update",{"workspace_id":wid,"finding_id":fid,**fields})
        except Exception: pass
        return await self.detail(wid)
    async def evidence(self,wid,payload,user_id=None,trusted=False):
        """Record control evidence.

        ``trusted`` is only ever set by platform code that has itself verified the
        evidence (completed scan, deterministic validator, recorded approval). The
        HTTP evidence endpoint always calls with trusted=False, so a caller cannot
        pass scan-backed or approval controls by assertion.
        """
        item=await self.get(wid)
        if not item:return None
        phase_id, control_id = payload["phase_id"], payload["control_id"]
        status=payload.get("status","passed")
        if control_id not in VALID_CONTROLS.get(phase_id, ()): raise SSDLCError(f"Unknown control {phase_id}:{control_id}")
        if status not in CONTROL_STATUSES: raise SSDLCError("status must be one of passed, failed, pending")
        if not trusted:
            if not str(payload.get("evidence_type") or "").strip(): raise SSDLCError("evidence_type is required")
            if status == "passed" and not str(payload.get("reference") or "").strip():
                raise SSDLCError("Passing a control requires a reference to the evidence (document, ticket, link or digest)")
            if (phase_id, control_id) in SYSTEM_ONLY_CONTROLS and status == "passed":
                raise SSDLCError(f"{phase_id}:{control_id} can only be satisfied by platform evidence (completed scan, validator or approval)")
            if (phase_id, control_id) == ("release", "signed_artifact") and status == "passed" and not _SHA256_RE.match(str(payload.get("reference") or "").strip()):
                raise SSDLCError("signed_artifact evidence must reference the sha256 digest of the signed artifact")
        now=time.time(); eid=str(uuid.uuid4()); await self.db.execute("INSERT INTO ssdlc_evidence VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",(eid,wid,phase_id,control_id,status,payload["evidence_type"],payload.get("reference",""),payload.get("notes",""),user_id,now))
        for phase in item["phases"]:
            if phase["id"]==phase_id:
                for c in phase["controls"]:
                    if c["id"]==control_id: c["status"]=status
                # A phase is only "passed" when every control is passed; failed/pending/missing keep it open.
                phase["status"]="passed" if all(c["status"]=="passed" for c in phase["controls"]) else "in_progress"
        await self.db.execute("UPDATE ssdlc_workspaces SET phases=?, updated_by=?, updated_at=? WHERE workspace_id=?",(json.dumps(item["phases"]),user_id,now,wid))
        # Coverage and release_blocked are derived live (see _live) and re-persisted here.
        return await self._refresh_risk(wid)
    async def finding(self,wid,payload,user_id=None):
        if not await self.get(wid):return None
        severity=str(payload.get("severity","medium")).lower()
        if severity not in FINDING_SEVERITIES: severity="medium"
        now=time.time(); fid=str(uuid.uuid4()); await self.db.execute("INSERT INTO ssdlc_findings VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",(fid,wid,payload["title"],severity,"open",json.dumps(payload.get("mappings",{})),json.dumps(payload.get("evidence_ids",[])),payload.get("remediation",""),"not_requested",user_id,now,now))
        owner=str(payload.get("owner") or "").strip()[:120] or None; due=payload.get("due_at")
        if owner or (due and float(due)>0): await self._upsert_workflow(wid,fid,user_id,owner=owner,due_at=float(due) if due and float(due)>0 else None)
        return await self._refresh_risk(wid)
    async def _load_scan(self, source: str, scan_id: str):
        if source == "scanner_module":
            from siorf.api.services.scanner_modules_service import get_scanner_modules_service
            return await (await get_scanner_modules_service()).get_run(scan_id)
        from siorf.api.services.sast_service import get_sast_service
        from siorf.api.services.sca_service import get_sca_service
        from siorf.api.services.secrets_service import get_secrets_service
        from siorf.api.services.container_service import get_container_service
        factories={"sast":get_sast_service,"sca":get_sca_service,"secrets":get_secrets_service,"container":get_container_service}
        if source not in factories: raise SSDLCError("Unsupported scan source")
        return await (await factories[source]()).get_scan(scan_id)

    async def retest(self,wid,fid,status,user_id=None,source=None,scan_id=None,scope=None):
        """Close a finding only on re-scan evidence.

        ``failed`` re-opens it. ``passed`` requires a *different*, completed scan of
        the same source and the same target, newer than the finding, that no longer
        reports it. Whenever that cannot be established (no originating scan, unknown
        identity or target, incomplete re-scan) the finding stays open.
        """
        item=await self.get(wid)
        if not item:return None
        if status not in ("passed","failed"): raise SSDLCError("retest status must be 'passed' or 'failed'")
        row=await self.db.fetchone("SELECT * FROM ssdlc_findings WHERE finding_id=? AND workspace_id=?",(fid,wid))
        if not row: raise SSDLCNotFound("Finding not found in this workspace")
        if status == "passed":
            finding=self._finding(row); origin=finding["mappings"] or {}
            if not source or not scan_id: raise SSDLCError("A passing retest requires the source and scan_id of a completed re-scan")
            if origin.get("source") and origin["source"] != source: raise SSDLCError("Re-scan source must match the source that produced the finding")
            if origin.get("scan_id") == scan_id: raise SSDLCError("Re-scan must be a new scan, not the scan that produced the finding")
            if not origin.get("source") or not origin.get("scan_id"): raise SSDLCError("This finding has no originating scan, so a re-scan cannot verify it; cover it with a time-boxed risk exception")
            identity=origin.get("identity")
            if not identity and (source == "sca" or finding["title"] in GENERIC_TITLES): raise SSDLCError("The identity of this finding is unknown, so absence cannot be proven; re-attach its originating scan to import identifiable findings")
            scan=await self._load_scan(source, scan_id)
            if scan: await self._require_scan_tenant(item, source, scan, scope, "Re-scan record not found", user_id)
            else: raise SSDLCNotFound("Re-scan record not found")
            if scan.get("status") != "completed": raise SSDLCError("Re-scan record not completed")
            self._require_eligible(source, scan)
            target, module_id = origin.get("target"), origin.get("module_id")
            if not target or (source == "scanner_module" and not module_id):
                # Findings imported before the target was recorded: derive it from the originating scan.
                first=await self._load_scan(source, origin["scan_id"])
                # A finding's mappings can be typed by a caller: never read another tenant's record through them.
                if first: await self._require_scan_tenant(item, source, first, scope, "Originating scan record not found", user_id)
                if first: target, module_id = target or _target_identity(source, first), module_id or first.get("module_id")
            if not target: raise SSDLCError("The target of the originating scan is unknown, so a re-scan cannot be matched to it; cover this finding with a time-boxed risk exception")
            if _target_identity(source, scan) != target: raise SSDLCError(f"Re-scan must cover the same target as the finding ({target})")
            if source == "scanner_module" and scan.get("module_id") != module_id: raise SSDLCError(f"Re-scan must use the module that produced the finding ({module_id})")
            if not float(scan.get("created_at") or 0) > finding["created_at"]: raise SSDLCError("Re-scan must be newer than the finding")
            results=scan.get("results") or {}
            gap=_scan_gap(source, scan)
            if gap: raise SSDLCError(f"Re-scan is incomplete ({gap}); it cannot prove the finding is gone")
            if source == "sca" and identity.split("|",3)[-1] not in (results.get("manifests_parsed") or []): raise SSDLCError("Re-scan did not parse the manifest this finding came from")
            raws=_raw_findings(source, results)
            present=identity in {_finding_identity(source, r) for r in raws} if identity else finding["title"] in {_finding_title(source, r) for r in raws}
            if present: raise SSDLCError("Finding is still present in the re-scan")
        now=time.time()
        # Written before the finding changes: no closure may exist without its retester on record.
        await self.db.execute("INSERT INTO ssdlc_retests (retest_id, workspace_id, finding_id, status, user_id, created_at) VALUES (?, ?, ?, ?, ?, ?)",(str(uuid.uuid4()),wid,fid,status,user_id,now))
        await self.db.execute("UPDATE ssdlc_findings SET retest_status=?, status=?, updated_at=? WHERE finding_id=? AND workspace_id=?",(status,"closed" if status=="passed" else "open",now,fid,wid))
        # A failed retest sends the finding back to the owner's queue.
        if status=="failed": await self._upsert_workflow(wid,fid,user_id,workflow_status="open")
        return await self._refresh_risk(wid)

    async def _refresh_risk(self, wid):
        # ``detail`` already derived risk_summary from live state (not sticky) via _live, so it
        # is identical to release_gate(); this only persists it for raw readers.
        item=await self.detail(wid)
        if not item:return None
        now=time.time(); await self.db.execute("UPDATE ssdlc_workspaces SET risk_summary=?, updated_at=? WHERE workspace_id=?",(json.dumps(item["risk_summary"]),now,wid)); item["updated_at"]=now; return item

    @staticmethod
    def _require_eligible(source: str, scan: Dict[str, Any]):
        if source == "scanner_module" and scan.get("module_id") not in AUTH_TESTING_MODULES:
            raise SSDLCError(f"Module '{scan.get('module_id')}' does not perform live application testing and cannot evidence authenticated testing")

    async def attach_scan(self, wid: str, source: str, scan_id: str, user_id=None, scope=None):
        """Correlate completed platform results into control evidence and triage findings."""
        item=await self.get(wid)
        if not item: return None
        source_map={
            "sast": ("build","sast","SAST"), "sca": ("build","sca_sbom","SCA / SBOM"),
            "secrets": ("build","secrets","Secrets"), "container": ("build","iac_container","Container / IaC"),
            "scanner_module": ("verify","authenticated_testing","Authenticated DAST / API"),
        }
        if source not in source_map: raise SSDLCError("Unsupported scan source")
        scan=await self._load_scan(source, scan_id)
        if not scan: raise SSDLCNotFound("Scan record not found")
        await self._require_scan_tenant(item, source, scan, scope, "Scan record not found", user_id)
        if scan.get("status") != "completed": raise SSDLCError("Only completed scan records can satisfy an SSDLC gate")
        self._require_eligible(source, scan)
        # Re-attaching a scan records no new evidence and only imports findings that are not there yet.
        reattach=await self.db.fetchone("SELECT evidence_id FROM ssdlc_evidence WHERE workspace_id=? AND evidence_type=? AND reference=?",(wid,"automated-scan",f"{source}:{scan_id}"))
        phase,control,label=source_map[source]; results=scan.get("results") or {}; raw_findings=_raw_findings(source, results)
        # Findings the scanner's own triage suppressed (weak pattern matches, duplicates)
        # must not block a release; confirmed / needs_review ones are imported.
        findings=[f for f in raw_findings if str(f.get("confidence_tier") or "").lower() != "suppressed"]
        suppressed=len(raw_findings)-len(findings)
        rank={"critical":0,"high":1,"medium":2,"low":3,"info":4}
        findings.sort(key=lambda f: rank.get(str(f.get("severity") or "medium").lower(),5))
        cap=int(os.getenv("SIORF_SSDLC_MAX_IMPORTED_FINDINGS","1000"))
        truncated=len(findings)>cap
        note=f"{label} completed; {len(findings)} actionable findings correlated, {suppressed} suppressed by scanner triage"
        if truncated: note+=f"; IMPORT TRUNCATED to the {cap} most severe (see scan {scan_id} for the rest)"
        # An incomplete scan is recorded (and its findings imported) but never passes the control.
        gap=_scan_gap(source, scan)
        if gap: note+=f"; control left PENDING because {gap}"
        if not reattach:
            await self.evidence(wid,{"phase_id":phase,"control_id":control,"status":"pending" if gap else "passed","evidence_type":"automated-scan","reference":f"{source}:{scan_id}","notes":note+"."},user_id,trusted=True)
        # Rows this scan already produced: by identity, by title, and open rows with only a generic title.
        by_identity, by_title, generic = Counter(), Counter(), {}
        for row in await self.db.fetchall("SELECT finding_id, title, severity, status, mappings FROM ssdlc_findings WHERE workspace_id=?",(wid,)):
            old=json.loads(row["mappings"])
            if old.get("source") != source or old.get("scan_id") != scan_id: continue
            if old.get("identity"): by_identity[old["identity"]]+=1
            elif row["title"] not in GENERIC_TITLES: by_title[row["title"]]+=1
            elif row["status"] != "closed": generic.setdefault(row["severity"],[]).append((row["finding_id"],old))
        scanned_target, module_id = _target_identity(source, scan), scan.get("module_id")
        for raw in findings[:cap]:
            identity, title = _finding_identity(source, raw), _finding_title(source, raw)
            severity=str(raw.get("severity") or "medium").lower()
            if severity not in FINDING_SEVERITIES: severity="medium"
            if identity and by_identity[identity]: by_identity[identity]-=1; continue
            if title not in GENERIC_TITLES and by_title[title]: by_title[title]-=1; continue
            mappings={"source":source,"scan_id":scan_id,"cwe":raw.get("cwe"),"owasp":raw.get("owasp"),"mitre":raw.get("mitre")}
            mappings.update({k:v for k,v in (("identity",identity),("target",scanned_target),("module_id",module_id)) if v})
            fix=f"Upgrade {raw.get('package')} to {raw['fixed_version']} or later; retest with a new scan." if raw.get("fixed_version") else "Review and remediate; retest with the linked scan."
            remediation=str(raw.get("remediation") or raw.get("recommendation") or fix)
            if (identity or title in GENERIC_TITLES) and generic.get(severity):
                # An earlier import stored this finding without a usable name: upgrade it in place
                # (id, owner, due date and age are kept) instead of importing a duplicate.
                fid,old=generic[severity].pop()
                if identity: await self.db.execute("UPDATE ssdlc_findings SET title=?, mappings=?, remediation=? WHERE finding_id=? AND workspace_id=?",(title,json.dumps({**old,**mappings}),remediation,fid,wid))
                continue
            await self.finding(wid,{"title":title,"severity":severity,"mappings":mappings,"remediation":remediation},user_id)
        return await self._refresh_risk(wid)

    async def _latest_approval(self, wid):
        row=await self.db.fetchone("SELECT * FROM ssdlc_approvals WHERE workspace_id=? ORDER BY created_at DESC LIMIT 1",(wid,))
        return dict(row) if row else None

    def _gate_state(self, item, ignore=()):
        missing=[f"{p['id']}:{c['id']}" for p in item["phases"] if p["id"] != "operate" for c in p["controls"] if c["required"] and c["status"] != "passed" and f"{p['id']}:{c['id']}" not in ignore]
        blocking=[f for f in item["findings"] if f["status"] != "closed" and f["severity"] in GATE_BLOCKING_SEVERITIES]
        return missing, blocking

    async def release_gate(self,wid):
        # remediation_gate and release_approval are derived inside _live (a scan ran with no open
        # critical/high finding; the latest approval is valid and unexpired) - neither can be asserted.
        item,gate=await self._detail_gate(wid)
        if not item:return None
        return {"workspace_id":wid,**gate,"generated_at":time.time()}

    async def compliance(self, wid):
        """Framework coverage (NIST SSDF, SAMM, ISO 27001, SOC 2, OWASP LLM, NIST AI RMF)."""
        from siorf.ssdlc_compliance import evaluate
        item=await self.detail(wid)  # phases already carry the live derived release controls
        if not item:return None
        return {"workspace_id":wid,"generated_at":time.time(),**evaluate(item["phases"])}

    async def trend(self, wid, max_points=60):
        """Coverage and open-finding history rebuilt from recorded evidence/finding timestamps.

        A finding's close time is approximated by its last update (closing is the last
        mutation a closed finding permits), so the series is exact for evidence and
        creation events and close-accurate in the common case.
        """
        item=await self.detail(wid)
        if not item:return None
        total=sum(len(p["controls"]) for p in item["phases"])
        evidence=sorted(item["evidence"],key=lambda e:e["created_at"])
        events=[]  # (time, severity, +1 open / -1 close)
        for f in item["findings"]:
            events.append((f["created_at"],f["severity"],1))
            if f["status"]=="closed": events.append((max(f["updated_at"],f["created_at"]),f["severity"],-1))
        events.sort(key=lambda e:e[0])
        # Approvals matter too: release_approval is a derived control, and an approval can lapse.
        approvals=[dict(r) for r in await self.db.fetchall("SELECT * FROM ssdlc_approvals WHERE workspace_id=? ORDER BY created_at ASC",(wid,))]
        now=time.time()
        approval_times={a["created_at"] for a in approvals}|{a["expires_at"] for a in approvals if a.get("expires_at") and a["expires_at"]<=now}
        times=sorted({e["created_at"] for e in evidence}|{e[0] for e in events}|approval_times)
        derived={("release","remediation_gate"),("release","release_approval")}
        scan_keys={k for k,v in CONTROL_SATISFIED_BY.items() if v.startswith("scan:")}
        state={}; ei=fi=0; open_total=blocking=0; points=[]
        for t in times:
            while ei<len(evidence) and evidence[ei]["created_at"]<=t:
                e=evidence[ei]; state[(e["phase_id"],e["control_id"])]=e["status"]; ei+=1
            while fi<len(events) and events[fi][0]<=t:
                _t,sev,delta=events[fi]; open_total+=delta; blocking+=delta if sev in GATE_BLOCKING_SEVERITIES else 0; fi+=1
            passed=sum(1 for k,s in state.items() if s=="passed" and k not in derived)  # derived controls are never evidence-backed
            if any(state.get(k)=="passed" for k in scan_keys) and not blocking: passed+=1  # remediation_gate (see _live)
            current=[a for a in approvals if a["created_at"]<=t]
            if current and self._approval_valid(current[-1],t): passed+=1  # release_approval at time t
            points.append({"t":t,"coverage_percent":round(passed*100/total) if total else 0,"open_findings":open_total,"blocking_findings":blocking})
        if len(points)>max_points:  # keep the first/last points, thin the middle evenly
            step=(len(points)-1)/(max_points-1); points=[points[round(i*step)] for i in range(max_points)]
        return {"workspace_id":wid,"points":points}

    async def compare(self, base_id, head_id):
        """Diff two workspaces (e.g. consecutive releases): findings and control state."""
        base=await self.detail(base_id); head=await self.detail(head_id)
        if not base or not head: return None
        meta=lambda f:f.get("mappings") or {}
        key=lambda f:(meta(f).get("identity") or (f["title"] or "").strip().lower(),meta(f).get("source") or "")
        brief=lambda f:{"title":f["title"],"severity":f["severity"],"source":meta(f).get("source")}
        # Findings of unknown identity cannot be matched, so they are never reported as new or resolved.
        unknown=lambda f:not meta(f).get("identity") and (meta(f).get("source")=="sca" or f["title"] in GENERIC_TITLES)
        base_open={key(f):f for f in base["findings"] if f["status"]!="closed" and not unknown(f)}
        head_open={key(f):f for f in head["findings"] if f["status"]!="closed" and not unknown(f)}
        unmatched=[{**brief(f),"workspace":side_name} for side_name,ws in (("base",base),("head",head)) for f in ws["findings"] if f["status"]!="closed" and unknown(f)]
        by_sev=lambda fs:sorted((brief(f) for f in fs),key=lambda b:SEVERITY_RANK.get(b["severity"],5))
        new=by_sev(f for k,f in head_open.items() if k not in base_open)
        resolved=by_sev(f for k,f in base_open.items() if k not in head_open)
        persisting=by_sev(f for k,f in head_open.items() if k in base_open)
        states=lambda ws:{(p["id"],c["id"]):c["status"] for p in ws["phases"] for c in p["controls"]}
        bs,hs=states(base),states(head); changed=[]
        for k in sorted(set(bs)|set(hs)):
            if bs.get(k)!=hs.get(k): changed.append({"control":f"{k[0]}:{k[1]}","from":bs.get(k,"missing"),"to":hs.get(k,"missing")})
        side=lambda ws:{"id":ws["id"],"name":ws["name"],"release_name":ws.get("release_name"),"coverage_percent":ws["risk_summary"]["coverage_percent"],"open_findings":sum(1 for f in ws["findings"] if f["status"]!="closed")}
        return {"base":side(base),"head":side(head),"coverage_delta":head["risk_summary"]["coverage_percent"]-base["risk_summary"]["coverage_percent"],
                "findings":{"new":new[:200],"resolved":resolved[:200],"persisting":persisting[:200],"unidentified":unmatched[:200],"counts":{"new":len(new),"resolved":len(resolved),"persisting":len(persisting)}},
                "controls_changed":changed}

    async def summary(self, wid):
        """Deterministic executive summary and prioritized next actions (no external model)."""
        item=await self.detail(wid)
        if not item:return None
        gate=await self.release_gate(wid); comp=await self.compliance(wid)
        open_f=[f for f in item["findings"] if f["status"]!="closed"]
        blocking=[f for f in open_f if f["severity"] in GATE_BLOCKING_SEVERITIES]
        overdue=[f for f in open_f if f["sla_state"]=="overdue"]; unowned=[f for f in blocking if not f.get("owner")]
        approved=gate["decision"]=="approved"; coverage=item["risk_summary"]["coverage_percent"]
        posture="critical" if any(f["severity"]=="critical" for f in blocking) else "elevated" if blocking or overdue else "stable" if approved else "in_progress"
        headline=(f"{item['name']}"+(f" ({item['release_name']})" if item.get("release_name") else "")+(" is cleared for release" if approved else " is blocked from release")+f": {coverage}% of controls evidenced, {len(open_f)} open finding(s), {len(blocking)} critical/high.")
        actions=[]
        for f in sorted(blocking,key=lambda f:SEVERITY_RANK.get(f["severity"],5))[:3]:
            actions.append({"priority":"high","text":f"Remediate and retest {f['severity']} finding: {f['title']}"+("" if f.get("owner") else " (no owner assigned)")})
        scan_labels={"scan:sast":"SAST","scan:sca":"SCA/SBOM","scan:secrets":"secrets","scan:container":"container/IaC","scan:scanner_module":"authenticated DAST/API"}
        manual=[]
        for m in gate["missing_controls"]:
            phase,control=m.split(":",1)
            if m in ("release:remediation_gate","release:release_approval"): continue
            by=CONTROL_SATISFIED_BY.get((phase,control),"manual")
            if by in scan_labels: actions.append({"priority":"medium","text":f"Attach a completed {scan_labels[by]} scan ({control.replace('_',' ')})"})
            elif by=="ai:inventory": actions.append({"priority":"medium","text":"Validate the AI/ML framework inventory"})
            elif by=="ai:codebase": actions.append({"priority":"medium","text":"Run the AI/ML codebase audit"})
            else: manual.append(control.replace("_"," "))
        if manual: actions.append({"priority":"medium","text":"Attest manual controls: "+", ".join(manual[:6])+(f" and {len(manual)-6} more" if len(manual)>6 else "")})
        if overdue: actions.append({"priority":"high","text":f"{len(overdue)} finding(s) are past their SLA; reassign or re-plan them"})
        if unowned and not any("no owner" in a["text"] for a in actions): actions.append({"priority":"medium","text":f"Assign owners to {len(unowned)} critical/high finding(s)"})
        if not blocking and not [m for m in gate["missing_controls"] if m!="release:release_approval"] and not approved: actions.append({"priority":"high","text":"Evidence is complete: record the release approval"})
        # AI-specific frameworks only count when the workspace actually declares AI/ML components.
        relevant=[f for f in comp["frameworks"] if item["framework_inventory"] or f["id"] not in ("owasp_llm","nist_ai_rmf")]
        weakest=min(relevant,key=lambda f:f["coverage_percent"]) if relevant else None
        if weakest and weakest["coverage_percent"]<100: actions.append({"priority":"low","text":f"Lowest framework coverage: {weakest['name']} at {weakest['coverage_percent']}%"})
        highlights=[f"{gate['coverage_percent']}% control coverage; {len(gate['missing_controls'])} gate item(s) outstanding",f"{len(open_f)} open finding(s); {len(overdue)} past SLA"]
        if gate.get("exception_applied"): highlights.append("Released under a time-boxed risk exception")
        text="\n".join([headline,"","Highlights:",*[f"- {h}" for h in highlights],"","Next actions:",*[f"{i+1}. {a['text']}" for i,a in enumerate(actions)]]) if actions else "\n".join([headline,"","Highlights:",*[f"- {h}" for h in highlights]])
        return {"workspace_id":wid,"generated_at":time.time(),"posture":posture,"headline":headline,"highlights":highlights,"next_actions":actions,"text":text,"generated_by":"rules-engine"}

    async def validate_ai_inventory(self, wid, inventory, user_id=None):
        """Deterministic model supply-chain validation; does not trust AI-generated verdicts."""
        supported={"pytorch","tensorflow","keras","hugging face","transformers","scikit-learn","onnx","langchain"}
        checks=[]
        for item in inventory:
            name=str(item.get("framework") or "").strip(); version=str(item.get("version") or "").strip()
            artifact=str(item.get("artifact_sha256") or "").strip(); provenance=str(item.get("training_data_source") or "").strip()
            checks.append({"framework":name,"version_present":bool(version),"recognized":name.lower() in supported,"artifact_integrity":bool(_SHA256_RE.fullmatch(artifact)),"data_provenance":bool(provenance),"prompt_injection_test":bool(item.get("prompt_injection_test")),"access_control_test":bool(item.get("access_control_test")),"drift_monitoring":bool(item.get("drift_monitoring"))})
        passed=bool(checks) and all(all(v for k,v in c.items() if k != "framework") for c in checks)
        item=await self.get(wid)
        if not item:return None
        item["framework_inventory"]=inventory; now=time.time()
        await self.db.execute("UPDATE ssdlc_workspaces SET framework_inventory=?, updated_by=?, updated_at=? WHERE workspace_id=?",(json.dumps(inventory),user_id,now,wid))
        await self.evidence(wid,{"phase_id":"ai_ml","control_id":"framework_inventory","status":"passed" if passed else "failed","evidence_type":"ai-ml-inventory-validation","reference":"deterministic framework/model assurance checks","notes":json.dumps(checks)},user_id,trusted=True)
        return {"passed":passed,"checks":checks,"workspace":await self.detail(wid)}

    async def report(self,wid):
        item=await self.detail(wid); gate=await self.release_gate(wid)
        if not item:return None
        return {"report_type":"ssdlc-assurance","generated_at":time.time(),"workspace":{"id":item["id"],"name":item["name"],"release_name":item["release_name"]},"release_gate":gate,"phases":item["phases"],"framework_inventory":item["framework_inventory"],"evidence":item["evidence"],"findings":item["findings"],"standards":{"threat_modeling":["STRIDE","PASTA","MITRE ATT&CK"],"verification":["OWASP ASVS","OWASP API Security Top 10","CWE","CVSS"]}}

    async def _duty_conflicts(self, wid: str, user_id: str) -> List[str]:
        """What this user did in the workspace that disqualifies them from releasing it."""
        checks=(("created the workspace","SELECT 1 AS hit FROM ssdlc_workspaces WHERE workspace_id=? AND created_by=? LIMIT 1"),
                ("submitted evidence","SELECT 1 AS hit FROM ssdlc_evidence WHERE workspace_id=? AND created_by=? LIMIT 1"),
                ("ran a closing retest","SELECT 1 AS hit FROM ssdlc_retests WHERE workspace_id=? AND user_id=? AND status='passed' LIMIT 1"))
        return [what for what,query in checks if await self.db.fetchone(query,(wid,user_id))]

    async def approval(self,wid,decision,approver,reason,expires_at=None,approver_user_id=None):
        """Record a release decision. ``approver_user_id`` is what separation of duties compares
        (``approver``, the display name, stands in only when no id is given)."""
        item=await self.detail(wid)
        if not item: return None
        now=time.time()
        if decision not in ("approved","rejected","exception"): raise SSDLCError("Invalid approval decision")
        if decision == "exception" and (not (reason or "").strip() or not expires_at or expires_at <= now):
            raise SSDLCError("A risk exception requires a reason and a future expires_at")
        if decision == "exception":
            limit=max_exception_days()
            # A minute of slack so "exactly the maximum" computed by a client is accepted.
            if not expires_at <= now+limit*DAY+60: raise SSDLCError(f"A risk exception may last at most {limit:g} days ({MAX_EXCEPTION_DAYS_ENV}); record a shorter one and renew it if still needed")
        actor=str(approver_user_id or approver)
        enforced=separation_of_duties_enforced()
        conflicts=await self._duty_conflicts(wid,actor) if decision in ("approved","exception") else []
        if conflicts and enforced:
            raise SSDLCForbidden(f"Separation of duties: you {', '.join(conflicts)}, so you cannot record '{decision}' for it. Another approver must decide; 'rejected' is still allowed.")
        if decision == "approved":
            missing, blocking = self._gate_state(item, ignore={"release:release_approval","release:remediation_gate"})
            if missing or blocking: raise SSDLCError("Cannot approve: evidence is incomplete or critical/high findings are open; use a time-boxed 'exception' instead")
        aid=str(uuid.uuid4())
        # The audit record is written first and is mandatory: if it cannot be persisted the
        # approval is NOT recorded, so every effective approval has an audit trail.
        audit={"workspace_id":wid,"approval_id":aid,"reason":reason,"expires_at":expires_at,"approver_user_id":actor,"tenant_workspace_id":item.get("tenant_workspace_id"),"separation_of_duties":"enforced" if enforced else "disabled"}
        if conflicts: audit["self_approval"]=conflicts  # only reachable with enforcement off
        try: await self.db.add_audit(approver, f"ssdlc:{decision}", audit)
        except Exception as exc: raise RuntimeError("Audit log unavailable; approval not recorded") from exc
        await self.db.execute("INSERT INTO ssdlc_approvals (approval_id, workspace_id, decision, approver, reason, expires_at, created_at, approver_user_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",(aid,wid,decision,approver,reason,expires_at,now,actor))
        await self._refresh_risk(wid)  # an approval changes coverage and release_blocked
        return {"approval_id":aid,"workspace_id":wid,"decision":decision,"approver":approver,"approver_user_id":actor,"reason":reason,"expires_at":expires_at,"created_at":now}

    async def notify(self,wid,channel,destination,event,payload):
        if not await self.get(wid): return None
        if channel in ("slack","webhook"): destination=validate_webhook_destination(destination)
        now=time.time(); nid=str(uuid.uuid4()); status="queued"
        # Delivery is intentionally queued; configured connectors can consume
        # this durable event without blocking a release decision.
        await self.db.execute("INSERT INTO ssdlc_notifications VALUES (?, ?, ?, ?, ?, ?, ?, ?)",(nid,wid,channel,event,destination,status,json.dumps(payload),now))
        try:
            if channel in ("slack","webhook"):
                code=await _post_webhook(destination,{"text":f"SSDLC {event}","workspace_id":wid,"payload":payload})
                status="sent" if 200 <= code < 300 else "failed"
            elif channel == "email":
                from siorf.api.services.notification_service import NotificationService
                service=NotificationService(self.db); status="sent" if await service.send_email(destination,f"SSDLC {event}",json.dumps(payload,indent=2)) else "failed"
        except Exception: status="failed"
        await self.db.execute("UPDATE ssdlc_notifications SET status=? WHERE notification_id=?",(status,nid))
        return {"notification_id":nid,"workspace_id":wid,"channel":channel,"event":event,"status":status,"created_at":now}

    async def detect_ai_from_sca(self, wid, scan_id, user_id=None, scope=None):
        """Suggest AI/ML frameworks seen in a completed SCA result.

        Suggestions only: the stored inventory (hashes, provenance, attestations) and
        its evidence change solely through ``validate_ai_inventory``.
        """
        item=await self.detail(wid)
        if not item:return None
        scan=await self._load_scan("sca", scan_id)
        if not scan: raise SSDLCNotFound("Scan record not found")
        await self._require_scan_tenant(item, "sca", scan, scope, "Scan record not found")
        if scan.get("status") != "completed": raise ValueError("Completed SCA scan required")
        listed={str(r.get("framework") or "").strip().lower() for r in item["framework_inventory"]}
        text=json.dumps(scan.get("results") or {}).lower(); frameworks=[]
        for name, pattern in {"PyTorch":r"torch|pytorch", "TensorFlow":r"tensorflow", "Transformers":r"transformers|huggingface", "scikit-learn":r"scikit-learn|sklearn", "LangChain":r"langchain", "ONNX":r"onnx"}.items():
            if re.search(pattern,text): frameworks.append({"framework":name,"version":"","source_scan_id":scan_id,"artifact_sha256":"","training_data_source":"","prompt_injection_test":False,"access_control_test":False,"drift_monitoring":False,"already_in_inventory":name.lower() in listed})
        return {"detected":frameworks,"scan_id":scan_id,"persisted":False,"workspace":item}

    async def record_ai_audit(self, wid, filename, result, user_id=None):
        """Import an offline AI/ML codebase audit and set ``ai_ml:ai_security_tests`` from it.

        The control passes only when AI/ML code was actually found and the audit has no
        critical/high finding. Findings already open from an earlier upload are not repeated.
        """
        item=await self.detail(wid)
        if not item:return None
        known, legacy = set(), {}
        for f in item["findings"]:
            if f["status"]=="closed" or f["mappings"].get("source"): continue
            if f["mappings"].get("identity"): known.add(f["mappings"]["identity"])
            else: legacy.setdefault((f["title"],json.dumps(f["mappings"],sort_keys=True)),[]).append(f)
        imported=0
        for finding in result["findings"]:
            identity=f"ai|{finding.get('rule_id') or finding['title']}|{finding.get('file') or ''}"
            if identity in known: continue
            known.add(identity)
            mappings={**finding["mapping"],"identity":identity}
            earlier=legacy.get((finding["title"],json.dumps(finding["mapping"],sort_keys=True)))
            if earlier:
                await self.db.execute("UPDATE ssdlc_findings SET mappings=? WHERE finding_id=? AND workspace_id=?",(json.dumps(mappings),earlier.pop()["finding_id"],wid))
                continue
            await self.finding(wid,{"title":finding["title"],"severity":finding["severity"],"mappings":mappings,"remediation":finding["remediation"]},user_id); imported+=1
        blocking=sum(f["severity"] in GATE_BLOCKING_SEVERITIES for f in result["findings"])
        status="failed" if blocking else "passed" if result["frameworks"] else "pending"
        reason=f"{blocking} critical/high finding(s) in this upload" if blocking else "audit passed" if result["frameworks"] else "no AI/ML framework found in this upload, so nothing was tested"
        await self.evidence(wid,{"phase_id":"ai_ml","control_id":"ai_security_tests","status":status,"evidence_type":"offline-ai-codebase-audit","reference":filename,"notes":json.dumps({"frameworks":result["frameworks"],"finding_count":len(result["findings"]),"blocking_findings":blocking,"reason":reason})},user_id,trusted=True)
        return {**result,"control_status":status,"control_reason":reason,"imported_findings":imported}

    async def authorize_pipeline_target(self, wid, target, config, scope=None):
        """(workspace, intake) when the linked intake still authorizes this target; ValueError otherwise.
        Used when a pipeline is planned and again when each queued run executes."""
        item=await self.get(wid)
        if not item or not item.get("intake_id"): raise ValueError("Workspace must be linked to a SaaS intake profile")
        from siorf.api.services.saas_intake_service import get_saas_intake_service
        intake=await (await get_saas_intake_service()).get_profile(item["intake_id"])
        if intake and not self._same_tenant(intake.get("tenant_workspace_id"), item.get("tenant_workspace_id"), scope): raise ValueError("Linked SaaS intake does not belong to this workspace")
        if not intake or not intake.get("readiness",{}).get("ready_for_authenticated_recon"): raise ValueError("SaaS intake is not approved and ready for testing")
        allowed=intake.get("testing_boundaries",{}).get("in_scope",[])
        if target not in allowed and target not in intake.get("domains",[]) and target not in intake.get("api_endpoints",[]): raise ValueError("Target is not in the intake allow-list")
        excluded=intake.get("testing_boundaries",{}).get("out_of_scope",[])
        if _is_out_of_scope(target, excluded): raise ValueError("Target is out of scope for this intake")
        # Config values such as target_url override the target, so they obey the same boundaries.
        base=target if "://" in target else f"https://{target}"
        allowed_hosts={_parse_scope(str(v))[0] for v in [target,*allowed,*intake.get("domains",[]),*intake.get("api_endpoints",[])]}-{""}
        for value in _config_targets(config):
            full=urljoin(base,value) if value.startswith("/") else value
            if _is_out_of_scope(full, excluded): raise ValueError(f"Configured target is out of scope for this intake: {_parse_scope(full)[0]}{_parse_scope(full)[1]}")
            if _parse_scope(full)[0] not in allowed_hosts: raise ValueError(f"Configured target is not in the intake allow-list: {_parse_scope(full)[0]}")
        return item, intake

    async def pipeline_plan(self, wid, target, modules, config, user_id=None, scope=None):
        """Start only explicitly requested, intake-authorized live-safe module runs."""
        item, intake = await self.authorize_pipeline_target(wid, target, config, scope)
        from siorf.scanner_modules.catalog import get_scanner_module
        from siorf.api.services.scanner_modules_service import get_scanner_modules_service
        for module_id in modules:  # validate every module before anything is queued
            module=get_scanner_module(module_id)
            if not module or module.get("maturity") != "live-safe": raise ValueError(f"Module not runnable: {module_id}")
        if scope is not None:
            # A module config must not name another tenant's stored run or login profile.
            from siorf.api.services.record_tenancy import RecordAccess
            from siorf.scanner_modules.access import ScannerAccessDenied, check_record_references
            access=RecordAccess(str(user_id or ""), scope.is_admin, workspace_id=scope.workspace_id)
            try:
                for module_id in modules: await check_record_references(self.db, access, module_id, config)
            except ScannerAccessDenied as exc: raise ValueError(str(exc)) from exc
        service=await get_scanner_modules_service(); runs=[]
        from siorf.durable_queue.authz import actor
        from siorf.durable_queue.jobs import scanner_module_replay_safe
        from siorf.durable_queue.runtime import launch
        from siorf.attack_engine.oob_collaborator import oob_owner
        # OOB canaries minted by these runs belong to the caller; the workspace is attributed only
        # when the caller's membership-checked scope is the one that owns this SSDLC workspace.
        oob_tenant=scope.workspace_id if scope and item.get("tenant_workspace_id")==scope.workspace_id else None
        for module_id in modules:
            # Credentials are encrypted before the run is persisted; the engine decrypts them in memory.
            from siorf.api.routers.scanner_modules import ScannerModuleRunCreate, _encrypt_sensitive_config, _run_background
            run_id=str(uuid.uuid4()); safe_config=_encrypt_sensitive_config({**config,"ssdlc_workspace_id":wid,"max_requests_per_second":intake.get("rate_limits",{}).get("max_requests_per_second",1),"max_concurrency":intake.get("rate_limits",{}).get("max_concurrency",1),"approved_test_types":intake.get("testing_boundaries",{}).get("allowed_test_types",[]),"destructive_testing_allowed":False})
            await service.save_run(run_id=run_id,module_id=module_id,target=target,config=safe_config,results={},status="queued",progress={"stage":"ssdlc-authorized-queue","progress":0,"percentage":0},created_by=user_id,tenant_workspace_id=item.get("tenant_workspace_id"))
            # Reuse the platform's live-safe executor. It enforces the module
            # catalog maturity and preserves normal scanner run evidence.
            with oob_owner(user_id, oob_tenant):
                await launch(
                    "scanner_module", run_id,
                    lambda run_id=run_id, module_id=module_id, safe_config=safe_config: _run_background(run_id, ScannerModuleRunCreate(module_id=module_id, target=target, config=safe_config), service),
                    {"module_id": module_id, "target": target, "config": safe_config, "oob": [user_id, oob_tenant],
                     "who": actor({"user_id": user_id}), "ssdlc": {"workspace_id": wid, "admin": bool(scope and scope.is_admin)}},
                    replay_safe=scanner_module_replay_safe(module_id), owner_id=user_id, spawn=asyncio.create_task)
            runs.append({"run_id":run_id,"module_id":module_id,"status":"queued"})
        # Queued runs are not results: the control stays "pending" until a completed
        # scanner_module run is attached via attach_scan.
        await self.evidence(wid,{"phase_id":"verify","control_id":"authenticated_testing","status":"pending","evidence_type":"authorized-pipeline-plan","reference":json.dumps(runs),"notes":"Runs are scoped to the intake allow-list and bounded rate limits; attach the completed run to satisfy this control."},user_id,trusted=True)
        return {"workspace_id":wid,"target":target,"runs":runs,"rate_limits":intake.get("rate_limits",{}),"approval_ticket":intake.get("approval_gates",{}).get("approval_ticket")}

_service=None
async def get_ssdlc_service():
    global _service
    if _service is None:
        from siorf.api.dependencies import get_database
        _service=SSDLCService(await get_database())
    return _service
