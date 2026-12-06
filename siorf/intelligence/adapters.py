"""Ingestion adapters for engines that exist in ANAVESHAK today (discovered in Phase 0, not invented):

  asm-assets      <- asm_assets            (siorf/api/services/asm_service.py)         6 asset types
  network-scans   <- network_discovery_scans (siorf/network_discovery)                  hosts and open services
  dast-findings   <- findings + scan_jobs  (siorf/storage/database.py add_finding)     web vulnerabilities

Each adapter reads the source table read-only, validates and normalises every row, preserves the source reference
(engine, table, row id, payload hash) and yields one atomic ``Record`` per row. Rows that cannot be normalised are yielded
as ``RecordError`` so they are counted and reported, never skipped silently.

Tenancy: ``findings``/``scan_jobs`` and the stored code scans (SAST, SCA, secrets, container, CSPM) and mobile scans carry
a workspace; only the target workspace's rows are read. The other source tables have none, so their rows cannot be
attributed to a tenant. Those adapters refuse to run unless the caller passes ``assign_unscoped=True``, an explicit,
audited statement that the rows are being assigned to the target workspace.
"""
from __future__ import annotations

import json
import time
from typing import Any, AsyncIterator, Dict, List, Optional, Tuple, Union

from siorf.intelligence import normalize as nz
from siorf.intelligence.records import AssetIn, EvidenceIn, FindingIn, Record, RecordError, SourceRef, asset_ref, finding_ref, RelationshipIn

ADAPTER_SCHEMA_VERSION = 1


class AdapterError(Exception):
    """The adapter cannot run at all (source missing, assignment not confirmed). Fails the batch with this message."""


def _parse(raw: Any) -> Any:
    if isinstance(raw, (dict, list)) or raw is None:
        return raw
    return json.loads(raw)


async def _rows(db: Any, table: str, sql: str, params: tuple) -> List[Dict[str, Any]]:
    try:
        return await db.fetchall(sql, params)
    except Exception as exc:
        raise AdapterError(f"source table '{table}' is not readable ({type(exc).__name__}); nothing was ingested") from exc


def _require_assignment(adapter: "Adapter", options: Dict[str, Any]) -> None:
    """Tenancy is enforced by IntelligenceService._enforce_tenancy (source ownership), BEFORE any adapter reads. Kept as a hook so
    an adapter used outside the service (tests, scripts) still cannot silently bypass: it then needs assign_unscoped=true or
    the service-level assignment marker."""
    if not adapter.workspace_scoped and options.get("assign_unscoped") is not True and options.get("_tenancy_checked") is not True:
        raise AdapterError(f"source '{adapter.source_table}' has no workspace attribution; it must be assigned to a workspace through IntelligenceService")


async def _owned_filter(db: Any, table: str, ws: str) -> Tuple[str, tuple]:
    """For an assignable source: the target workspace's rows, and the unassigned rows of its own members. Rows with no
    recorded owner, and rows of people who are not members, are not covered by a source assignment: a platform
    administrator assigns them to a workspace first (ASM: POST /api/v1/asm/legacy/assign; network discovery:
    POST /api/v1/tenant-assignments)."""
    owner = "owner_user_id" if table == "asm_assets" else "created_by"
    try:
        await db.fetchone(f"SELECT tenant_workspace_id, {owner} FROM {table} LIMIT 1")
    except Exception:  # noqa: BLE001 - the columns do not exist yet, so no row can be shown to belong here
        return "1=0", ()
    return (f"(tenant_workspace_id=? OR (tenant_workspace_id IS NULL AND {owner} IN "
            "(SELECT user_id FROM workspace_members WHERE workspace_id=?)))", (ws, ws))


async def _owned_count(db: Any, table: str, condition: str, ws: str) -> Optional[int]:
    owned, params = await _owned_filter(db, table, ws)
    try:
        row = await db.fetchone(f"SELECT COUNT(*) AS c FROM {table} WHERE {condition} AND {owned}", params)
    except Exception:  # noqa: BLE001 - the source has never been used
        return None
    return int(row["c"]) if row else 0


class Adapter:
    adapter_id = ""
    source_engine = ""
    source_table = ""
    workspace_scoped = False
    schema_version = ADAPTER_SCHEMA_VERSION
    description = ""
    required_permission = "intelligence:ingest"
    # Onboarding help: how many source rows could be read right now, and which screen produces them.
    count_sql = ""                 # SELECT COUNT(*) AS c ... over the rows read() would read (without the incremental `since` filter)
    count_ws = False               # True when count_sql takes the workspace id as its single parameter
    produced_by = ""
    ui_path = ""

    def describe(self) -> Dict[str, Any]:
        return {"adapter_id": self.adapter_id, "source_engine": self.source_engine, "source_table": self.source_table,
                "workspace_scoped": self.workspace_scoped, "requires_assign_unscoped": not self.workspace_scoped,
                "schema_version": self.schema_version, "description": self.description,
                "produced_by": self.produced_by, "ui_path": self.ui_path,
                "options": ["assign_unscoped (bool)", "since (epoch seconds; incremental)", "limit (int)"]}

    async def available_count(self, db: Any, ws: str) -> Optional[int]:
        """Source rows this adapter could ingest for `ws` right now. None = the source table does not exist/is unreadable (the
        producing feature has never been used), which is different from 0 (it exists but is empty)."""
        if not self.count_sql:
            return None
        try:
            row = await db.fetchone(self.count_sql, (ws,) if self.count_ws else ())
        except Exception:
            return None
        return int(row["c"]) if row else 0

    async def read(self, db: Any, ws: str, options: Dict[str, Any]) -> AsyncIterator[Union[Record, RecordError]]:  # pragma: no cover
        raise NotImplementedError
        yield  # type: ignore


# --------------------------------------------------------------------------------------------- ASM
_ASM_TYPES = {"domain": "domain", "subdomain": "subdomain", "ip": "ip_address", "service": "network_service", "endpoint": "url", "directory": "url"}
_ASM_LIFECYCLE = {"active": "active", "inactive": "inactive", "removed": "inactive", "stale": "inactive"}


class AsmAdapter(Adapter):
    adapter_id, source_engine, source_table = "asm-assets", "asm", "asm_assets"
    description = "Attack-surface assets discovered by reconnaissance (domains, subdomains, IPs, services, endpoints)."
    count_sql, produced_by, ui_path = "SELECT COUNT(*) AS c FROM asm_assets", "ASM: discover the attack surface of a domain", "/asm"

    async def available_count(self, db: Any, ws: str) -> Optional[int]:
        return await _owned_count(db, self.source_table, "1=1", ws)

    async def read(self, db, ws, options):
        _require_assignment(self, options)
        since, limit = float(options.get("since") or 0), int(options.get("limit") or 100000)
        owned, params = await _owned_filter(db, self.source_table, ws)
        for r in await _rows(db, self.source_table, f"SELECT * FROM asm_assets WHERE updated_at>? AND {owned} ORDER BY updated_at LIMIT ?", (since, *params, limit)):
            sid = str(r["asset_id"])
            try:
                yield self._record(r)
            except (ValueError, KeyError, json.JSONDecodeError) as exc:
                yield RecordError(sid, f"{type(exc).__name__}: {exc}")

    def _record(self, r: Dict[str, Any]) -> Record:
        atype = _ASM_TYPES.get(str(r["asset_type"]))
        if atype is None:
            raise ValueError(f"unsupported ASM asset_type '{r['asset_type']}'")
        value = str(r["value"] or "").strip()
        evidence = _parse(r.get("evidence")) or {}
        meta = _parse(r.get("metadata")) or {}
        observed = float(r["last_seen"])
        src = SourceRef("asm", "asm_assets", str(r["asset_id"]), nz.content_hash({k: r[k] for k in sorted(r) if k != "updated_at"}))
        life = _ASM_LIFECYCLE.get(str(r.get("status") or "").lower(), "unknown")
        common = {"root_target": r.get("root_target"), "asm_severity": r.get("severity"), "asm_risk_score": r.get("risk_score"), "source_scan_id": r.get("source_scan_id")}
        ev = [EvidenceIn("scanner_result", evidence)] if evidence else []
        rec = Record(src, observed)
        first = float(r["first_seen"])
        if atype in ("domain", "subdomain"):
            host = nz.normalize_hostname(value)
            if not host:
                raise ValueError(f"'{value}' is not a valid hostname")
            rec.assets.append(AssetIn(atype, host, host, observed, {**common, "metadata": meta}, [("hostname", host)], life, first, ev))
        elif atype == "ip_address":
            ip = nz.normalize_ip(value)
            if not ip:
                raise ValueError(f"'{value}' is not a valid IP address")
            rec.assets.append(AssetIn(atype, ip, ip, observed, common, [("ip", ip)], life, first, ev))
            host = evidence.get("host") if evidence.get("source") == "subdomain_resolution" else None
            h = nz.normalize_hostname(host) if host else None
            if h:                                    # evidence says this IP came from resolving that subdomain
                rec.assets.append(AssetIn("subdomain", h, h, observed, {}, [("hostname", h)], "unknown", None))
                rec.relationships.append(RelationshipIn("RESOLVES_TO", asset_ref("subdomain", h), asset_ref("ip_address", ip), "observed", observed))
        elif atype == "network_service":
            host_raw, port = nz.split_host_port(value)
            if port is None or not host_raw:
                raise ValueError(f"'{value}' is not host:port")
            ip, hostname = nz.normalize_ip(host_raw), nz.normalize_hostname(host_raw)
            if not (ip or hostname):
                raise ValueError(f"service host '{host_raw}' is neither an IP nor a hostname")
            h = ip or hostname
            key = f"{h}:{port}"                      # ASM records no protocol; none is invented
            rec.assets.append(AssetIn(atype, key, key, observed, {**common, "port": port, "protocol": "unknown", "service_guess": evidence.get("service_guess")}, [("service", key)], life, first, ev))
            htype = "ip_address" if ip else "hostname"
            rec.assets.append(AssetIn(htype, h, h, observed, {}, [("ip", h)] if ip else [("hostname", h)], "unknown", None))
            rec.relationships.append(RelationshipIn("HOSTS", asset_ref(htype, h), asset_ref("network_service", key), "observed", observed))
        else:                                       # url (endpoint / directory)
            n = nz.normalize_url(value)
            if not n:
                raise ValueError(f"'{value}' is not an http(s) URL")
            url, origin = n
            rec.assets.append(AssetIn("url", url, url, observed, {**common, "asm_kind": r["asset_type"], "status_code": evidence.get("status_code")}, [("url", url)], life, first, ev))
            rec.assets.append(AssetIn("web_application", origin, origin, observed, {}, [("origin", origin)], "unknown", None))
            rec.relationships.append(RelationshipIn("BELONGS_TO", asset_ref("url", url), asset_ref("web_application", origin), "observed", observed))
        return rec


# ---------------------------------------------------------------------------------- network discovery
class NetworkDiscoveryAdapter(Adapter):
    adapter_id, source_engine, source_table = "network-scans", "network_discovery", "network_discovery_scans"
    description = "Hosts and open TCP/UDP services found by network discovery scans (completed scans only)."
    count_sql, produced_by, ui_path = "SELECT COUNT(*) AS c FROM network_discovery_scans WHERE status='completed'", "Network Discovery: scan a network range", "/network-discovery/new"

    async def available_count(self, db: Any, ws: str) -> Optional[int]:
        return await _owned_count(db, self.source_table, "status='completed'", ws)

    async def read(self, db, ws, options):
        _require_assignment(self, options)
        since, limit = float(options.get("since") or 0), int(options.get("limit") or 10000)
        owned, params = await _owned_filter(db, self.source_table, ws)
        for r in await _rows(db, self.source_table, f"SELECT scan_id, target, status, results, created_at, updated_at FROM network_discovery_scans WHERE status='completed' AND updated_at>? AND {owned} ORDER BY updated_at LIMIT ?", (since, *params, limit)):
            try:
                yield self._record(r)
            except (ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
                yield RecordError(str(r["scan_id"]), f"{type(exc).__name__}: {exc}")

    def _record(self, r: Dict[str, Any]) -> Record:
        results = _parse(r["results"])
        if not isinstance(results, dict):
            raise ValueError("scan results are not a JSON object")
        observed = float(r["updated_at"])
        rec = Record(SourceRef("network_discovery", "network_discovery_scans", str(r["scan_id"]), nz.content_hash({"id": r["scan_id"], "results": results})), observed)
        for host in results.get("hosts") or []:
            ip = nz.normalize_ip(host.get("ip"))
            if not ip:
                rec.warnings.append(f"host with invalid ip {str(host.get('ip'))[:40]!r} skipped")
                continue
            rec.assets.append(AssetIn("ip_address", ip, ip, observed, {"scan_target": r.get("target")}, [("ip", ip)], "active", float(r["created_at"])))
            for p in host.get("ports") or []:
                try:
                    port = int(p["port"])
                except (KeyError, TypeError, ValueError):
                    rec.warnings.append(f"{ip}: port entry without a valid port skipped")
                    continue
                proto = str(p.get("protocol") or "tcp").lower()
                key = f"{ip}:{port}/{proto}"
                rec.assets.append(AssetIn("network_service", key, key, observed, {"port": port, "protocol": proto, "service_guess": p.get("service_guess")},
                                          [("service", key)], "active", float(r["created_at"]), [EvidenceIn("scanner_result", p)]))
                rec.relationships.append(RelationshipIn("HOSTS", asset_ref("ip_address", ip), asset_ref("network_service", key), "observed", observed))
        return rec


# ---------------------------------------------------------------------------------------------- DAST
_CONF = {"low", "medium", "high"}


class DastFindingsAdapter(Adapter):
    adapter_id, source_engine, source_table = "dast-findings", "dast", "findings"
    workspace_scoped = True
    description = "Web vulnerability findings from DAST scan jobs. Only rows whose scan job belongs to the target workspace are read."
    count_ws, produced_by, ui_path = True, "Scans: run a web scan in this workspace", "/scans/new"
    count_sql = "SELECT COUNT(*) AS c FROM findings f LEFT JOIN scan_jobs j ON j.job_id=f.job_id WHERE COALESCE(f.workspace_id, j.workspace_id)=?"
    legacy_unscoped_rows = True    # rows with no workspace at all belong to exactly one workspace, like an unscoped table

    async def read(self, db, ws, options):
        since, limit = float(options.get("since") or 0), int(options.get("limit") or 100000)
        scope = "COALESCE(f.workspace_id, j.workspace_id)=?"
        params: tuple = (ws, since, limit)
        if options.get("assign_unscoped") is True and options.get("_legacy_rows") is True:   # set by the service after the ownership claim
            scope = "(COALESCE(f.workspace_id, j.workspace_id)=? OR COALESCE(f.workspace_id, j.workspace_id) IS NULL)"
        rows = await _rows(db, self.source_table,
                           f"SELECT f.id, f.job_id, f.finding, f.created_at, COALESCE(f.workspace_id, j.workspace_id) AS ws, j.target FROM findings f LEFT JOIN scan_jobs j ON j.job_id=f.job_id WHERE {scope} AND f.created_at>? ORDER BY f.created_at LIMIT ?", params)
        for r in rows:
            try:
                yield self._record(r)
            except (ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
                yield RecordError(str(r["id"]), f"{type(exc).__name__}: {exc}")

    def _record(self, r: Dict[str, Any]) -> Record:
        f = _parse(r["finding"])
        if not isinstance(f, dict):
            raise ValueError("finding payload is not a JSON object")
        n = nz.normalize_url(f.get("endpoint") or f.get("url") or "")
        if not n:
            raise ValueError(f"finding has no valid http(s) endpoint ({str(f.get('endpoint'))[:60]!r})")
        url, origin = n
        observed = float(r["created_at"])
        ev = f.get("evidence") if isinstance(f.get("evidence"), (dict, str)) else {}
        evd = ev if isinstance(ev, dict) else {}
        vuln = str(f.get("vulnerability") or f.get("type") or "").strip()
        if not vuln:
            raise ValueError("finding has neither 'vulnerability' nor 'type'")
        method = str(f.get("method") or "GET").upper()
        param = str(f.get("parameter") or "")
        rule = f.get("rule_id") or evd.get("rule_id") or evd.get("raw_finding_id")
        module = evd.get("module_id") or evd.get("source")
        fp = nz.content_hash({"asset": url, "vuln": vuln.lower(), "method": method, "param": param, "rule": rule, "module": module})[:32]
        cves, cwes, invalid = nz.extract_refs(f)
        ex = f.get("exploit_validation")
        if f.get("verification_error"):
            verification = "failed_verification"
        elif (isinstance(ex, dict) and ex.get("confirmed")) or f.get("poc_verified") is True:
            verification = "confirmed"
        else:
            verification = "unverified"
        conf = str(f.get("confidence") or "").lower()
        src = SourceRef("dast", "findings", str(r["id"]), nz.content_hash({"id": r["id"], "finding": f}))
        rec = Record(src, observed)
        rec.warnings += [f"invalid vulnerability reference {x!r} ignored" for x in invalid]
        rec.assets.append(AssetIn("url", url, url, observed, {"scan_target": r.get("target"), "method": method}, [("url", url)], "active", None))
        rec.assets.append(AssetIn("web_application", origin, origin, observed, {}, [("origin", origin)], "active", None))
        rec.relationships.append(RelationshipIn("BELONGS_TO", asset_ref("url", url), asset_ref("web_application", origin), "observed", observed))
        fin = FindingIn(asset_ref("url", url), "web_vulnerability", vuln, nz.normalize_severity(f.get("severity")), conf if conf in _CONF else "unspecified",
                        verification, fp, "dast", observed, str(f.get("description") or ""), [("CVE", c) for c in cves] + [("CWE", w) for w in cwes],
                        {"scan_job": r["job_id"], "method": method, "parameter": param, "rule_id": rule, "module": module})
        if ev:
            fin.evidence.append(EvidenceIn("scanner_result", ev))
        rec.findings.append(fin)
        return rec


# --------------------------------------------------------------------------------------------- code-scan stores
MAX_FINDINGS_PER_SCAN = 5000
_CVE_RE = __import__("re").compile(r"^CVE-\d{4}-\d{4,}$", __import__("re").I)


async def _tenant_column(db: Any, table: str) -> None:
    """A scan table that no request has touched since the upgrade may lack the column yet. A missing table is left to the
    caller's own "not readable" handling."""
    try:
        # Imported here: siorf.api imports the routers, which import this module.
        from siorf.api.services.saas_intake_service import ensure_column

        await ensure_column(db, table, "tenant_workspace_id")
    except Exception:  # noqa: BLE001
        pass


class _UploadScanAdapter(Adapter):
    """sca_scans / sast_scans / secrets_scans share one row shape (scan_id, file_path, file_hash, status, results JSON). The
    uploaded archive is the `repository` asset, keyed by its content hash (so a re-upload with different content is a different
    version, and the same upload scanned by several engines is ONE repository). Only completed scans are ingested; one scan row is
    one atomic record. Only rows of the target workspace (`tenant_workspace_id`) are read: rows with no workspace are visible to
    administrators only in their module and are not ingested until one assigns them (POST /api/v1/tenant-assignments)."""
    workspace_scoped = True
    count_ws = True
    _OWNED = "status='completed' AND tenant_workspace_id=?"
    columns = "scan_id, file_path, file_hash, status, results, created_at, updated_at"

    async def available_count(self, db: Any, ws: str) -> Optional[int]:
        await _tenant_column(db, self.source_table)
        return await super().available_count(db, ws)

    async def _owned_rows(self, db: Any, ws: str, options: Dict[str, Any]) -> List[Dict[str, Any]]:
        _require_assignment(self, options)
        since, limit = float(options.get("since") or 0), int(options.get("limit") or 10000)
        await _tenant_column(db, self.source_table)
        return await _rows(db, self.source_table, f"SELECT {self.columns} FROM {self.source_table} WHERE {self._OWNED} AND updated_at>? ORDER BY updated_at LIMIT ?", (ws, since, limit))

    async def read(self, db, ws, options):
        for r in await self._owned_rows(db, ws, options):
            try:
                yield self._scan_record(r)
            except (ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
                yield RecordError(str(r["scan_id"]), f"{type(exc).__name__}: {exc}")

    def _scan_record(self, r: Dict[str, Any]) -> Record:
        res = _parse(r["results"])
        if not isinstance(res, dict):
            raise ValueError("scan results are not a JSON object")
        fh = str(r["file_hash"] or "").strip().lower()
        if not fh:
            raise ValueError("scan has no file_hash, so the repository version cannot be identified")
        observed = float(r["updated_at"])
        repo_key = f"sha256:{fh}"
        src = SourceRef(self.source_engine, self.source_table, str(r["scan_id"]), nz.content_hash({"id": r["scan_id"], "hash": fh, "updated": r["updated_at"], "results": res}))
        rec = Record(src, observed)
        rec.assets.append(AssetIn("repository", repo_key, str(r["file_path"] or repo_key)[:200], observed, {"file_path": r["file_path"], "file_hash": fh}, [("content_hash", fh)], "active", float(r["created_at"])))
        findings = res.get("findings") or []
        if not isinstance(findings, list):
            raise ValueError("'findings' is not a list")
        if len(findings) > MAX_FINDINGS_PER_SCAN:
            rec.warnings.append(f"{len(findings) - MAX_FINDINGS_PER_SCAN} findings beyond the {MAX_FINDINGS_PER_SCAN} per-scan ingestion cap were not ingested")
            findings = findings[:MAX_FINDINGS_PER_SCAN]
        for f in findings:
            if not isinstance(f, dict):
                rec.warnings.append("non-object finding skipped")
                continue
            self._finding(rec, repo_key, str(r["scan_id"]), f, observed)
        return rec

    def _finding(self, rec: Record, repo_key: str, scan_id: str, f: Dict[str, Any], observed: float) -> None:  # pragma: no cover
        raise NotImplementedError


def _package_finding(rec: Record, root_type: str, root_key: str, scan_id: str, f: Dict[str, Any], observed: float, engine: str) -> None:
    """Shared by SCA (repository root) and container image scans (container_image root): root -DEPENDS_ON-> package, finding on the package."""
    name, eco, ver, vid = (str(f.get(k) or "").strip() for k in ("package", "ecosystem", "installed_version", "vulnerability_id"))
    if not (name and eco and vid):
        rec.warnings.append(f"{engine} finding without package/ecosystem/vulnerability_id skipped")
        return
    pkg = f"{eco.lower()}:{name.lower()}@{ver or 'unknown'}"
    rec.assets.append(AssetIn("software_package", pkg, f"{name} {ver}".strip(), observed, {"ecosystem": eco, "name": name, "version": ver or None, "direct": f.get("direct"), "manifest_file": f.get("manifest_file")}, [("purl", pkg)], "active", None))
    rec.relationships.append(RelationshipIn("DEPENDS_ON", asset_ref(root_type, root_key), asset_ref("software_package", pkg), "observed", observed))
    ids = [vid] + [str(a) for a in (f.get("aliases") or []) if isinstance(a, str)]
    cves = sorted({i.upper() for i in ids if _CVE_RE.match(i)})
    score = f.get("cvss_score")
    score = float(score) if isinstance(score, (int, float)) and 0 <= float(score) <= 10 else None
    fin = FindingIn(asset_ref("software_package", pkg), "vulnerable_dependency", f"{vid}: {name} {ver}".strip()[:300], nz.normalize_severity(f.get("severity")), "high" if score is not None else "medium",
                    "unverified", nz.content_hash({"eng": engine, "pkg": pkg, "vuln": vid})[:32], engine, observed, str(f.get("summary") or f.get("details") or ""),
                    [("CVE", c) for c in cves], {"scan": scan_id, "vulnerability_id": vid, "fixed_version": f.get("fixed_version"), "manifest_file": f.get("manifest_file"), "source_layer": f.get("source_layer"), "reachability": f.get("reachability")},
                    scores=([("cvss3" if str(f.get("cvss_vector") or "").startswith("CVSS:3") else "cvss", score, f.get("cvss_vector"), engine)] if score is not None else []))
    fin.evidence.append(EvidenceIn("scanner_result", {"package": name, "ecosystem": eco, "installed_version": ver, "vulnerability_id": vid, "aliases": f.get("aliases"), "fixed_version": f.get("fixed_version"), "references": f.get("references")}))
    rec.findings.append(fin)


class ScaAdapter(_UploadScanAdapter):
    adapter_id, source_engine, source_table = "sca-scans", "sca", "sca_scans"
    description = "Vulnerable dependencies from SCA manifest scans: repository -DEPENDS_ON-> package, findings on the package with the source CVSS preserved."
    count_sql, produced_by, ui_path = "SELECT COUNT(*) AS c FROM sca_scans WHERE status='completed' AND tenant_workspace_id=?", "SCA: upload a dependency manifest", "/sca/upload"

    def _finding(self, rec, repo_key, scan_id, f, observed):
        _package_finding(rec, "repository", repo_key, scan_id, f, observed, "sca")


class ContainerAdapter(_UploadScanAdapter):
    """container_scans: image vulnerabilities (package CVEs), Dockerfile/Kubernetes/Compose misconfigurations. The scanned artifact is a
    `container_image` (image mode) or `source_file` (config modes), keyed by content hash. sshd_config/nginx modes are not modelled
    (their finding lists are not part of the verified serializer) and are reported as a warning, not guessed."""
    adapter_id, source_engine, source_table = "container-scans", "container", "container_scans"
    description = "Container image CVEs and Dockerfile/K8s/Compose misconfigurations from container scans."
    count_sql, produced_by, ui_path = "SELECT COUNT(*) AS c FROM container_scans WHERE status='completed' AND tenant_workspace_id=?", "Container: scan an image or a Dockerfile/K8s/Compose file", "/container/upload"

    columns = "scan_id, scan_mode, file_path, file_hash, status, results, created_at, updated_at"

    async def read(self, db, ws, options):
        for r in await self._owned_rows(db, ws, options):
            try:
                yield self._container_record(r)
            except (ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
                yield RecordError(str(r["scan_id"]), f"{type(exc).__name__}: {exc}")

    def _container_record(self, r: Dict[str, Any]) -> Record:
        res, mode = _parse(r["results"]), str(r["scan_mode"])
        if not isinstance(res, dict):
            raise ValueError("scan results are not a JSON object")
        fh = str(r["file_hash"] or "").strip().lower()
        if not fh:
            raise ValueError("scan has no file_hash")
        observed = float(r["updated_at"])
        key = f"sha256:{fh}"
        src = SourceRef("container", "container_scans", str(r["scan_id"]), nz.content_hash({"id": r["scan_id"], "updated": r["updated_at"], "results": res}))
        rec = Record(src, observed)
        root_type = "container_image" if mode == "image" else "source_file"
        rec.assets.append(AssetIn(root_type, key, str(r["file_path"] or key)[:200], observed, {"scan_mode": mode, "file_path": r["file_path"], "file_hash": fh}, [("content_hash", fh)], "active", float(r["created_at"])))
        sid = str(r["scan_id"])
        if mode == "image":
            for f in (res.get("image_findings") or [])[:MAX_FINDINGS_PER_SCAN]:
                if isinstance(f, dict):
                    _package_finding(rec, root_type, key, sid, f, observed, "container")
        elif mode in ("dockerfile", "k8s_manifest", "compose"):
            lst = {"dockerfile": "dockerfile_findings", "k8s_manifest": "k8s_findings", "compose": "compose_findings"}[mode]
            for f in (res.get(lst) or [])[:MAX_FINDINGS_PER_SCAN]:
                if not isinstance(f, dict) or not f.get("rule_id"):
                    rec.warnings.append("misconfiguration finding without rule_id skipped")
                    continue
                where = f.get("line") or f.get("path") or f.get("service") or f.get("resource_name") or ""
                rule = str(f["rule_id"])
                fin = FindingIn(asset_ref(root_type, key), "misconfiguration", f"{rule}" + (f" ({where})" if where else ""), nz.normalize_severity(f.get("severity")), "high", "unverified",
                                nz.content_hash({"eng": "container", "root": key, "rule": rule, "where": str(where), "res": f.get("resource_name")})[:32], "container", observed,
                                str(f.get("description") or ""), [], {"scan": sid, "rule_id": rule, "mode": mode, "location": str(where)})
                if f.get("snippet"):
                    fin.evidence.append(EvidenceIn("config_snippet", {"rule_id": rule, "snippet": str(f["snippet"])[:400]}))
                rec.findings.append(fin)
        else:
            rec.warnings.append(f"scan_mode '{mode}' is not modelled by this adapter; nothing ingested from this scan")
        return rec


class CspmAdapter(_UploadScanAdapter):
    """cspm_scans (Terraform/CloudFormation/Helm misconfigurations): the uploaded bundle is a `repository`, each resource a
    `cloud_resource` (CONTAINS). Resource identity is bundle-hash scoped: a changed upload yields new resource assets (documented limit)."""
    adapter_id, source_engine, source_table = "cspm-scans", "cspm", "cspm_scans"
    description = "Cloud/IaC misconfigurations from CSPM scans: bundle -CONTAINS-> resource, findings on the resource."
    count_sql, produced_by, ui_path = "SELECT COUNT(*) AS c FROM cspm_scans WHERE status='completed' AND tenant_workspace_id=?", "CSPM: upload Terraform/CloudFormation/Helm files", "/cspm/upload"

    columns = "scan_id, scan_mode, file_path, file_hash, status, results, created_at, updated_at"

    def _finding(self, rec, repo_key, scan_id, f, observed):
        rule, rtype, rname = str(f.get("rule_id") or "").strip(), str(f.get("resource_type") or "").strip(), str(f.get("resource_name") or "").strip()
        if not (rule and rtype and rname):
            rec.warnings.append("CSPM finding without rule_id/resource_type/resource_name skipped")
            return
        key = f"{repo_key}:{rtype}/{rname}"
        rec.assets.append(AssetIn("cloud_resource", key, f"{rtype} {rname}"[:200], observed, {"resource_type": rtype, "resource_name": rname, "file": f.get("file")}, [("resource", key)], "active", None))
        rec.relationships.append(RelationshipIn("CONTAINS", asset_ref("repository", repo_key), asset_ref("cloud_resource", key), "observed", observed))
        fin = FindingIn(asset_ref("cloud_resource", key), str(f.get("category") or "misconfiguration"), f"{rule} on {rtype} {rname}"[:300], nz.normalize_severity(f.get("severity")), "high", "unverified",
                        nz.content_hash({"eng": "cspm", "res": key, "rule": rule, "path": f.get("path")})[:32], "cspm", observed, str(f.get("description") or ""), [],
                        {"scan": scan_id, "rule_id": rule, "path": f.get("path"), "file": f.get("file")})
        if f.get("snippet"):
            fin.evidence.append(EvidenceIn("config_snippet", {"rule_id": rule, "snippet": str(f["snippet"])[:400]}))
        rec.findings.append(fin)


class MobileAdapter(_UploadScanAdapter):
    """mobile_scans: the app is a `mobile_application` keyed `platform:package_identifier:version` (from the engine's own result),
    findings on it. A scan result without a package identifier is rejected rather than keyed by file name.
    Only scans that belong to the target workspace (`tenant_workspace_id`) and whose uploader is still a member of it are read.
    Scans with no workspace or no owner are visible to administrators only in the mobile module and are not ingested."""
    adapter_id, source_engine, source_table = "mobile-scans", "mobile", "mobile_scans"
    workspace_scoped = False
    description = "Static mobile-app findings (APK/IPA) on a mobile_application asset. Only scans made in this workspace by its members."
    produced_by, ui_path = "Mobile: upload an APK or IPA", "/mobile/upload"
    _OWNED = ("status='completed' AND tenant_workspace_id=? AND owner_id IN "
              "(SELECT m.user_id FROM workspace_members m WHERE m.workspace_id=mobile_scans.tenant_workspace_id)")
    count_sql = f"SELECT COUNT(*) AS c FROM mobile_scans WHERE {_OWNED}"

    async def available_count(self, db: Any, ws: str) -> Optional[int]:
        return await Adapter.available_count(self, db, ws)

    async def read(self, db, ws, options):
        _require_assignment(self, options)
        since, limit = float(options.get("since") or 0), int(options.get("limit") or 10000)
        for r in await _rows(db, self.source_table, f"SELECT scan_id, platform, file_path, file_hash, status, results, created_at, updated_at FROM mobile_scans WHERE {self._OWNED} AND updated_at>? ORDER BY updated_at LIMIT ?", (ws, since, limit)):
            try:
                yield self._mobile_record(r)
            except (ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
                yield RecordError(str(r["scan_id"]), f"{type(exc).__name__}: {exc}")

    def _mobile_record(self, r: Dict[str, Any]) -> Record:
        res = _parse(r["results"])
        if not isinstance(res, dict):
            raise ValueError("scan results are not a JSON object")
        pkg = str(res.get("package_identifier") or "").strip()
        if not pkg:
            raise ValueError("result has no package_identifier; the app cannot be identified")
        plat, ver = str(res.get("platform") or r["platform"] or "unknown").lower(), str(res.get("version") or "unknown")
        key = f"{plat}:{pkg.lower()}:{ver}"
        observed = float(r["updated_at"])
        src = SourceRef("mobile", "mobile_scans", str(r["scan_id"]), nz.content_hash({"id": r["scan_id"], "updated": r["updated_at"], "results": res}))
        rec = Record(src, observed)
        rec.assets.append(AssetIn("mobile_application", key, f"{pkg} {ver}"[:200], observed, {"platform": plat, "package": pkg, "version": ver, "file_hash": r["file_hash"], "permissions": (res.get("permissions") or [])[:200] if isinstance(res.get("permissions"), list) else None},
                                  [("package", f"{plat}:{pkg.lower()}")], "active", float(r["created_at"])))
        for f in (res.get("findings") or [])[:MAX_FINDINGS_PER_SCAN]:
            if not isinstance(f, dict) or not f.get("rule_id"):
                rec.warnings.append("mobile finding without rule_id skipped")
                continue
            rule, loc = str(f["rule_id"]), str(f.get("location") or "")
            fin = FindingIn(asset_ref("mobile_application", key), str(f.get("category") or "mobile_weakness"), f"{rule}" + (f" ({loc})" if loc else ""), nz.normalize_severity(f.get("severity")), "medium", "unverified",
                            nz.content_hash({"eng": "mobile", "app": key, "rule": rule, "loc": loc})[:32], "mobile", observed, str(f.get("description") or ""), [], {"scan": str(r["scan_id"]), "rule_id": rule, "location": loc})
            if f.get("evidence"):
                fin.evidence.append(EvidenceIn("scanner_result", f["evidence"]))
            rec.findings.append(fin)
        return rec


class SastAdapter(_UploadScanAdapter):
    adapter_id, source_engine, source_table = "sast-scans", "sast", "sast_scans"
    description = "Static-analysis findings: repository -CONTAINS-> source file, findings on the file. Engine-suppressed (keyword-only) matches are not ingested."
    count_sql, produced_by, ui_path = "SELECT COUNT(*) AS c FROM sast_scans WHERE status='completed' AND tenant_workspace_id=?", "SAST: upload source code", "/sast/upload"

    def _finding(self, rec, repo_key, scan_id, f, observed):
        path, rule = str(f.get("file") or "").strip(), str(f.get("rule_id") or "").strip()
        if not (path and rule):
            rec.warnings.append("SAST finding without file/rule_id skipped")
            return
        tier = f.get("confidence_tier")
        if tier == "suppressed":
            rec.warnings.append("engine-suppressed finding not ingested")
            return
        key = f"{repo_key}:{path}"
        rec.assets.append(AssetIn("source_file", key, path[:200], observed, {"repository": repo_key, "language": f.get("language")}, [("path", key)], "active", None))
        rec.relationships.append(RelationshipIn("CONTAINS", asset_ref("repository", repo_key), asset_ref("source_file", key), "observed", observed))
        line = int(f.get("line") or 0)
        cwe = str(f.get("cwe") or "")
        cwes = [c for c in nz.extract_refs({"cwe": cwe})[1]] if cwe else []
        conf = "high" if tier == "confirmed" else ("medium" if tier == "needs_review" else str(f.get("confidence") or "").lower())
        fin = FindingIn(asset_ref("source_file", key), str(f.get("category") or "code_weakness"), f"{rule} in {path}:{line}"[:300], nz.normalize_severity(f.get("severity")), conf if conf in _CONF else "unspecified",
                        "unverified", nz.content_hash({"eng": "sast", "file": key, "rule": rule, "line": line})[:32], str(f.get("engine") or "sast"), observed, str(f.get("description") or ""),
                        [("CWE", c) for c in cwes], {"scan": scan_id, "rule_id": rule, "line": line, "tier": tier, "language": f.get("language")})
        if f.get("snippet"):
            fin.evidence.append(EvidenceIn("code_snippet", {"file": path, "line": line, "snippet": str(f["snippet"])[:400]}))
        rec.findings.append(fin)


class SecretsAdapter(_UploadScanAdapter):
    adapter_id, source_engine, source_table = "secrets-scans", "secrets", "secrets_scans"
    description = "Hard-coded secret detections. Only the engine's REDACTED snippet is read; secret values are never copied into the core."
    count_sql, produced_by, ui_path = "SELECT COUNT(*) AS c FROM secrets_scans WHERE status='completed' AND tenant_workspace_id=?", "Secrets: upload source code to scan for secrets", "/secrets/upload"

    def _finding(self, rec, repo_key, scan_id, f, observed):
        path, rule = str(f.get("file") or "").strip(), str(f.get("rule_id") or "").strip()
        if not (path and rule):
            rec.warnings.append("secret finding without file/rule_id skipped")
            return
        key = f"{repo_key}:{path}"
        rec.assets.append(AssetIn("source_file", key, path[:200], observed, {"repository": repo_key}, [("path", key)], "active", None))
        rec.relationships.append(RelationshipIn("CONTAINS", asset_ref("repository", repo_key), asset_ref("source_file", key), "observed", observed))
        line = int(f.get("line") or 0)
        conf = str(f.get("confidence") or "").lower()
        fin = FindingIn(asset_ref("source_file", key), "exposed_secret", f"{rule} in {path}:{line}"[:300], nz.normalize_severity(f.get("severity")), conf if conf in _CONF else "unspecified",
                        "unverified", nz.content_hash({"eng": "secrets", "file": key, "rule": rule, "line": line})[:32], "secrets", observed, str(f.get("description") or ""),
                        [], {"scan": scan_id, "rule_id": rule, "line": line, "category": f.get("category")})
        if f.get("redacted_snippet"):
            fin.evidence.append(EvidenceIn("redacted_snippet", {"file": path, "line": line, "snippet": str(f["redacted_snippet"])[:200]}))
        rec.findings.append(fin)


class IdentityAdapter(Adapter):
    """Platform users that are members of THIS workspace (workspace_members is the tenancy link, so the adapter is workspace-scoped).
    Reads only non-sensitive columns: password_hash and the free-form metadata column are never selected."""
    adapter_id, source_engine, source_table = "platform-identities", "platform", "workspace_members"
    workspace_scoped = True
    description = "Workspace members as `identity` assets (platform role, workspace role, active flag). No credentials are read; no relationships are inferred."
    count_ws, produced_by, ui_path = True, "Workspaces: members of this workspace (already present)", "/workspaces"
    count_sql = "SELECT COUNT(*) AS c FROM workspace_members m JOIN users u ON u.user_id=m.user_id WHERE m.workspace_id=?"     # same join as read()

    async def read(self, db, ws, options):
        since, limit = float(options.get("since") or 0), int(options.get("limit") or 100000)
        rows = await _rows(db, self.source_table,
                           "SELECT u.user_id, u.username, u.role AS platform_role, u.active, u.created_at, u.updated_at, m.role AS workspace_role, m.joined_at "
                           "FROM workspace_members m JOIN users u ON u.user_id=m.user_id WHERE m.workspace_id=? AND MAX(COALESCE(u.updated_at,0), m.joined_at)>? "
                           "ORDER BY m.joined_at LIMIT ?" if _is_sqlite(db) else
                           "SELECT u.user_id, u.username, u.role AS platform_role, u.active, u.created_at, u.updated_at, m.role AS workspace_role, m.joined_at "
                           "FROM workspace_members m JOIN users u ON u.user_id=m.user_id WHERE m.workspace_id=? AND GREATEST(COALESCE(u.updated_at,0), m.joined_at)>? "
                           "ORDER BY m.joined_at LIMIT ?", (ws, since, limit))
        for r in rows:
            try:
                yield self._record(r)
            except (ValueError, KeyError, TypeError) as exc:
                yield RecordError(str(r.get("user_id")), f"{type(exc).__name__}: {exc}")

    def _record(self, r: Dict[str, Any]) -> Record:
        uid, name = str(r["user_id"] or "").strip(), str(r["username"] or "").strip()
        if not uid or not name:
            raise ValueError("user has no user_id/username")
        observed = max(float(r.get("updated_at") or 0), float(r["joined_at"]))
        src = SourceRef("platform", "workspace_members", uid, nz.content_hash({k: r[k] for k in sorted(r)}))
        rec = Record(src, observed)
        rec.assets.append(AssetIn("identity", f"user:{uid}", name, observed, {"platform_role": r["platform_role"], "workspace_role": r["workspace_role"], "active": bool(r["active"])},
                                  [("user_id", uid), ("username", name.lower())], "active" if r["active"] else "inactive", float(r["created_at"]) if r.get("created_at") else None))
        return rec


_PA_STATUS = {"open": "new", "false_positive": "false_positive", "accepted_risk": "accepted_risk", "resolved": "closed"}
_PA_CONFIDENCE = {"VERIFIED_MANUAL": "high", "VERIFIED_STATIC": "high", "INFERRED": "medium", "STALE_REVIEW": "low"}


class PlatformAuditAdapter(Adapter):
    """Platform Intelligence audits (pa_runs / pa_findings): the audited project is a `repository` asset (keyed by its audit scope, so
    re-auditing the same target updates the same asset), each file a finding points at is a `source_file` it CONTAINS, and every audit
    finding / technical-debt item becomes a finding on that file (or on the repository when it has no file). Only completed runs are
    read. Triage decisions made in Platform Intelligence carry over as the initial status. Nothing is executed or re-scanned."""
    adapter_id, source_engine, source_table = "platform-audit", "platform_audit", "pa_runs"
    description = ("Findings and technical debt from Platform Intelligence audits (this platform, git repositories, uploaded projects): "
                   "audited project -CONTAINS-> source file, findings on the file.")
    count_sql = "SELECT COUNT(*) AS c FROM pa_runs WHERE status IN ('completed','partially_completed')"
    produced_by, ui_path = "Platform Intelligence: run an audit (this platform, a git repository or a ZIP of your project)", "/platform-audit#runs"
    # The target workspace's runs and the unassigned runs of its own members. Other runs without a workspace are
    # assigned first (POST /api/v1/tenant-assignments).
    _OWNED = ("(workspace_id=? OR (workspace_id IS NULL AND created_by IN "
              "(SELECT user_id FROM workspace_members WHERE workspace_id=?)))")

    async def available_count(self, db: Any, ws: str) -> Optional[int]:
        try:
            row = await db.fetchone(f"{self.count_sql} AND {self._OWNED}", (ws, ws))
        except Exception:  # noqa: BLE001 - the source has never been used
            return None
        return int(row["c"]) if row else 0

    async def read(self, db, ws, options):
        _require_assignment(self, options)
        since, limit = float(options.get("since") or 0), int(options.get("limit") or 1000)
        runs = await _rows(db, self.source_table,
                           "SELECT run_id, scope_root, scope_key, target_type, completed_at FROM pa_runs WHERE status IN ('completed','partially_completed') "
                           f"AND completed_at>? AND {self._OWNED} ORDER BY completed_at LIMIT ?", (since, ws, ws, limit))
        for r in runs:
            try:
                yield await self._record(db, r)
            except (ValueError, KeyError, TypeError) as exc:
                yield RecordError(str(r["run_id"]), f"{type(exc).__name__}: {exc}")

    async def _record(self, db: Any, r: Dict[str, Any]) -> Record:
        scope_key, observed = str(r["scope_key"] or "self"), float(r["completed_at"])
        rows = await _rows(db, "pa_findings",
                           "SELECT fingerprint, kind, title, severity, component, source_path, line, description, impact, remediation, verification_status, status "
                           "FROM pa_findings WHERE run_id=? ORDER BY severity_rank, fingerprint LIMIT ?", (r["run_id"], MAX_FINDINGS_PER_SCAN))
        ev_rows = await _rows(db, "pa_evidence", "SELECT owner_key, path, line_start, line_end, sha256 FROM pa_evidence WHERE run_id=? AND owner_kind IN ('finding','technical_debt')", (r["run_id"],))
        evidence: Dict[str, List[Dict[str, Any]]] = {}
        for e in ev_rows:
            evidence.setdefault(e["owner_key"], []).append({"path": e["path"], "line_start": e["line_start"], "line_end": e["line_end"], "sha256": e["sha256"]})
        repo_key = f"audit:{scope_key}"
        src = SourceRef("platform_audit", "pa_runs", str(r["run_id"]),
                        nz.content_hash({"run": r["run_id"], "completed": r["completed_at"], "findings": [(x["fingerprint"], x["status"]) for x in rows]}))
        rec = Record(src, observed)
        rec.assets.append(AssetIn("repository", repo_key, str(r["scope_root"] or scope_key)[:200], observed,
                                  {"audit_target_type": r["target_type"], "audit_scope": scope_key}, [("audit_scope", scope_key)], "active", None))
        files: set = set()
        for f in rows:
            path = str(f["source_path"] or "").strip()
            if path:
                key = f"{repo_key}:{path}"
                if key not in files:
                    files.add(key)
                    rec.assets.append(AssetIn("source_file", key, path[:200], observed, {"repository": repo_key}, [("path", key)], "active", None))
                    rec.relationships.append(RelationshipIn("CONTAINS", asset_ref("repository", repo_key), asset_ref("source_file", key), "observed", observed))
                target = asset_ref("source_file", key)
            else:
                target = asset_ref("repository", repo_key)
            text = "\n\n".join(p for p in (f["description"], f"Impact: {f['impact']}" if f["impact"] else "", f"Fix: {f['remediation']}" if f["remediation"] else "") if p)
            fin = FindingIn(target, "technical_debt" if f["kind"] == "technical_debt" else "platform_audit", str(f["title"])[:300], nz.normalize_severity(f["severity"]),
                            _PA_CONFIDENCE.get(str(f["verification_status"]), "unspecified"), "confirmed" if f["verification_status"] == "VERIFIED_MANUAL" else "unverified",
                            nz.content_hash({"eng": "platform_audit", "scope": scope_key, "fp": f["fingerprint"]})[:32], "platform_audit", observed, text, [],
                            {"audit_run": str(r["run_id"]), "component": f["component"], "line": f["line"], "audit_verification": f["verification_status"], "audit_status": f["status"]},
                            initial_status=_PA_STATUS.get(str(f["status"]), "new"))
            for e in evidence.get(f["fingerprint"], [])[:3]:
                fin.evidence.append(EvidenceIn("code_location", e))
            rec.findings.append(fin)
        return rec


class BinaryAnalysisAdapter(Adapter):
    """binary_analyses: a completed binary/firmware/APK analysis becomes ONE ``binary_artifact`` asset,
    keyed by its content hash (``sha256:<file_hash>``), with its confirmed/needs-review findings on it.

    This is what lets a binary be selected as a target/foothold asset in Attack Path Reasoning
    and Blast-Radius correlation (the same asset ids those features accept). The binary itself is
    the analysed artifact, so one analysis row = one atomic record. Only completed analyses are
    read. The table carries no workspace, so (like the ASM/network sources) it is unscoped and the
    rows are ingested into the target workspace only on an explicit, audited ``assign_unscoped``.
    """
    adapter_id, source_engine, source_table = "binary-analyses", "binary_analysis", "binary_analyses"
    workspace_scoped = False
    description = "Analysed binaries/firmware/APKs as `binary_artifact` assets (keyed by content hash) with their findings. Selectable as a reasoning/blast-radius foothold."
    produced_by, ui_path = "Binary analysis: upload and analyse a binary", "/binary-analysis"
    count_sql = "SELECT COUNT(*) AS c FROM binary_analyses WHERE status='completed'"
    count_ws = False

    async def read(self, db, ws, options):
        _require_assignment(self, options)
        since, limit = float(options.get("since") or 0), int(options.get("limit") or 10000)
        rows = await _rows(db, self.source_table,
                           "SELECT analysis_id, file_path, file_hash, results, created_at, updated_at FROM binary_analyses "
                           "WHERE status='completed' AND updated_at>? ORDER BY updated_at LIMIT ?", (since, limit))
        for r in rows:
            try:
                yield self._binary_record(r)
            except (ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
                yield RecordError(str(r.get("analysis_id")), f"{type(exc).__name__}: {exc}")

    def _binary_record(self, r: Dict[str, Any]) -> Record:
        res = _parse(r["results"])
        if not isinstance(res, dict):
            raise ValueError("analysis results are not a JSON object")
        fh = str(r["file_hash"] or "").strip().lower()
        if not fh:
            raise ValueError("analysis has no file_hash, so the binary cannot be identified")
        analysis_id = str(r["analysis_id"])
        observed = float(r["updated_at"])
        key = f"sha256:{fh}"
        name = str(r.get("file_path") or key).replace("\\", "/").rsplit("/", 1)[-1][:200] or key
        bi = res.get("binary_info") if isinstance(res.get("binary_info"), dict) else {}
        attrs = {
            "analysis_id": analysis_id,
            "format": res.get("format") or bi.get("format"),
            "architecture": bi.get("architecture"),
            "file_size": bi.get("file_size"),
            "file_path": r.get("file_path"),
        }
        src = SourceRef("binary_analysis", "binary_analyses", analysis_id,
                        nz.content_hash({"id": analysis_id, "hash": fh, "updated": r["updated_at"]}))
        rec = Record(src, observed)
        rec.assets.append(AssetIn("binary_artifact", key, name, observed, {k: v for k, v in attrs.items() if v is not None},
                                  [("sha256", fh), ("analysis_id", analysis_id)], "active", float(r["created_at"])))

        for f in self._iter_vulns(res)[:MAX_FINDINGS_PER_SCAN]:
            if not isinstance(f, dict):
                continue
            tier = str(f.get("confidence_tier") or "").strip().lower()
            if tier == "suppressed":                      # indicator-only noise is never ingested as a finding
                continue
            vtype = str(f.get("type") or f.get("exploit_type") or "").strip()
            if not vtype:
                continue
            addr = f.get("address")
            addr_hex = hex(addr) if isinstance(addr, int) else (str(addr) if addr else "")
            title = vtype + (f" @ {addr_hex}" if addr_hex else "")
            verification = "confirmed" if tier == "confirmed" else "unverified"
            confidence = "high" if tier == "confirmed" else "low" if tier == "needs_review" else "medium"
            cves, cwes, _invalid = nz.extract_refs(f)
            fp = nz.content_hash({"eng": "binary", "asset": key, "type": vtype.lower(), "addr": addr_hex})[:32]
            fin = FindingIn(asset_ref("binary_artifact", key), "binary_weakness", title[:200], nz.normalize_severity(f.get("severity")),
                            confidence, verification, fp, "binary_analysis", observed, str(f.get("description") or ""),
                            [("CVE", c) for c in cves] + [("CWE", w) for w in cwes],
                            {"analysis_id": analysis_id, "type": vtype, "address_hex": addr_hex, "confidence_tier": tier or None})
            ev = f.get("evidence")
            if ev:
                fin.evidence.append(EvidenceIn("scanner_result", ev))
            rec.findings.append(fin)
        return rec

    @staticmethod
    def _iter_vulns(res: Dict[str, Any]) -> List[Any]:
        """Binary findings are stored under a few shapes across analysis versions; read them tolerantly."""
        for path in (res.get("vulnerabilities"),
                     (res.get("static") or {}).get("vulnerabilities") if isinstance(res.get("static"), dict) else None,
                     res.get("findings")):
            if isinstance(path, list) and path:
                return path
        return []


def _is_sqlite(db: Any) -> bool:
    return "sqlite" in type(db).__module__.lower() or type(db).__name__ == "Database"


ADAPTERS: Dict[str, Adapter] = {a.adapter_id: a for a in (AsmAdapter(), NetworkDiscoveryAdapter(), DastFindingsAdapter(), ScaAdapter(), SastAdapter(), SecretsAdapter(), ContainerAdapter(), CspmAdapter(), MobileAdapter(), BinaryAnalysisAdapter(), IdentityAdapter(), PlatformAuditAdapter())}
