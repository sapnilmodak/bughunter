"""Intelligence Core ingestion adapter for imported third-party reports.

One record per import. A finding's fingerprint is built from the tool, the affected asset, the rule and the location,
so importing a newer report of the same project updates findings instead of duplicating them.
"""
from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional

from siorf.intelligence import normalize as nz
from siorf.intelligence.adapters import ADAPTERS, Adapter, _rows
from siorf.intelligence.records import (AssetIn, EvidenceIn, FindingIn, Record, RecordError, Ref, RelationshipIn,
                                        SourceRef, asset_ref)

ADAPTER_ID = "external-imports"
ENGINE = "external_import"
_PACKAGE_KEY = re.compile(r"^[a-z0-9_.+-]+:.+@.+$")


class ExternalImportAdapter(Adapter):
    adapter_id, source_engine, source_table = ADAPTER_ID, ENGINE, "fi_imports"
    workspace_scoped = True
    count_ws = True
    description = "Findings from imported third-party reports (SARIF, Nessus, Burp, ZAP, Nuclei, Trivy, Semgrep, Gitleaks, CSV)."
    count_sql = "SELECT COUNT(*) AS c FROM fi_imports WHERE workspace_id=? AND status IN ('completed','partial')"
    produced_by, ui_path = "Finding imports: upload a report from another tool", "/finding-imports"

    async def read(self, db, ws, options):
        since, limit = float(options.get("since") or 0), int(options.get("limit") or 1000)
        only = options.get("import_id")
        sql = ("SELECT * FROM fi_imports WHERE workspace_id=? AND status IN ('completed','partial') AND updated_at>?"
               + (" AND import_id=?" if only else "") + " ORDER BY updated_at LIMIT ?")
        params = (ws, since, only, limit) if only else (ws, since, limit)
        for imp in await _rows(db, self.source_table, sql, params):
            findings = await _rows(db, "fi_findings",
                                   "SELECT * FROM fi_findings WHERE workspace_id=? AND import_id=? ORDER BY position",
                                   (ws, imp["import_id"]))
            try:
                yield self.record(imp, findings)
            except (ValueError, KeyError, TypeError) as exc:
                yield RecordError(str(imp["import_id"]), f"{type(exc).__name__}: {exc}")

    def record(self, imp: Dict[str, Any], findings: List[Dict[str, Any]]) -> Record:
        observed = float(imp["created_at"])
        import_id, tool, project = str(imp["import_id"]), str(imp["tool"]), str(imp["project"])
        rec = Record(SourceRef(ENGINE, self.source_table, import_id,
                               nz.content_hash({"id": import_id, "sha256": imp["content_sha256"]})), observed)
        unmapped = 0
        for f in findings:
            ref = _asset(rec, str(f["target_kind"]), str(f["target"]).strip(), project, observed)
            if ref is None:
                unmapped += 1
                continue
            rule = str(f["rule_id"] or "") or str(f["title"]).strip().lower()
            cves, cwes = json.loads(f["cves"]), json.loads(f["cwes"])
            fingerprint = nz.content_hash({"eng": ENGINE, "tool": tool.lower(), "asset": [ref.type, ref.key],
                                           "rule": rule, "location": str(f["location"])})[:32]
            text = "\n\n".join(p for p in (f["description"], f"Fix: {f['remediation']}" if f["remediation"] else "") if p)
            score = f["cvss_score"]
            scores = []
            if score is not None:
                vector = f["cvss_vector"] or None
                kind = "cvss3" if str(vector or "").startswith("CVSS:3") else "cvss"
                scores.append((kind, float(score), vector, tool))
            finding = FindingIn(ref, "imported_finding", str(f["title"])[:300], nz.normalize_severity(f["severity"]),
                                "unspecified", "unverified", fingerprint, ENGINE, observed, text,
                                [("CVE", c) for c in cves] + [("CWE", w) for w in cwes],
                                {"import_id": import_id, "tool": tool, "rule_id": f["rule_id"], "location": f["location"],
                                 "project": project},
                                scores=scores)
            if f["evidence"]:
                finding.evidence.append(EvidenceIn("scanner_result", {"tool": tool, "excerpt": f["evidence"]}))
            rec.findings.append(finding)
        if unmapped:
            rec.warnings.append(f"{unmapped} findings have no usable target and were not ingested")
        if findings and not rec.findings:
            raise ValueError("no finding in this import has a usable target")
        return rec


def _asset(rec: Record, kind: str, target: str, project: str, observed: float) -> Optional[Ref]:
    """Add the affected asset (and its parent) to the record; None when the target cannot identify one."""
    if not target:
        return None

    def add(asset_type: str, key: str, name: str, id_type: str, attributes: Optional[Dict[str, Any]] = None) -> Ref:
        rec.assets.append(AssetIn(asset_type, key, name[:200], observed, attributes or {}, [(id_type, key)], "unknown", None))
        return asset_ref(asset_type, key)

    def host(value: str) -> Optional[Ref]:
        ip = nz.normalize_ip(value)
        if ip:
            return add("ip_address", ip, ip, "ip")
        name = nz.normalize_hostname(value)
        return add("hostname", name, name, "hostname") if name else None

    if kind == "url":
        parsed = nz.normalize_url(target)
        if not parsed:
            return host(target)
        url, origin = parsed
        ref = add("url", url, url, "url")
        parent = add("web_application", origin, origin, "origin")
        rec.relationships.append(RelationshipIn("BELONGS_TO", ref, parent, "observed", observed))
        return ref
    if kind == "host":
        return host(target)
    if kind == "service":
        address, _, protocol = target.partition("/")
        name, port = nz.split_host_port(address)
        if port is None or not name:
            return host(name or address)
        parent = host(name)
        if parent is None:
            return None
        protocol = protocol.lower() or "tcp"
        key = f"{parent.key}:{port}/{protocol}"
        ref = add("network_service", key, key, "service", {"port": port, "protocol": protocol})
        rec.relationships.append(RelationshipIn("HOSTS", parent, ref, "observed", observed))
        return ref
    if kind == "file":
        key = f"import:{project}:{target.replace(chr(92), '/')}"
        return add("source_file", key, target, "path", {"project": project})
    if kind == "package":
        lowered = target.lower()
        key = lowered if _PACKAGE_KEY.match(lowered) else f"import:{project}:{lowered}"
        return add("software_package", key, target, "purl", {"project": project})
    if kind == "image":
        return add("container_image", f"image:{target}", target, "image_reference")
    return None


ADAPTERS.setdefault(ADAPTER_ID, ExternalImportAdapter())
