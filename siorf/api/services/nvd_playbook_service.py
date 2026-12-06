"""NVD/CVE + ExploitDB playbook service.

The service is airgap-friendly: scan-time logic reads local DB/cache only.
Operators may explicitly import NVD JSON or explicitly sync selected CVEs from
the NVD API. Generated playbooks are evidence-grounded blueprints and safe
verification payload classes; they are not weaponized exploit scripts.
"""

from __future__ import annotations

import json
import os
import re
import time
import uuid
from typing import Any, Dict, Iterable, List, Optional

import aiohttp

from siorf.storage.exploitdb_repository import ExploitDBRepository


_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
NVD_CVE_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"


class NVDPlaybookService:
    def __init__(self, db):
        self.db = db
        self.exploitdb = ExploitDBRepository(db)

    async def ensure_tables(self) -> None:
        await self.db.execute(
            """
            CREATE TABLE IF NOT EXISTS nvd_cve_cache (
                cve_id TEXT PRIMARY KEY,
                source TEXT NOT NULL,
                raw_json TEXT NOT NULL,
                summary_json TEXT NOT NULL,
                synced_at REAL NOT NULL
            )
            """,
            (),
        )
        await self.db.execute(
            """
            CREATE TABLE IF NOT EXISTS exploit_playbooks (
                playbook_id TEXT PRIMARY KEY,
                finding_hash TEXT NOT NULL,
                cve_ids TEXT NOT NULL,
                edb_ids TEXT NOT NULL,
                playbook_json TEXT NOT NULL,
                created_at REAL NOT NULL
            )
            """,
            (),
        )

    async def import_nvd_json(self, payload: Dict[str, Any], source: str = "manual-import") -> Dict[str, Any]:
        await self.ensure_tables()
        records = payload.get("vulnerabilities") if isinstance(payload.get("vulnerabilities"), list) else []
        if not records and isinstance(payload.get("cve"), dict):
            records = [payload]
        imported = 0
        for item in records:
            cve = item.get("cve") if isinstance(item, dict) else None
            if not isinstance(cve, dict) or not cve.get("id"):
                continue
            await self._upsert_cve(cve["id"], item, source)
            imported += 1
        return {"imported": imported, "source": source}

    async def sync_cves_from_nvd(self, cve_ids: List[str]) -> Dict[str, Any]:
        await self.ensure_tables()
        if os.getenv("NVD_SYNC_ENABLED", "false").lower() not in {"1", "true", "yes"}:
            raise RuntimeError("NVD sync is disabled (set NVD_SYNC_ENABLED=true to enable explicit NVD API sync)")
        clean = sorted({cve.upper() for cve in cve_ids if _CVE_RE.fullmatch(cve or "")})
        synced = 0
        errors: List[str] = []
        for chunk_start in range(0, len(clean), 100):
            chunk = clean[chunk_start:chunk_start + 100]
            try:
                data = await self._fetch_nvd(chunk)
                result = await self.import_nvd_json(data, source="nvd-api")
                synced += result["imported"]
            except Exception as exc:  # noqa: BLE001
                errors.append(str(exc))
        return {"requested": len(clean), "synced": synced, "errors": errors}

    async def build_playbook_for_finding(
        self,
        finding: Dict[str, Any],
        binary_context: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        await self.ensure_tables()
        cve_ids = self._collect_cves(finding)
        exploit_candidates = await self._exploit_candidates(finding, cve_ids)
        nvd_records = await self._load_nvd(cve_ids)
        binary_context = binary_context or self._binary_context_from_finding(finding)
        playbook = self._build_playbook(finding, cve_ids, exploit_candidates, nvd_records, binary_context)
        playbook_id = uuid.uuid4().hex
        finding_hash = self._finding_hash(finding)
        await self.db.execute(
            """
            INSERT INTO exploit_playbooks (
                playbook_id, finding_hash, cve_ids, edb_ids, playbook_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                playbook_id,
                finding_hash,
                json.dumps(cve_ids),
                json.dumps([item.get("edb_id") for item in exploit_candidates if item.get("edb_id")]),
                json.dumps(playbook, sort_keys=True, default=str),
                time.time(),
            ),
        )
        return {"playbook_id": playbook_id, **playbook}

    async def build_playbooks_for_findings(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        playbooks = []
        for finding in findings:
            if isinstance(finding, dict):
                playbooks.append(await self.build_playbook_for_finding(finding))
        return {"playbooks": playbooks, "count": len(playbooks)}

    async def _fetch_nvd(self, cve_ids: List[str]) -> Dict[str, Any]:
        headers = {}
        api_key = os.getenv("NVD_API_KEY", "").strip()
        if api_key:
            headers["apiKey"] = api_key
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=30), headers=headers) as session:
            async with session.get(NVD_CVE_API, params={"cveIds": ",".join(cve_ids), "noRejected": ""}) as response:
                response.raise_for_status()
                return await response.json(content_type=None)

    async def _upsert_cve(self, cve_id: str, raw_item: Dict[str, Any], source: str) -> None:
        summary = self._summarize_nvd(raw_item)
        await self.db.execute(
            """
            INSERT INTO nvd_cve_cache (cve_id, source, raw_json, summary_json, synced_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(cve_id) DO UPDATE SET
                source=excluded.source,
                raw_json=excluded.raw_json,
                summary_json=excluded.summary_json,
                synced_at=excluded.synced_at
            """,
            (cve_id.upper(), source, json.dumps(raw_item, default=str), json.dumps(summary, default=str), time.time()),
        )

    def _summarize_nvd(self, raw_item: Dict[str, Any]) -> Dict[str, Any]:
        cve = raw_item.get("cve", {})
        descriptions = cve.get("descriptions") or []
        description = next((d.get("value") for d in descriptions if d.get("lang") == "en"), "")
        metrics = cve.get("metrics") or {}
        cvss = self._best_cvss(metrics)
        weaknesses = []
        for weakness in cve.get("weaknesses") or []:
            for desc in weakness.get("description") or []:
                if desc.get("value"):
                    weaknesses.append(desc["value"])
        refs_raw = cve.get("references") or []
        if isinstance(refs_raw, dict):
            refs_raw = refs_raw.get("referenceData") or []
        refs = [
            {"url": ref.get("url"), "tags": ref.get("tags") or []}
            for ref in refs_raw
            if isinstance(ref, dict)
        ]
        affected = self._affected_products(cve)
        return {
            "cve_id": cve.get("id"),
            "description": description,
            "vuln_status": cve.get("vulnStatus"),
            "published": cve.get("published"),
            "last_modified": cve.get("lastModified"),
            "cvss": cvss,
            "cwe": sorted(set(weaknesses)),
            "references": refs[:50],
            "affected": affected[:100],
        }

    def _best_cvss(self, metrics: Dict[str, Any]) -> Dict[str, Any]:
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            values = metrics.get(key)
            if isinstance(values, list) and values:
                data = values[0].get("cvssData") or {}
                return {
                    "version": data.get("version"),
                    "base_score": data.get("baseScore"),
                    "base_severity": data.get("baseSeverity") or values[0].get("baseSeverity"),
                    "vector": data.get("vectorString"),
                }
        return {}

    def _affected_products(self, cve: Dict[str, Any]) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for config in cve.get("configurations") or []:
            for node in config.get("nodes") or []:
                for match in node.get("cpeMatch") or []:
                    if match.get("vulnerable"):
                        out.append({
                            "criteria": match.get("criteria"),
                            "version_start": match.get("versionStartIncluding") or match.get("versionStartExcluding"),
                            "version_end": match.get("versionEndIncluding") or match.get("versionEndExcluding"),
                        })
        for affected in cve.get("affected") or []:
            for data in affected.get("affectedData") or []:
                out.append({"vendor": data.get("vendor"), "product": data.get("product"), "versions": data.get("versions")})
        return out

    async def _load_nvd(self, cve_ids: List[str]) -> List[Dict[str, Any]]:
        records = []
        for cve in cve_ids:
            row = await self.db.fetchone("SELECT summary_json FROM nvd_cve_cache WHERE cve_id = ?", (cve,))
            if row:
                records.append(json.loads(row["summary_json"]))
        return records

    async def _exploit_candidates(self, finding: Dict[str, Any], cve_ids: List[str]) -> List[Dict[str, Any]]:
        candidates = []
        seen = set()
        for cve in cve_ids:
            for entry in await self.exploitdb.search_by_cve(cve):
                if entry["edb_id"] not in seen:
                    candidates.append(entry)
                    seen.add(entry["edb_id"])
        existing = finding.get("exploitdb_matches") or []
        for entry in existing:
            if isinstance(entry, dict) and entry.get("edb_id") and entry["edb_id"] not in seen:
                candidates.append(entry)
                seen.add(entry["edb_id"])
        return candidates[:25]

    def _build_playbook(
        self,
        finding: Dict[str, Any],
        cve_ids: List[str],
        exploit_candidates: List[Dict[str, Any]],
        nvd_records: List[Dict[str, Any]],
        binary_context: Dict[str, Any],
    ) -> Dict[str, Any]:
        family = str(finding.get("vulnerability") or finding.get("vuln_type") or "unknown").lower()
        selected = self._select_candidate(exploit_candidates, cve_ids, family)
        payload_classes = self._payload_classes(family, nvd_records, binary_context)
        safe_payloads = self._safe_payloads(payload_classes)
        return {
            "mode": "airgapped-playbook",
            "auto_execute_public_exploit": False,
            "requires_authorized_target": True,
            "finding": {
                "vulnerability": finding.get("vulnerability"),
                "endpoint": finding.get("endpoint"),
                "severity": finding.get("severity"),
            },
            "cve_ids": cve_ids,
            "nvd": nvd_records,
            "selected_exploitdb_candidate": selected,
            "binary_analysis_context": binary_context,
            "payload_classes": payload_classes,
            "safe_payloads": safe_payloads,
            "exploit_blueprint": self._blueprint(family, selected, nvd_records, binary_context),
            "test_plan": self._test_plan(family, safe_payloads, binary_context),
            "gates": [
                "Authorized target required before live testing.",
                "Public ExploitDB script execution requires preview + confirm_token.",
                "Only non-destructive marker payloads are auto-tested.",
                "Binary-derived exploit drafts stay review-gated and are not auto-weaponized.",
            ],
        }

    def _select_candidate(self, candidates: List[Dict[str, Any]], cve_ids: List[str], family: str) -> Optional[Dict[str, Any]]:
        if not candidates:
            return None
        cves = set(cve_ids)
        def score(entry: Dict[str, Any]) -> float:
            text = f"{entry.get('title', '')} {entry.get('type', '')} {entry.get('platform', '')}".lower()
            value = 0.0
            if entry.get("verified"):
                value += 0.25
            if cves & {str(c).upper() for c in entry.get("cve_ids") or []}:
                value += 0.4
            if family and family in text:
                value += 0.2
            return value
        selected = max(candidates, key=score)
        return {
            "edb_id": selected.get("edb_id"),
            "title": selected.get("title"),
            "type": selected.get("type"),
            "platform": selected.get("platform"),
            "cve_ids": selected.get("cve_ids") or [],
            "verified": bool(selected.get("verified")),
            "score": score(selected),
        }

    def _payload_classes(self, family: str, nvd_records: List[Dict[str, Any]], binary_context: Dict[str, Any]) -> List[str]:
        blob = json.dumps(nvd_records + [binary_context], default=str).lower() + " " + family
        classes = []
        mapping = [
            ("xss", "html_reflection_marker"),
            ("sql", "sql_error_marker"),
            ("ssrf", "local_oob_canary"),
            ("xxe", "xml_parser_marker"),
            ("path", "path_normalization_marker"),
            ("traversal", "path_normalization_marker"),
            ("overflow", "crash_repro_marker"),
            ("use-after-free", "crash_repro_marker"),
            ("rce", "command_marker_only"),
            ("command", "command_marker_only"),
            ("auth", "role_boundary_replay"),
            ("idor", "object_id_tamper"),
        ]
        for token, payload_class in mapping:
            if token in blob and payload_class not in classes:
                classes.append(payload_class)
        return classes or ["reflection_marker"]

    def _safe_payloads(self, classes: List[str]) -> List[Dict[str, str]]:
        payloads = {
            "html_reflection_marker": "<siorf-marker>SIORF_SAFE</siorf-marker>",
            "sql_error_marker": "SIORF_SAFE'",
            "local_oob_canary": "http://siorf-oob-token.oob.local/__siorf_oob/token",
            "xml_parser_marker": "<siorf>SIORF_SAFE</siorf>",
            "path_normalization_marker": "../SIORF_SAFE_MARKER",
            "crash_repro_marker": "SIORF_SAFE_CRASH_MARKER",
            "command_marker_only": "SIORF_SAFE_MARKER",
            "role_boundary_replay": "secondary-role-safe-replay",
            "object_id_tamper": "replace object id 1 with 2 under authorized secondary role",
            "reflection_marker": "SIORF_SAFE_MARKER",
        }
        return [{"class": klass, "payload": payloads[klass], "destructive": "false"} for klass in classes if klass in payloads]

    def _blueprint(
        self,
        family: str,
        selected: Optional[Dict[str, Any]],
        nvd_records: List[Dict[str, Any]],
        binary_context: Dict[str, Any],
    ) -> List[Dict[str, str]]:
        steps = [
            {"stage": "fingerprint", "action": "Confirm product/version against NVD affected ranges and local scan evidence."},
            {"stage": "select", "action": f"Use selected ExploitDB candidate {selected.get('edb_id') if selected else 'none'} as reference material only."},
            {"stage": "derive-safe-test", "action": "Extract payload class and convert it into marker-only verification payload."},
            {"stage": "execute-safe-test", "action": "Run only after Authorized Targets permission gate passes."},
            {"stage": "evidence", "action": "Attach request/response diff, baseline, confidence reason, and replay steps."},
        ]
        if binary_context:
            steps.insert(2, {"stage": "binary-analysis", "action": "Use crash/classification evidence to select fuzz harness and repro marker, not weaponized shellcode."})
        return steps

    def _test_plan(self, family: str, safe_payloads: List[Dict[str, str]], binary_context: Dict[str, Any]) -> List[Dict[str, Any]]:
        plan = [{"step": "baseline", "detail": "Capture baseline response before any payload."}]
        plan.extend(
            {"step": "safe-payload", "detail": payload["class"], "payload": payload["payload"]}
            for payload in safe_payloads
        )
        if binary_context:
            plan.append({"step": "binary-repro", "detail": "Run local harness/crash reproduction with sanitizer parsing."})
        return plan

    def _binary_context_from_finding(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
        keys = ("crash", "crash_type", "crash_address", "register", "binary", "architecture", "sanitizer", "stacktrace")
        return {key: evidence.get(key) for key in keys if evidence.get(key)}

    def _collect_cves(self, value: Any) -> List[str]:
        found = set()
        if isinstance(value, str):
            found.update(match.upper() for match in _CVE_RE.findall(value))
        elif isinstance(value, dict):
            for item in value.values():
                found.update(self._collect_cves(item))
        elif isinstance(value, list):
            for item in value:
                found.update(self._collect_cves(item))
        return sorted(found)

    def _finding_hash(self, finding: Dict[str, Any]) -> str:
        import hashlib
        return hashlib.sha256(json.dumps(finding, sort_keys=True, default=str).encode()).hexdigest()[:24]
