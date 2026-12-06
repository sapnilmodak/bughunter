"""
SCA Engine - Orchestrates a dependency-manifest vulnerability scan.

Stages (reported via progress_callback): validating -> extracting ->
parsing -> querying_osv -> fetching_details -> aggregating -> complete.
Mirrors siorf/code_audit/engine.py's staged progress-callback pattern.
"""

import zipfile
from collections import Counter
from io import BytesIO
from typing import Any, Callable, Dict, List, Optional

from siorf.sca.import_graph import ImportGraph, build_import_graph_from_zip
from siorf.sca.manifest_parser import SUPPORTED_MANIFEST_FILENAMES, parse_manifest
from siorf.sca.models import ParsedDependency, SCAFinding, SCAResult
from siorf.sca.osv_client import OSVClient
from siorf.sca.reachability import score_package_reachability
from siorf.finding_validation.proof import build_proof
from siorf.utils.cvss import extract_cvss_from_osv_severity, severity_from_cvss
from siorf.utils.logger import Logger
from siorf.utils.scoring import score_to_band

logger = Logger.get_logger(__name__)

ProgressCallback = Optional[Callable[[str, float], None]]

_SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}


class SCAEngine:
    """
    Runs a dependency-manifest vulnerability scan: parse manifests -> resolve
    ecosystem/version -> query OSV.dev -> fetch vuln detail -> aggregate.
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)

        self.max_zip_size_bytes = int(self.config.get("max_zip_size_bytes", 20 * 1024 * 1024))
        self.max_manifest_count = int(self.config.get("max_manifest_count", 50))
        self.max_dependencies = int(self.config.get("max_dependencies", 5000))
        self.max_findings = int(self.config.get("max_findings", 5000))
        self.osv_config = self.config.get("osv_api", {})

    async def scan_manifests(
        self,
        manifest_files: Dict[str, bytes],
        progress_callback: ProgressCallback = None,
        import_graph: Optional[ImportGraph] = None,
    ) -> Dict[str, Any]:
        """
        Scan a set of {filename: raw_bytes} manifest files directly (no zip).

        When ``import_graph`` is provided (typically built from the same upload
        that contained the manifests), each finding gets a real reachability
        score with ``supported: true``.
        """

        def report(stage: str, pct: float) -> None:
            if progress_callback:
                try:
                    progress_callback(stage, pct)
                except Exception:  # noqa: BLE001
                    pass

        report("validating", 0.05)
        if not manifest_files:
            raise ValueError("No manifest files provided")
        if len(manifest_files) > self.max_manifest_count:
            raise ValueError(
                f"Too many manifest files ({len(manifest_files)}), max is {self.max_manifest_count}"
            )

        report("parsing", 0.15)
        result = SCAResult()
        all_deps: List[ParsedDependency] = []
        for filename, raw in manifest_files.items():
            try:
                text = raw.decode("utf-8", errors="replace")
            except Exception:  # noqa: BLE001
                result.manifests_skipped.append(filename)
                continue
            deps, recognized = parse_manifest(filename, text)
            if not recognized:
                result.manifests_skipped.append(filename)
                continue
            result.manifests_parsed.append(filename)
            all_deps.extend(deps)

        if len(all_deps) > self.max_dependencies:
            all_deps = all_deps[: self.max_dependencies]

        result.dependencies_scanned = len(all_deps)
        result.ecosystem_breakdown = dict(Counter(d.ecosystem for d in all_deps))

        report("querying_osv", 0.35)
        osv_client = OSVClient(config=self.osv_config)
        try:
            batch_matches, dependencies_unchecked = await osv_client.query_batch(all_deps)

            report("fetching_details", 0.6)
            all_vuln_ids = [vid for ids in batch_matches.values() for vid in ids]
            details_by_id = await osv_client.get_vuln_details_bulk(all_vuln_ids)
        finally:
            await osv_client.close()

        report("aggregating", 0.85)
        findings: List[SCAFinding] = []
        vulnerable_dep_indices = set()
        missing_details = 0
        for dep_index, vuln_ids in batch_matches.items():
            dep = all_deps[dep_index]
            for vuln_id in vuln_ids:
                detail = details_by_id.get(vuln_id)
                if not detail:
                    # The match is real even when its details cannot be read.
                    missing_details += 1
                    detail = {"summary": "Details unavailable from OSV.dev; severity unknown."}
                findings.append(self._build_finding(dep, vuln_id, detail))
                vulnerable_dep_indices.add(dep_index)

        truncated = len(findings) > self.max_findings
        if truncated:
            findings = findings[: self.max_findings]

        result.findings = findings
        result.dependencies_vulnerable = len(vulnerable_dep_indices)
        result.truncated = truncated
        result.dependencies_unchecked = dependencies_unchecked
        result.counts_by_severity = dict(Counter(f.severity for f in findings))
        result.findings_missing_details = missing_details
        result.incomplete = bool(dependencies_unchecked or missing_details)
        result.summary = self._build_summary(result)
        if result.incomplete:
            # A score computed from partial data would read as "safe".
            result.risk_score, result.risk_band = None, "incomplete"
        else:
            result.risk_score = self._calculate_risk_score(result)
            result.risk_band = self._score_band(result.risk_score)

        graph = import_graph
        reachability_supported = bool(graph and graph.built)

        report("complete", 1.0)

        return {
            "manifests_parsed": result.manifests_parsed,
            "manifests_skipped": result.manifests_skipped,
            "dependencies_scanned": result.dependencies_scanned,
            "dependencies_vulnerable": result.dependencies_vulnerable,
            "dependencies_unchecked": result.dependencies_unchecked,
            "findings_missing_details": result.findings_missing_details,
            "incomplete": result.incomplete,
            "ecosystem_breakdown": result.ecosystem_breakdown,
            "lockfile_coverage": [
                {"ecosystem": ecosystem, "dependencies_scanned": count}
                for ecosystem, count in sorted(result.ecosystem_breakdown.items())
            ],
            "counts_by_severity": result.counts_by_severity,
            "truncated": result.truncated,
            "summary": result.summary,
            "risk_score": result.risk_score,
            "risk_band": result.risk_band,
            "reachability_supported": reachability_supported,
            "import_graph": {
                "files_scanned": graph.files_scanned if graph else 0,
                "files_skipped": graph.files_skipped if graph else 0,
                "import_count": len(graph.imports) if graph else 0,
                "languages": dict(graph.languages) if graph else {},
            },
            "findings": [
                {
                    "package": f.package, "ecosystem": f.ecosystem,
                    "installed_version": f.installed_version,
                    "vulnerability_id": f.vulnerability_id, "aliases": f.aliases,
                    "summary": f.summary, "details": f.details, "severity": f.severity,
                    "cvss_score": f.cvss_score, "cvss_vector": f.cvss_vector,
                    "fixed_version": f.fixed_version, "manifest_file": f.manifest_file,
                    "direct": f.direct, "references": f.references,
                    "published": f.published, "modified": f.modified,
                    "reachability": score_package_reachability(f.package, f.ecosystem, graph),
                    "proof": build_proof({
                        "severity": f.severity,
                        "confidence": "high" if f.cvss_score is not None else "medium",
                        "file": f.manifest_file,
                        "description": f.summary or f.details,
                        "evidence": {
                            "manifest_file": f.manifest_file,
                            "package": f.package,
                            "ecosystem": f.ecosystem,
                            "installed_version": f.installed_version,
                            "vulnerability_id": f.vulnerability_id,
                            "aliases": f.aliases,
                            "fixed_version": f.fixed_version,
                            "cvss_score": f.cvss_score,
                            "references": f.references,
                        },
                    }),
                }
                for f in sorted(
                    findings, key=lambda x: _SEVERITY_ORDER.get(x.severity, 0), reverse=True
                )
            ],
        }

    async def scan_upload(
        self,
        zip_bytes: bytes,
        filename: str,
        progress_callback: ProgressCallback = None,
    ) -> Dict[str, Any]:
        """Extract recognized manifest files from an uploaded zip, then scan them."""
        if len(zip_bytes) > self.max_zip_size_bytes:
            raise ValueError(
                f"Upload exceeds max size of {self.max_zip_size_bytes} bytes"
            )

        # Manifest files are always small text/data files; a per-entry
        # uncompressed-size cap plus a hard entry-scan limit stops a
        # crafted zip bomb (tiny compressed size, huge decompressed size,
        # or millions of entries) from exhausting memory/CPU before any
        # manifest content is actually read.
        max_entry_uncompressed_bytes = 10 * 1024 * 1024
        max_entries_scanned = 20000

        manifest_files: Dict[str, bytes] = {}
        try:
            with zipfile.ZipFile(BytesIO(zip_bytes)) as zf:
                for scanned, info in enumerate(zf.infolist()):
                    if scanned >= max_entries_scanned:
                        break
                    if info.is_dir():
                        continue
                    basename = info.filename.rsplit("/", 1)[-1].lower()
                    is_recognized = basename in SUPPORTED_MANIFEST_FILENAMES or (
                        basename.startswith("requirements") and basename.endswith(".txt")
                    )
                    if not is_recognized:
                        continue
                    if info.file_size > max_entry_uncompressed_bytes:
                        raise ValueError(
                            f"Manifest entry '{info.filename}' declares an uncompressed "
                            f"size of {info.file_size} bytes, exceeding the "
                            f"{max_entry_uncompressed_bytes} byte limit"
                        )
                    if len(manifest_files) >= self.max_manifest_count:
                        break
                    manifest_files[info.filename] = zf.read(info.filename)
        except zipfile.BadZipFile as exc:
            raise ValueError(f"Invalid zip file: {exc}") from exc

        if not manifest_files:
            raise ValueError(
                "No recognized dependency manifest files found in upload "
                f"(looked for: {', '.join(SUPPORTED_MANIFEST_FILENAMES)})"
            )

        # Build an import graph from application source in the same zip so
        # findings can be scored reachable | unknown | not_imported.
        import_graph = build_import_graph_from_zip(zip_bytes)

        return await self.scan_manifests(
            manifest_files,
            progress_callback=progress_callback,
            import_graph=import_graph,
        )

    def _build_finding(self, dep: ParsedDependency, vuln_id: str, detail: Dict[str, Any]) -> SCAFinding:
        cvss_score, cvss_vector = extract_cvss_from_osv_severity(detail)
        severity = severity_from_cvss(cvss_score) if cvss_score is not None else "unknown"

        fixed_version = None
        for affected in detail.get("affected", []) or []:
            if affected.get("package", {}).get("name") != dep.name:
                continue
            for rng in affected.get("ranges", []) or []:
                for ev in rng.get("events", []) or []:
                    if "fixed" in ev:
                        fixed_version = ev["fixed"]
            if fixed_version:
                break

        references = [r.get("url") for r in (detail.get("references") or []) if r.get("url")]
        aliases = detail.get("aliases", []) or []

        return SCAFinding(
            package=dep.name,
            ecosystem=dep.ecosystem,
            installed_version=dep.version,
            vulnerability_id=vuln_id,
            aliases=aliases,
            summary=detail.get("summary", "") or "",
            details=detail.get("details", "") or "",
            severity=severity,
            cvss_score=cvss_score,
            cvss_vector=cvss_vector,
            fixed_version=fixed_version,
            manifest_file=dep.manifest_file,
            direct=dep.direct,
            references=references,
            published=detail.get("published"),
            modified=detail.get("modified"),
            database_specific=detail.get("database_specific", {}) or {},
        )

    def _build_summary(self, result: SCAResult) -> str:
        unchecked_suffix = (
            f" WARNING: {result.dependencies_unchecked} dependencies could not be "
            "checked (OSV.dev query failed) and are not reflected in this result."
            if result.dependencies_unchecked
            else ""
        )
        if result.findings_missing_details:
            unchecked_suffix += (
                f" WARNING: details for {result.findings_missing_details} finding(s) could not "
                "be fetched; their severity is unknown. Result is incomplete."
            )
        if not result.findings and result.dependencies_unchecked:
            return (
                f"Incomplete scan of {result.dependencies_scanned} dependencies: no vulnerabilities "
                f"found in those that were checked.{unchecked_suffix}"
            )
        if not result.findings:
            return (
                f"Scanned {result.dependencies_scanned} dependencies across "
                f"{len(result.manifests_parsed)} manifest(s), no known vulnerabilities found."
                f"{unchecked_suffix}"
            )
        sev = result.counts_by_severity
        parts = [
            f"{sev[s]} {s}" for s in ("critical", "high", "medium", "low", "unknown") if sev.get(s)
        ]
        return (
            f"Scanned {result.dependencies_scanned} dependencies: "
            f"{result.dependencies_vulnerable} vulnerable ({', '.join(parts)})."
            f"{unchecked_suffix}"
        )

    def _calculate_risk_score(self, result: SCAResult) -> int:
        """
        0-100, higher = safer. Deterministic weighted-penalty formula,
        mirroring CodeAuditEngine._calculate_honesty_score's normalization
        approach so risk scores stay comparable in scale across scan types.
        """
        severity_weights = {"critical": 10.0, "high": 5.0, "medium": 2.0, "low": 0.5, "unknown": 0.5}
        raw_penalty = sum(
            severity_weights.get(sev, 1.0) * count
            for sev, count in result.counts_by_severity.items()
        )
        scale = max(1.0, result.dependencies_scanned / 20)
        penalty = raw_penalty / scale
        score = 100.0 - penalty
        return max(0, min(100, round(score)))

    def _score_band(self, score: int) -> str:
        return score_to_band(score)
