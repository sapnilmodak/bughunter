"""
Container Scan Engine - Orchestrates the three container/IaC scan modes:
dockerfile, image, k8s_manifest. Each mode is independent; the engine picks
one based on scan_mode and returns a uniform result shape.
"""

from collections import Counter
from typing import Any, Callable, Dict, List, Optional

from siorf.container.compose_linter import ComposeLinter
from siorf.container.dockerfile_linter import DockerfileLinter
from siorf.container.image_parser import parse_image_tar
from siorf.container.k8s_linter import K8sLinter
from siorf.container.models import ContainerScanResult
from siorf.container.nginx_linter import NginxConfigLinter
from siorf.container.sshd_linter import SshdConfigLinter
from siorf.sca.osv_client import OSVClient
from siorf.utils.cvss import extract_cvss_from_osv_severity, severity_from_cvss
from siorf.utils.logger import Logger
from siorf.utils.scoring import score_to_band

logger = Logger.get_logger(__name__)

ProgressCallback = Optional[Callable[[str, float], None]]

_SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0, "unknown": 0}
_SCORE_WEIGHTS = {"critical": 10.0, "high": 5.0, "medium": 2.0, "low": 0.5, "info": 0.1, "unknown": 0.5}

SCAN_MODES = ("dockerfile", "image", "k8s_manifest", "compose", "sshd_config", "nginx")


class ContainerScanEngine:
    """Runs one of three container/IaC scan modes and returns a JSON-ready result dict."""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)

        self.max_dockerfile_size_bytes = int(
            self.config.get("max_dockerfile_size_bytes", 1 * 1024 * 1024)
        )
        self.max_k8s_manifest_size_bytes = int(
            self.config.get("max_k8s_manifest_size_bytes", 5 * 1024 * 1024)
        )
        self.max_image_tar_size_bytes = int(
            self.config.get("max_image_tar_size_bytes", 2 * 1024 * 1024 * 1024)
        )
        self.max_layer_bytes = int(self.config.get("max_layer_bytes", 500 * 1024 * 1024))
        self.max_findings = int(self.config.get("max_findings", 5000))
        self.osv_config = self.config.get("osv_api", {})

    async def scan_dockerfile(
        self, content: bytes, progress_callback: ProgressCallback = None,
    ) -> Dict[str, Any]:
        def report(stage: str, pct: float) -> None:
            if progress_callback:
                try:
                    progress_callback(stage, pct)
                except Exception:  # noqa: BLE001
                    pass

        report("validating", 0.1)
        if not content:
            raise ValueError("Empty Dockerfile upload")
        if len(content) > self.max_dockerfile_size_bytes:
            raise ValueError(
                f"Dockerfile exceeds max size of {self.max_dockerfile_size_bytes} bytes"
            )
        text = content.decode("utf-8", errors="replace")

        report("linting", 0.4)
        findings = DockerfileLinter().lint(text)

        report("aggregating", 0.85)
        result = ContainerScanResult(scan_mode="dockerfile", dockerfile_findings=findings)
        result.counts_by_severity = dict(Counter(f.severity for f in findings))
        result.summary = self._build_dockerfile_summary(result)
        result.risk_score = self._calculate_risk_score(result.counts_by_severity, scale_base=1)
        result.risk_band = score_to_band(result.risk_score)

        report("complete", 1.0)
        return self._serialize(result)

    async def scan_k8s_manifest(
        self, content: bytes, progress_callback: ProgressCallback = None,
    ) -> Dict[str, Any]:
        def report(stage: str, pct: float) -> None:
            if progress_callback:
                try:
                    progress_callback(stage, pct)
                except Exception:  # noqa: BLE001
                    pass

        report("validating", 0.1)
        if not content:
            raise ValueError("Empty K8s manifest upload")
        if len(content) > self.max_k8s_manifest_size_bytes:
            raise ValueError(
                f"Manifest exceeds max size of {self.max_k8s_manifest_size_bytes} bytes"
            )
        text = content.decode("utf-8", errors="replace")

        report("parsing", 0.3)
        linter = K8sLinter()
        documents_parsed = linter.count_documents(text)

        report("linting", 0.5)
        findings = linter.lint(text)

        report("aggregating", 0.85)
        result = ContainerScanResult(
            scan_mode="k8s_manifest", k8s_findings=findings, documents_parsed=documents_parsed,
        )
        result.counts_by_severity = dict(Counter(f.severity for f in findings))
        result.summary = self._build_k8s_summary(result)
        result.risk_score = self._calculate_risk_score(
            result.counts_by_severity, scale_base=max(1, documents_parsed)
        )
        result.risk_band = score_to_band(result.risk_score)

        report("complete", 1.0)
        return self._serialize(result)

    async def scan_compose(
        self, content: bytes, progress_callback: ProgressCallback = None,
    ) -> Dict[str, Any]:
        """Lint a docker-compose file for container-escape / isolation
        misconfigurations (the Compose/`docker run` counterpart of the K8s
        linter), each finding carrying a reproducible proof-of-concept."""
        def report(stage: str, pct: float) -> None:
            if progress_callback:
                try:
                    progress_callback(stage, pct)
                except Exception:  # noqa: BLE001
                    pass

        report("validating", 0.1)
        if not content:
            raise ValueError("Empty docker-compose upload")
        if len(content) > self.max_k8s_manifest_size_bytes:
            raise ValueError(
                f"Compose file exceeds max size of {self.max_k8s_manifest_size_bytes} bytes"
            )
        text = content.decode("utf-8", errors="replace")

        report("parsing", 0.3)
        linter = ComposeLinter()
        documents_parsed = linter.count_documents(text)

        report("linting", 0.5)
        findings = linter.lint(text)

        report("aggregating", 0.85)
        result = ContainerScanResult(
            scan_mode="compose", compose_findings=findings, documents_parsed=documents_parsed,
        )
        result.counts_by_severity = dict(Counter(f.severity for f in findings))
        result.summary = self._build_compose_summary(result)
        result.risk_score = self._calculate_risk_score(
            result.counts_by_severity, scale_base=max(1, documents_parsed)
        )
        result.risk_band = score_to_band(result.risk_score)

        report("complete", 1.0)
        return self._serialize(result)

    async def _scan_text_config(
        self, scan_mode: str, linter, content: bytes, unit: str,
        progress_callback: ProgressCallback,
    ) -> Dict[str, Any]:
        def report(stage: str, pct: float) -> None:
            if progress_callback:
                try:
                    progress_callback(stage, pct)
                except Exception:  # noqa: BLE001
                    pass

        report("validating", 0.1)
        if not content:
            raise ValueError("Empty config upload")
        if len(content) > self.max_k8s_manifest_size_bytes:
            raise ValueError(f"Config exceeds max size of {self.max_k8s_manifest_size_bytes} bytes")
        text = content.decode("utf-8", errors="replace")

        report("linting", 0.5)
        findings = linter.lint(text)

        report("aggregating", 0.85)
        result = ContainerScanResult(scan_mode=scan_mode, compose_findings=findings, documents_parsed=1)
        result.counts_by_severity = dict(Counter(f.severity for f in findings))
        if findings:
            sev = result.counts_by_severity
            parts = [f"{sev[s]} {s}" for s in ("critical", "high", "medium", "low", "info") if sev.get(s)]
            result.summary = f"{len(findings)} {unit} hardening finding(s): {', '.join(parts)}."
        else:
            result.summary = f"No {unit} hardening issues found."
        result.risk_score = self._calculate_risk_score(result.counts_by_severity, scale_base=1)
        result.risk_band = score_to_band(result.risk_score)

        report("complete", 1.0)
        return self._serialize(result)

    async def scan_sshd_config(self, content: bytes, progress_callback: ProgressCallback = None) -> Dict[str, Any]:
        """Static hardening audit of an sshd_config (PoC per finding)."""
        return await self._scan_text_config("sshd_config", SshdConfigLinter(), content, "SSH", progress_callback)

    async def scan_nginx(self, content: bytes, progress_callback: ProgressCallback = None) -> Dict[str, Any]:
        """Static security review of an nginx.conf (PoC per finding)."""
        return await self._scan_text_config("nginx", NginxConfigLinter(), content, "nginx", progress_callback)

    async def scan_image(
        self, image_tar_bytes: bytes, progress_callback: ProgressCallback = None,
    ) -> Dict[str, Any]:
        def report(stage: str, pct: float) -> None:
            if progress_callback:
                try:
                    progress_callback(stage, pct)
                except Exception:  # noqa: BLE001
                    pass

        report("validating", 0.05)
        if not image_tar_bytes:
            raise ValueError("Empty image tar upload")
        if len(image_tar_bytes) > self.max_image_tar_size_bytes:
            raise ValueError(
                f"Image tar exceeds max size of {self.max_image_tar_size_bytes} bytes"
            )

        report("extracting_layers", 0.15)
        packages, layers_parsed = parse_image_tar(
            image_tar_bytes, max_layer_bytes=self.max_layer_bytes
        )
        if not packages:
            raise ValueError(
                "No installed-package database (dpkg/apk) found in any image layer - "
                "only Debian/Ubuntu and Alpine base images are currently supported"
            )

        report("querying_osv", 0.4)
        osv_client = OSVClient(config=self.osv_config)
        try:
            from siorf.sca.models import ParsedDependency
            deps_for_query = [
                ParsedDependency(
                    name=p.source_name or p.name, version=p.source_version or p.version,
                    ecosystem=p.ecosystem,
                    manifest_file=p.source_layer, direct=True,
                )
                for p in packages
            ]
            batch_matches, dependencies_unchecked = await osv_client.query_batch(deps_for_query)

            report("fetching_details", 0.6)
            all_vuln_ids = [vid for ids in batch_matches.values() for vid in ids]
            details_by_id = await osv_client.get_vuln_details_bulk(all_vuln_ids)
        finally:
            await osv_client.close()

        report("aggregating", 0.85)
        from siorf.container.models import ImageFinding
        findings: List[ImageFinding] = []
        vulnerable_indices = set()
        missing_details = 0
        for pkg_index, vuln_ids in batch_matches.items():
            pkg = packages[pkg_index]
            for vuln_id in vuln_ids:
                detail = details_by_id.get(vuln_id)
                if not detail:
                    # The match is real even when its details cannot be read.
                    missing_details += 1
                    detail = {"summary": "Details unavailable from OSV.dev; severity unknown."}
                cvss_score, cvss_vector = extract_cvss_from_osv_severity(detail)
                severity = severity_from_cvss(cvss_score) if cvss_score is not None else "unknown"
                fixed_version = None
                for affected in detail.get("affected", []) or []:
                    if affected.get("package", {}).get("name") != (pkg.source_name or pkg.name):
                        continue
                    for rng in affected.get("ranges", []) or []:
                        for ev in rng.get("events", []) or []:
                            if "fixed" in ev:
                                fixed_version = ev["fixed"]
                    if fixed_version:
                        break
                references = [
                    r.get("url") for r in (detail.get("references") or []) if r.get("url")
                ]
                findings.append(ImageFinding(
                    package=pkg.name, ecosystem=pkg.ecosystem, installed_version=pkg.version,
                    vulnerability_id=vuln_id, aliases=detail.get("aliases", []) or [],
                    summary=detail.get("summary", "") or "", details=detail.get("details", "") or "",
                    severity=severity, cvss_score=cvss_score, cvss_vector=cvss_vector,
                    fixed_version=fixed_version, source_layer=pkg.source_layer,
                    references=references,
                ))
                vulnerable_indices.add(pkg_index)

        truncated = len(findings) > self.max_findings
        if truncated:
            findings = findings[: self.max_findings]

        result = ContainerScanResult(
            scan_mode="image", image_findings=findings,
            packages_scanned=len(packages), packages_vulnerable=len(vulnerable_indices),
            layers_parsed=layers_parsed, truncated=truncated,
            dependencies_unchecked=dependencies_unchecked,
            findings_missing_details=missing_details,
            incomplete=bool(dependencies_unchecked or missing_details),
        )
        result.counts_by_severity = dict(Counter(f.severity for f in findings))
        result.summary = self._build_image_summary(result)
        if result.incomplete:
            # A score computed from partial data would read as "safe".
            result.risk_score, result.risk_band = None, "incomplete"
        else:
            result.risk_score = self._calculate_risk_score(
                result.counts_by_severity, scale_base=max(1, len(packages) // 20 or 1)
            )
            result.risk_band = score_to_band(result.risk_score)

        report("complete", 1.0)
        return self._serialize(result)

    def _calculate_risk_score(self, counts_by_severity: Dict[str, int], scale_base: int) -> int:
        raw_penalty = sum(
            _SCORE_WEIGHTS.get(sev, 1.0) * count for sev, count in counts_by_severity.items()
        )
        scale = max(1.0, scale_base)
        penalty = raw_penalty / scale
        score = 100.0 - penalty
        return max(0, min(100, round(score)))

    def _build_dockerfile_summary(self, result: ContainerScanResult) -> str:
        if not result.dockerfile_findings:
            return "No Dockerfile lint findings."
        sev = result.counts_by_severity
        parts = [
            f"{sev[s]} {s}" for s in ("critical", "high", "medium", "low", "info") if sev.get(s)
        ]
        return f"{len(result.dockerfile_findings)} finding(s): {', '.join(parts)}."

    def _build_k8s_summary(self, result: ContainerScanResult) -> str:
        if not result.k8s_findings:
            return f"Scanned {result.documents_parsed} document(s), no misconfigurations found."
        sev = result.counts_by_severity
        parts = [
            f"{sev[s]} {s}" for s in ("critical", "high", "medium", "low", "info") if sev.get(s)
        ]
        return (
            f"Scanned {result.documents_parsed} document(s): "
            f"{len(result.k8s_findings)} finding(s) ({', '.join(parts)})."
        )

    def _build_compose_summary(self, result: ContainerScanResult) -> str:
        if not result.compose_findings:
            return f"Scanned {result.documents_parsed} service(s), no container-escape misconfigurations found."
        sev = result.counts_by_severity
        parts = [
            f"{sev[s]} {s}" for s in ("critical", "high", "medium", "low", "info") if sev.get(s)
        ]
        return (
            f"Scanned {result.documents_parsed} service(s): "
            f"{len(result.compose_findings)} container-escape/isolation finding(s) ({', '.join(parts)})."
        )

    def _build_image_summary(self, result: ContainerScanResult) -> str:
        unchecked_suffix = (
            f" WARNING: {result.dependencies_unchecked} packages could not be checked "
            "(OSV.dev query failed) and are not reflected in this result."
            if result.dependencies_unchecked
            else ""
        )
        if result.findings_missing_details:
            unchecked_suffix += (
                f" WARNING: details for {result.findings_missing_details} finding(s) could not "
                "be fetched; their severity is unknown. Result is incomplete."
            )
        if not result.image_findings and result.dependencies_unchecked:
            return (
                f"Incomplete scan of {result.packages_scanned} packages: no vulnerabilities found "
                f"in those that were checked.{unchecked_suffix}"
            )
        if not result.image_findings:
            return (
                f"Scanned {result.packages_scanned} packages across {result.layers_parsed} "
                f"layer(s), no known vulnerabilities found.{unchecked_suffix}"
            )
        sev = result.counts_by_severity
        parts = [
            f"{sev[s]} {s}" for s in ("critical", "high", "medium", "low", "unknown") if sev.get(s)
        ]
        return (
            f"Scanned {result.packages_scanned} packages: {result.packages_vulnerable} "
            f"vulnerable ({', '.join(parts)}).{unchecked_suffix}"
        )

    def _serialize(self, result: ContainerScanResult) -> Dict[str, Any]:
        return {
            "scan_mode": result.scan_mode,
            "summary": result.summary,
            "counts_by_severity": result.counts_by_severity,
            "truncated": result.truncated,
            "risk_score": result.risk_score,
            "risk_band": result.risk_band,
            "dockerfile_findings": [
                {
                    "rule_id": f.rule_id, "line": f.line, "severity": f.severity,
                    "description": f.description, "snippet": f.snippet,
                }
                for f in sorted(
                    result.dockerfile_findings,
                    key=lambda x: _SEVERITY_ORDER.get(x.severity, 0), reverse=True,
                )
            ],
            "k8s_findings": [
                {
                    "rule_id": f.rule_id, "severity": f.severity, "description": f.description,
                    "resource_kind": f.resource_kind, "resource_name": f.resource_name,
                    "document_index": f.document_index, "path": f.path, "snippet": f.snippet,
                }
                for f in sorted(
                    result.k8s_findings,
                    key=lambda x: _SEVERITY_ORDER.get(x.severity, 0), reverse=True,
                )
            ],
            "compose_findings": [
                {
                    "rule_id": f.rule_id, "severity": f.severity, "description": f.description,
                    "service": f.service, "path": f.path, "snippet": f.snippet,
                    "impact": f.impact, "remediation": f.remediation,
                    "references": f.references, "poc": f.poc,
                }
                for f in sorted(
                    result.compose_findings,
                    key=lambda x: _SEVERITY_ORDER.get(x.severity, 0), reverse=True,
                )
            ],
            "documents_parsed": result.documents_parsed,
            "packages_scanned": result.packages_scanned,
            "packages_vulnerable": result.packages_vulnerable,
            "layers_parsed": result.layers_parsed,
            "dependencies_unchecked": result.dependencies_unchecked,
            "findings_missing_details": result.findings_missing_details,
            "incomplete": result.incomplete,
            "image_findings": [
                {
                    "package": f.package, "ecosystem": f.ecosystem,
                    "installed_version": f.installed_version,
                    "vulnerability_id": f.vulnerability_id, "aliases": f.aliases,
                    "summary": f.summary, "details": f.details, "severity": f.severity,
                    "cvss_score": f.cvss_score, "cvss_vector": f.cvss_vector,
                    "fixed_version": f.fixed_version, "source_layer": f.source_layer,
                    "references": f.references,
                }
                for f in sorted(
                    result.image_findings,
                    key=lambda x: _SEVERITY_ORDER.get(x.severity, 0), reverse=True,
                )
            ],
        }
