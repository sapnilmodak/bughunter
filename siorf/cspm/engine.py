"""
CSPM Engine - Orchestrates the three IaC scan modes: terraform,
cloudformation, helm. Each mode accepts a zip of relevant files (or a
single file) and returns a uniform result shape.
"""

import zipfile
from collections import Counter
from io import BytesIO
from typing import Any, Callable, Dict, List, Optional

from siorf.cspm.cloudformation_parser import extract_resources, parse_cloudformation_file
from siorf.cspm.helm_parser import parse_values_file, try_parse_template_best_effort
from siorf.cspm.models import CSPMFinding, CSPMResult
from siorf.cspm.rules import check_resource
from siorf.cspm.terraform_parser import parse_terraform_file
from siorf.utils.logger import Logger
from siorf.utils.scoring import score_to_band

logger = Logger.get_logger(__name__)

ProgressCallback = Optional[Callable[[str, float], None]]

_SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
_SEVERITY_WEIGHTS = {"critical": 10.0, "high": 5.0, "medium": 2.0, "low": 0.5, "info": 0.1}

SCAN_MODES = ("terraform", "cloudformation", "helm")

_TF_EXTENSIONS = (".tf", ".tf.json")
_CFN_EXTENSIONS = (".json", ".yaml", ".yml")


class CSPMEngine:
    """Runs one of three IaC misconfiguration scan modes over an upload."""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)

        self.max_zip_size_bytes = int(self.config.get("max_zip_size_bytes", 50 * 1024 * 1024))
        self.max_file_count = int(self.config.get("max_file_count", 2000))
        self.max_file_size_bytes = int(self.config.get("max_file_size_bytes", 2 * 1024 * 1024))
        self.max_findings = int(self.config.get("max_findings", 5000))

    async def scan_terraform(
        self, zip_bytes: bytes, filename: str, progress_callback: ProgressCallback = None,
    ) -> Dict[str, Any]:
        def report(stage: str, pct: float) -> None:
            if progress_callback:
                try:
                    progress_callback(stage, pct)
                except Exception:  # noqa: BLE001
                    pass

        report("validating", 0.05)
        files = self._extract_files(zip_bytes, filename, _TF_EXTENSIONS)

        report("parsing", 0.25)
        result = CSPMResult(scan_mode="terraform")
        findings: List[CSPMFinding] = []
        resources_scanned = 0

        for file_path, content_bytes in files.items():
            text = content_bytes.decode("utf-8", errors="replace")
            resources, recognized = parse_terraform_file(file_path, text)
            if not recognized:
                result.files_skipped.append(file_path)
                continue
            result.files_parsed.append(file_path)
            for resource in resources:
                resources_scanned += 1
                findings.extend(
                    check_resource(resource.resource_type, resource.name, resource.config, file_path)
                )

        result.resources_scanned = resources_scanned
        report("aggregating", 0.9)
        return self._finalize(result, findings, filename)

    async def scan_cloudformation(
        self, zip_bytes: bytes, filename: str, progress_callback: ProgressCallback = None,
    ) -> Dict[str, Any]:
        def report(stage: str, pct: float) -> None:
            if progress_callback:
                try:
                    progress_callback(stage, pct)
                except Exception:  # noqa: BLE001
                    pass

        report("validating", 0.05)
        files = self._extract_files(zip_bytes, filename, _CFN_EXTENSIONS)

        report("parsing", 0.25)
        result = CSPMResult(scan_mode="cloudformation")
        findings: List[CSPMFinding] = []
        resources_scanned = 0

        for file_path, content_bytes in files.items():
            text = content_bytes.decode("utf-8", errors="replace")
            template, recognized = parse_cloudformation_file(file_path, text)
            if not recognized:
                result.files_skipped.append(file_path)
                continue
            result.files_parsed.append(file_path)
            for logical_id, resource_type, properties in extract_resources(template):
                resources_scanned += 1
                findings.extend(check_resource(resource_type, logical_id, properties, file_path))

        result.resources_scanned = resources_scanned
        report("aggregating", 0.9)
        return self._finalize(result, findings, filename)

    async def scan_helm(
        self, zip_bytes: bytes, filename: str, progress_callback: ProgressCallback = None,
    ) -> Dict[str, Any]:
        def report(stage: str, pct: float) -> None:
            if progress_callback:
                try:
                    progress_callback(stage, pct)
                except Exception:  # noqa: BLE001
                    pass

        report("validating", 0.05)
        files = self._extract_files(zip_bytes, filename, (".yaml", ".yml"))

        report("parsing", 0.25)
        result = CSPMResult(scan_mode="helm")
        findings: List[CSPMFinding] = []
        resources_scanned = 0
        best_effort_count = 0

        for file_path, content_bytes in files.items():
            text = content_bytes.decode("utf-8", errors="replace")
            basename = file_path.rsplit("/", 1)[-1].lower()

            if basename == "values.yaml":
                values, recognized = parse_values_file(text, file_path)
                if not recognized:
                    result.files_skipped.append(file_path)
                    continue
                result.files_parsed.append(file_path)
                resources_scanned += 1
                findings.extend(check_resource("helm.values", basename, values, file_path))
                continue

            if "/templates/" not in file_path.replace("\\", "/"):
                result.files_skipped.append(file_path)
                continue

            docs, was_best_effort = try_parse_template_best_effort(text, file_path)
            if not docs and not was_best_effort:
                result.files_skipped.append(file_path)
                continue
            result.files_parsed.append(file_path)
            if was_best_effort:
                best_effort_count += 1
            for doc in docs:
                if not isinstance(doc, dict):
                    continue
                kind = doc.get("kind", "resource")
                metadata = doc.get("metadata", {}) or {}
                name = metadata.get("name", basename)
                resources_scanned += 1
                findings.extend(check_resource(f"helm.{kind}", name, doc.get("spec", doc), file_path))

        result.resources_scanned = resources_scanned
        result.templates_best_effort = best_effort_count
        report("aggregating", 0.9)
        return self._finalize(result, findings, filename)

    def _extract_files(
        self, zip_bytes: bytes, filename: str, extensions: tuple,
    ) -> Dict[str, bytes]:
        """
        Extract files matching the given extensions from an uploaded zip, or
        treat the upload itself as a single file if it isn't a zip.
        """
        if len(zip_bytes) > self.max_zip_size_bytes:
            raise ValueError(f"Upload exceeds max size of {self.max_zip_size_bytes} bytes")
        if not zip_bytes:
            raise ValueError("Empty upload")

        if not zipfile.is_zipfile(BytesIO(zip_bytes)):
            if filename.lower().endswith(extensions):
                return {filename: zip_bytes}
            raise ValueError(
                f"Upload is not a zip and does not match expected extensions {extensions}"
            )

        out: Dict[str, bytes] = {}
        with zipfile.ZipFile(BytesIO(zip_bytes)) as zf:
            infos = zf.infolist()
            if len(infos) > self.max_file_count:
                raise ValueError(
                    f"Archive contains {len(infos)} entries, exceeds cap of {self.max_file_count}"
                )
            for info in infos:
                if info.is_dir():
                    continue
                name = info.filename.replace("\\", "/")
                if ".." in name.split("/"):
                    continue
                if not name.lower().endswith(extensions):
                    continue
                if info.file_size > self.max_file_size_bytes:
                    continue
                if len(out) >= self.max_file_count:
                    break
                out[name] = zf.read(info)
        return out

    def _finalize(
        self, result: CSPMResult, findings: List[CSPMFinding], filename: str,
    ) -> Dict[str, Any]:
        truncated = len(findings) > self.max_findings
        if truncated:
            findings = findings[: self.max_findings]

        result.findings = findings
        result.truncated = truncated
        result.counts_by_category = dict(Counter(f.category for f in findings))
        result.counts_by_severity = dict(Counter(f.severity for f in findings))
        result.summary = self._build_summary(result)
        result.risk_score = self._calculate_risk_score(result)
        result.risk_band = score_to_band(result.risk_score)

        return {
            "filename": filename,
            "scan_mode": result.scan_mode,
            "resources_scanned": result.resources_scanned,
            "files_parsed": result.files_parsed,
            "files_skipped": result.files_skipped,
            "templates_best_effort": result.templates_best_effort,
            "truncated": result.truncated,
            "counts_by_category": result.counts_by_category,
            "counts_by_severity": result.counts_by_severity,
            "summary": result.summary,
            "risk_score": result.risk_score,
            "risk_band": result.risk_band,
            "findings": [
                {
                    "rule_id": f.rule_id, "category": f.category, "severity": f.severity,
                    "description": f.description, "file": f.file,
                    "resource_type": f.resource_type, "resource_name": f.resource_name,
                    "path": f.path, "snippet": f.snippet,
                }
                for f in sorted(
                    result.findings, key=lambda x: _SEVERITY_ORDER.get(x.severity, 0), reverse=True
                )
            ],
        }

    def _build_summary(self, result: CSPMResult) -> str:
        best_effort_note = (
            f" {result.templates_best_effort} Helm template file(s) were parsed via best-effort "
            "placeholder substitution (Go-template control flow could not be evaluated)."
            if result.templates_best_effort
            else ""
        )
        if not result.findings:
            return (
                f"Scanned {result.resources_scanned} resources across "
                f"{len(result.files_parsed)} file(s), no misconfigurations found."
                f"{best_effort_note}"
            )
        sev = result.counts_by_severity
        parts = [
            f"{sev[s]} {s}" for s in ("critical", "high", "medium", "low", "info") if sev.get(s)
        ]
        return (
            f"Scanned {result.resources_scanned} resources: {len(result.findings)} "
            f"finding(s) ({', '.join(parts)}).{best_effort_note}"
        )

    def _calculate_risk_score(self, result: CSPMResult) -> int:
        raw_penalty = sum(
            _SEVERITY_WEIGHTS.get(sev, 1.0) * count
            for sev, count in result.counts_by_severity.items()
        )
        scale = max(1.0, result.resources_scanned / 20)
        penalty = raw_penalty / scale
        score = 100.0 - penalty
        return max(0, min(100, round(score)))
