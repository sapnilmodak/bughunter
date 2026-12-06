"""
Mobile Engine - orchestrates Android APK and iOS IPA static analysis.

Reuses the existing hand-rolled parsers from siorf/binary_analysis rather
than re-implementing AXML/DEX/Mach-O/plist parsing:
  - APKParser (siorf/binary_analysis/parsers/apk_parser.py) for Android
  - siorf/mobile/ipa_analyzer.py (composes UniversalArtifactParser) for iOS

Pure static parsing - never executes or imports uploaded content. Parsing runs
in a separate Python process (siorf/mobile/process.py) so it can be killed.
"""

import inspect
import time
from collections import Counter
from dataclasses import asdict
from typing import Any, Callable, Dict, List, Optional

from siorf.android_intel import risk as android_risk
from siorf.mobile import jobs, limits
from siorf.mobile.models import MobileFinding, MobileResult
from siorf.mobile.rules import check_android, check_ios
from siorf.utils.logger import Logger
from siorf.utils.scoring import score_to_band

logger = Logger.get_logger(__name__)

ProgressCallback = Optional[Callable[[str, float], None]]

_SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
_SEVERITY_WEIGHTS = {"critical": 10.0, "high": 5.0, "medium": 2.0, "low": 0.5, "info": 0.1}

SCAN_MODES = ("apk", "ipa")

_MAX_UPLOAD_BYTES_DEFAULT = 250 * 1024 * 1024


class MobileParseError(ValueError):
    """The package could not be analyzed. Carries what each stage did."""

    def __init__(self, message: str, stages: Optional[list] = None) -> None:
        super().__init__(message)
        self.stages = stages or []


async def _report_progress(callback: ProgressCallback, stage: str, pct: float) -> None:
    if not callback:
        return
    try:
        outcome = callback(stage, pct)
        if inspect.isawaitable(outcome):
            await outcome
    except Exception as exc:  # noqa: BLE001 - progress must never fail a scan
        logger.debug("Progress callback failed at %s: %s", stage, exc)


class MobileEngine:
    """Runs Android APK or iOS IPA static analysis over an upload."""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        self.max_upload_bytes = int(self.config.get("max_upload_bytes", _MAX_UPLOAD_BYTES_DEFAULT))
        self.max_findings = int(self.config.get("max_findings", 5000))
        self.timeout_seconds = float(
            self.config.get("timeout_seconds", limits.DEFAULT_TIMEOUT_SECONDS))
        self.max_inflated_bytes = int(
            self.config.get("max_inflated_bytes", limits.MAX_INFLATED_BYTES))
        self.max_entry_bytes = int(self.config.get("max_entry_bytes", limits.MAX_ENTRY_BYTES))

    async def _parse(self, job, file_bytes: bytes, progress_callback: ProgressCallback):
        """Run a siorf.mobile.jobs function in a parser process, in a scan slot.
        Raises asyncio.TimeoutError once timeout_seconds of parsing have passed.
        Progress is coarse: nothing is reported while the process parses."""
        budget = limits.ScanBudget(self.max_inflated_bytes, self.max_entry_bytes)
        return await limits.run_in_scan_slot(
            job, file_bytes, budget, self.timeout_seconds,
            while_queued=lambda: _report_progress(progress_callback, "queued", 0.1),
        )

    async def scan_apk(
        self, file_bytes: bytes, filename: str, progress_callback: ProgressCallback = None,
    ) -> Dict[str, Any]:
        started = time.monotonic()
        started_at = time.time()
        self._validate_upload(file_bytes)
        await _report_progress(progress_callback, "parsing", 0.15)

        try:
            apk_data = await self._parse(jobs.parse_apk, file_bytes, progress_callback)
        except limits.ParserError as exc:
            raise MobileParseError(f"Failed to parse APK: {exc}", exc.stages) from exc
        byte_limit_hit = apk_data["byte_limit_hit"]
        metadata = apk_data["metadata"]
        report = metadata.get("android_report") or {}

        await _report_progress(progress_callback, "analyzing", 0.6)
        parsed = {
            key: apk_data[key] for key in (
                "package_name", "min_sdk", "target_sdk", "permissions", "secrets", "indicators",
                "metadata")
        }
        findings = check_android(parsed)

        result = MobileResult(
            platform="android",
            package_identifier=apk_data["package_name"],
            version=apk_data["version_name"] or (
                str(apk_data["version_code"]) if apk_data["version_code"] is not None else ""
            ),
            permissions=apk_data["permissions"],
            capabilities=apk_data["capabilities"],
            indicators=apk_data["indicators"],
            metadata={
                **{key: apk_data[key] for key in (
                    "architecture", "version_name", "version_code", "min_sdk", "target_sdk",
                    "dex_file_count", "native_library_count")},
                "url_count": len(apk_data["urls"]),
                "urls": apk_data["urls"][:50],
                "activities": apk_data["activities"],
                "services": apk_data["services"],
                "receivers": metadata.get("receivers", []),
                "providers": metadata.get("providers", []),
                "exported_components": metadata.get("exported_components", []),
                "deep_analysis": metadata.get("deep_analysis", {}),
            },
        )

        await _report_progress(progress_callback, "aggregating", 0.9)
        output = self._finalize(result, findings, filename)

        # String-level checks done by the parser, reported as their own stage so
        # their coverage limit is visible.
        stages = list(report.get("stages", []))
        detail = "Secrets, URLs and TLS/root markers: string search over the first archive entries only."
        if byte_limit_hit:
            detail += (f" Stopped at the per-scan byte limit of {self.max_inflated_bytes}; "
                       "later entries were not read.")
        stages.append({
            "name": "content_strings", "status": "partial", "error": "", "duration_ms": 0.0,
            "detail": detail,
        })
        score = android_risk.score(
            [asdict(item) for item in result.findings],
            list(dict.fromkeys([*report["risk"]["incomplete_stages"], "content_strings"])),
        )
        output["risk_score"] = score["score"]
        output["risk_band"] = score_to_band(score["score"])
        output.update(
            scan_status=report["status"], artifact=report["artifact"], stages=stages,
            rules=report["rules"], risk=score, limitations=report["limitations"],
            manifest=report["manifest"], components=report["components"],
            permission_details=report["permissions"],
            permission_summary=report["permission_summary"], signing=report["signing"],
            network_security=report["network_security"],
            engine={"name": report["engine"], "version": report["engine_version"]},
            started_at=started_at, finished_at=time.time(),
            duration_ms=round((time.monotonic() - started) * 1000, 2),
        )
        return output

    async def scan_ipa(
        self, file_bytes: bytes, filename: str, progress_callback: ProgressCallback = None,
    ) -> Dict[str, Any]:
        self._validate_upload(file_bytes)
        await _report_progress(progress_callback, "parsing", 0.15)

        try:
            bundle_metadata = await self._parse(jobs.parse_ipa, file_bytes, progress_callback)
        except limits.ParserError as exc:
            raise ValueError(f"Failed to parse IPA: {exc}") from exc

        await _report_progress(progress_callback, "analyzing", 0.6)
        findings = check_ios(bundle_metadata)

        bundle = bundle_metadata.get("bundle") or {}
        result = MobileResult(
            platform="ios",
            package_identifier=bundle_metadata.get("package_identifier", "unknown"),
            version=bundle_metadata.get("version", ""),
            capabilities=bundle_metadata.get("capabilities", []),
            indicators=bundle_metadata.get("indicators", []),
            metadata={
                "display_name": bundle.get("display_name"),
                "url_schemes": bundle_metadata.get("url_schemes", []),
                "framework_count": bundle_metadata.get("framework_count"),
                "entitlement_files": bundle_metadata.get("entitlement_files", []),
                "provisioning_files": bundle_metadata.get("provisioning_files", []),
                "team_identifier": bundle_metadata.get("team_identifier"),
                "main_executable": bundle_metadata.get("main_executable"),
                "analysis_limits": bundle_metadata.get("analysis_limits", []),
                "url_count": len(bundle_metadata.get("urls", [])),
                "urls": (bundle_metadata.get("urls", []) or [])[:50],
            },
        )

        await _report_progress(progress_callback, "aggregating", 0.9)
        return self._finalize(result, findings, filename)

    def _validate_upload(self, file_bytes: bytes) -> None:
        if not file_bytes:
            raise ValueError("Empty upload")
        if len(file_bytes) > self.max_upload_bytes:
            raise ValueError(f"Upload exceeds max size of {self.max_upload_bytes} bytes")

    def _finalize(
        self, result: MobileResult, findings: List[MobileFinding], filename: str,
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
            "platform": result.platform,
            "package_identifier": result.package_identifier,
            "version": result.version,
            "permissions": result.permissions,
            "capabilities": result.capabilities,
            "indicators": result.indicators,
            "truncated": result.truncated,
            "counts_by_category": result.counts_by_category,
            "counts_by_severity": result.counts_by_severity,
            "summary": result.summary,
            "risk_score": result.risk_score,
            "risk_band": result.risk_band,
            "metadata": result.metadata,
            "findings": [
                asdict(f)
                for f in sorted(
                    result.findings, key=lambda x: _SEVERITY_ORDER.get(x.severity, 0), reverse=True
                )
            ],
        }

    def _build_summary(self, result: MobileResult) -> str:
        if not result.findings:
            return f"Scanned {result.platform} package '{result.package_identifier}', no findings."
        sev = result.counts_by_severity
        parts = [
            f"{sev[s]} {s}" for s in ("critical", "high", "medium", "low", "info") if sev.get(s)
        ]
        return (
            f"Scanned {result.platform} package '{result.package_identifier}': "
            f"{len(result.findings)} finding(s) ({', '.join(parts)})."
        )

    def _calculate_risk_score(self, result: MobileResult) -> int:
        raw_penalty = sum(
            _SEVERITY_WEIGHTS.get(sev, 1.0) * count
            for sev, count in result.counts_by_severity.items()
        )
        score = 100.0 - raw_penalty
        return max(0, min(100, round(score)))
