"""
Orchestrated pipeline: static findings → correlation → exploit → runtime (skipped) → validation → report.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional

from siorf.attack_graph import build_attack_graph
from siorf.exploit_engine import ExploitEngineService
from siorf.finding_validation import validate_scan_findings
from siorf.reporting import ReportGenerator
from siorf.reporting.workbench_export import build_workbench_bundle, bundle_to_markdown
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)


async def run_workbench_pipeline(
    scan_id: str,
    findings: List[Dict[str, Any]],
    scan_info_base: Optional[Dict[str, Any]] = None,
    *,
    include_report: bool = True,
    report_format: str = "html",
    orchestrator_config: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    t0 = time.time()
    stages: List[Dict[str, Any]] = []
    scan_info_base = dict(scan_info_base or {})

    stages.append(
        {
            "name": "static_analyzer",
            "status": "completed",
            "detail": {
                "findings_count": len(findings),
                "note": "Persisted scan findings as static analysis input.",
            },
        }
    )

    graph = build_attack_graph(scan_id, findings)
    stages.append(
        {
            "name": "correlation_engine",
            "status": "completed",
            "detail": {
                "nodes": len(graph.get("nodes", [])),
                "edges": len(graph.get("edges", [])),
                "suggested_chains": len(graph.get("suggested_chains", [])),
            },
        }
    )

    exploits = ExploitEngineService().generate_for_scan(scan_id, findings)
    stages.append(
        {
            "name": "exploit_engine",
            "status": "completed",
            "detail": {"exploit_templates": exploits.get("count", 0)},
        }
    )

    stages.append(
        {
            "name": "runtime_engine",
            "status": "skipped",
            "detail": {
                "reason": "Use WebSocket /ws/workbench/runtime with Frida on an authorized device.",
            },
        }
    )

    validations = await validate_scan_findings(findings)
    verified = sum(1 for v in validations if v.get("status") == "VERIFIED")
    stages.append(
        {
            "name": "validation_engine",
            "status": "completed",
            "detail": {"verified": verified, "total": len(validations)},
        }
    )

    bundle = build_workbench_bundle(scan_id, exploits, graph, validations, None)
    markdown = bundle_to_markdown(bundle)

    report_preview: Optional[str] = None
    report_error: Optional[str] = None
    if include_report:
        try:
            rg_config = (orchestrator_config or {}).get("reporting", {})
            gen = ReportGenerator(config=rg_config)
            scan_info = {
                **scan_info_base,
                "workbench_markdown": markdown,
                "workbench_bundle": bundle,
            }
            fmt = report_format if report_format in ("html", "json", "markdown", "text", "pdf") else "html"
            report_preview = gen.generate(
                findings=list(findings),
                pocs=None,
                scan_info=scan_info,
                format_type=fmt,
            )
        except Exception as exc:  # noqa: BLE001
            logger.error("Pipeline report failed: %s", exc, exc_info=True)
            report_error = str(exc)
        stages.append(
            {
                "name": "report_generator",
                "status": "completed" if report_preview else "failed",
                "detail": {
                    "format": report_format,
                    "chars": len(report_preview or ""),
                    "error": report_error,
                },
            }
        )
    else:
        stages.append(
            {
                "name": "report_generator",
                "status": "skipped",
                "detail": {"reason": "include_report=false"},
            }
        )

    return {
        "version": 1,
        "scan_id": scan_id,
        "elapsed_seconds": round(time.time() - t0, 3),
        "stages": stages,
        "bundle": bundle,
        "markdown": markdown,
        "report": report_preview,
        "report_error": report_error,
    }
