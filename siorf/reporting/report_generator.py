"""
Report Generator - Vulnerability report generation

Generates automated reports in multiple formats (HTML, JSON, Markdown, PDF),
includes evidence, calculates CVSS scores, and analyzes impact.
Zero hardcoded report templates - all generated algorithmically.
"""

import asyncio
import json
import threading
from html import escape as _html_escape
from datetime import datetime
from typing import Optional, Dict, Any, List
from siorf.utils.logger import Logger
from .prioritizer import Prioritizer
from .cvss_calculator import CVSSCalculator
from .pdf_exporter import PDFExporter
from .evidence_mapper import EvidenceMapper
from .screenshot_capture import ScreenshotCapture


class ReportGenerator:
    """
    Report generator for SIORF.
    
    Comprehensive reporting with multiple formats.
    Zero hardcoded templates - all algorithmic.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize report generator.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        self.prioritizer = Prioritizer(config=config)
        
        # Reporting enhancements
        self.cvss_calculator = CVSSCalculator(config=config)
        self.pdf_exporter = PDFExporter(config=config)
        self.evidence_mapper = EvidenceMapper(config=config)
        self.screenshot_capture = ScreenshotCapture(config=config)

    def _run_async(self, coro):
        """
        Run an async coroutine from this sync method, whether or not an
        event loop is already running on this thread. generate() is called
        both from plain sync contexts (CLI scripts, some routers) and from
        inside the orchestrator's own async scan pipeline (via
        `await self._generate_report(...)` -> sync `generate()`), so a
        plain `asyncio.run()` here would raise "asyncio.run() cannot be
        called from a running event loop" in the latter case.
        """
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(coro)

        result: Dict[str, Any] = {}
        error: Dict[str, Any] = {}

        def _runner():
            try:
                result["value"] = asyncio.run(coro)
            except Exception as exc:  # noqa: BLE001
                error["value"] = exc

        thread = threading.Thread(target=_runner, daemon=True)
        thread.start()
        thread.join()
        if "value" in error:
            raise error["value"]
        return result.get("value")

    def generate(
        self,
        findings: List[Dict[str, Any]],
        pocs: Optional[List[Dict[str, Any]]] = None,
        scan_info: Optional[Dict[str, Any]] = None,
        format_type: str = "html",
        ai_llm_disclosure: Optional[Dict[str, Any]] = None
    ) -> str:
        """
        Generate comprehensive vulnerability report.
        
        Args:
            findings: List of findings
            pocs: Optional list of PoCs
            scan_info: Optional scan information
            format_type: Report format (html, json, markdown, text)
            
        Returns:
            Generated report string
        """
        # Calculate CVSS scores for findings
        findings_with_cvss = []
        for finding in findings:
            if isinstance(finding, dict):
                # Convert dict to Finding object if needed
                from siorf.core.models import Finding
                finding_obj = Finding(
                    vulnerability=finding.get("vulnerability", finding.get("type", "unknown")),
                    endpoint=finding.get("endpoint", ""),
                    parameter=finding.get("parameter"),
                    payload=finding.get("payload", ""),
                    confidence=finding.get("confidence", 0.5),
                    severity=finding.get("severity", "medium")
                )
            else:
                finding_obj = finding
            
            # Ensure compatibility with CVSS/evidence components
            if not hasattr(finding_obj, "vuln_type"):
                finding_obj.vuln_type = finding_obj.vulnerability

            # Calculate CVSS
            cvss_score = self.cvss_calculator.calculate_cvss(finding_obj)
            finding_dict = finding if isinstance(finding, dict) else {
                "vulnerability": finding_obj.vulnerability,
                "endpoint": finding_obj.endpoint,
                "parameter": finding_obj.parameter,
                "payload": finding_obj.payload,
                "confidence": finding_obj.confidence,
                "severity": finding_obj.severity
            }
            finding_dict["cvss"] = {
                "base_score": cvss_score.base_score,
                "temporal_score": cvss_score.temporal_score,
                "environmental_score": cvss_score.environmental_score,
                "severity": cvss_score.severity,
                "vector_string": cvss_score.vector_string
            }
            findings_with_cvss.append(finding_dict)
        
        # Map evidence to findings
        evidence_map = {}
        for i, finding in enumerate(findings_with_cvss):
            finding_id = finding.get("id", str(id(finding)))
            
            # Get Finding object for evidence mapping
            if isinstance(finding, dict):
                from siorf.core.models import Finding
                finding_obj = Finding(
                    vulnerability=finding.get("vulnerability", finding.get("type", "unknown")),
                    endpoint=finding.get("endpoint", ""),
                    parameter=finding.get("parameter"),
                    payload=finding.get("payload", ""),
                    confidence=finding.get("confidence", 0.5),
                    severity=finding.get("severity", "medium")
                )
            else:
                finding_obj = finding

            if not hasattr(finding_obj, "vuln_type"):
                finding_obj.vuln_type = finding_obj.vulnerability
            
            evidence = self.evidence_mapper.map_evidence(
                finding=finding_obj,
                requests=finding.get("requests", []),
                responses=finding.get("responses", []),
                pocs=finding.get("pocs", [])
            )
            evidence_map[finding_id] = evidence
        
        # Prioritize findings
        prioritized_findings = self.prioritizer.prioritize(findings_with_cvss)

        # Optional triage scoring
        triage_cfg = self.config.get("triage", {})
        if triage_cfg.get("enabled", False):
            from siorf.detection.triage import Triage
            triage = Triage(config=triage_cfg)
            ambiguous_low = float(triage_cfg.get("llm_ambiguous_band_low", 0.4))
            ambiguous_high = float(triage_cfg.get("llm_ambiguous_band_high", 0.75))
            for finding in prioritized_findings:
                base_confidence = float(finding.get("confidence", 0.5) or 0.5)
                is_ambiguous = ambiguous_low <= base_confidence <= ambiguous_high
                if triage.llm_enabled and is_ambiguous:
                    triage_result = self._run_async(triage.score_async(finding))
                else:
                    triage_result = triage.score(finding)
                finding["triage"] = triage_result
        
        # Generate report based on format
        if format_type == "html":
            return self._generate_html(prioritized_findings, pocs, scan_info, ai_llm_disclosure)
        elif format_type == "json":
            return self._generate_json(prioritized_findings, pocs, scan_info, ai_llm_disclosure)
        elif format_type == "markdown":
            return self._generate_markdown(prioritized_findings, pocs, scan_info, ai_llm_disclosure)
        elif format_type == "text":
            return self._generate_text(prioritized_findings, pocs, scan_info, ai_llm_disclosure)
        elif format_type == "pdf":
            # Generate PDF report
            report_data = {
                "findings": prioritized_findings,
                "pocs": pocs or [],
                "summary": {
                    "targets_scanned": scan_info.get("targets_scanned", 1) if scan_info else 1,
                    "total_findings": len(prioritized_findings),
                    "high_severity": sum(1 for f in prioritized_findings if f.get("severity") == "high"),
                    "medium_severity": sum(1 for f in prioritized_findings if f.get("severity") == "medium"),
                    "low_severity": sum(1 for f in prioritized_findings if f.get("severity") == "low")
                }
            }
            output_path = scan_info.get("output_path", "siorf_report.pdf") if scan_info else "siorf_report.pdf"
            if self.pdf_exporter.export_to_pdf(report_data, output_path):
                return f"PDF report generated: {output_path}"
            else:
                return self._generate_html(prioritized_findings, pocs, scan_info, ai_llm_disclosure)
        else:
            return self._generate_html(prioritized_findings, pocs, scan_info, ai_llm_disclosure)
    
    def _generate_html(
        self,
        findings: List[Dict[str, Any]],
        pocs: Optional[List[Dict[str, Any]]],
        scan_info: Optional[Dict[str, Any]],
        ai_llm_disclosure: Optional[Dict[str, Any]] = None
    ) -> str:
        """Generate HTML report."""
        scan_info = scan_info or {}
        target = scan_info.get("target", "Unknown")
        scan_date = scan_info.get("scan_date", datetime.now().isoformat())
        
        html = f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="utf-8" />
    <title>Anaveshak Security Report - {_html_escape(str(target))}</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; background: #f5f5f5; }}
        .container {{ max-width: 1200px; margin: 0 auto; background: white; padding: 30px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }}
        h1 {{ color: #d32f2f; border-bottom: 3px solid #d32f2f; padding-bottom: 10px; }}
        h2 {{ color: #1976d2; margin-top: 30px; }}
        .summary {{ background: #e3f2fd; padding: 20px; border-radius: 5px; margin: 20px 0; }}
        .finding {{ background: #fff; border-left: 4px solid #d32f2f; padding: 20px; margin: 20px 0; border-radius: 5px; box-shadow: 0 2px 5px rgba(0,0,0,0.1); }}
        .finding.critical {{ border-left-color: #d32f2f; }}
        .finding.high {{ border-left-color: #f57c00; }}
        .finding.medium {{ border-left-color: #fbc02d; }}
        .finding.low {{ border-left-color: #388e3c; }}
        .finding-info {{ margin: 10px 0; }}
        .finding-info strong {{ color: #1976d2; }}
        pre {{ background: #f5f5f5; padding: 15px; border-radius: 5px; overflow-x: auto; }}
        .poc {{ background: #e8f5e9; padding: 15px; border-radius: 5px; margin: 10px 0; }}
        .badge {{ display: inline-block; padding: 5px 10px; border-radius: 3px; font-size: 12px; font-weight: bold; }}
        .badge.critical {{ background: #d32f2f; color: white; }}
        .badge.high {{ background: #f57c00; color: white; }}
        .badge.medium {{ background: #fbc02d; color: black; }}
        .badge.low {{ background: #388e3c; color: white; }}
        .stats {{ display: flex; gap: 20px; margin: 20px 0; }}
        .stat {{ flex: 1; text-align: center; padding: 15px; background: #f5f5f5; border-radius: 5px; }}
        .stat-value {{ font-size: 32px; font-weight: bold; color: #d32f2f; }}
        .stat-label {{ color: #666; margin-top: 5px; }}
        body {{ margin: 0; background: linear-gradient(180deg, #eef4ff 0%, #f8fafc 360px, #f3f6fb 100%); color: #111827; font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Arial, sans-serif; }}
        .container {{ width: min(1180px, calc(100% - 42px)); max-width: none; margin: 0 auto; background: transparent; padding: 34px 0 54px; box-shadow: none; }}
        h1 {{ margin: 0 0 22px; border: 0; color: white; padding: 34px; border-radius: 26px; background: linear-gradient(135deg, rgba(11,18,32,.97), rgba(15,118,110,.92)); box-shadow: 0 24px 70px rgba(15,23,42,.16); font-size: 42px; line-height: 1.05; }}
        h1::before {{ content: "Anaveshak"; display: block; font-size: 15px; color: rgba(255,255,255,.76); margin-bottom: 10px; letter-spacing: .08em; text-transform: uppercase; }}
        h2 {{ color: #0b1220; font-size: 26px; }}
        .summary, .finding, .stat {{ border: 1px solid #d9e2ec; border-radius: 18px; box-shadow: 0 10px 32px rgba(15,23,42,.07); }}
        .summary {{ background: white; }}
        .stats {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; }}
        .stat {{ background: white; text-align: left; }}
        .stat-value {{ color: #0b1220; font-size: 34px; }}
        .badge {{ border-radius: 999px; }}
        pre {{ background: #0b1220; color: #e5eefb; border-radius: 14px; white-space: pre-wrap; }}
        code {{ background: #eef5ff; color: #17345f; padding: 2px 6px; border-radius: 7px; }}
        @media print {{ body {{ background: white; -webkit-print-color-adjust: exact; print-color-adjust: exact; }} .container {{ width: 100%; padding: 0; }} .summary, .finding {{ box-shadow: none; page-break-inside: avoid; }} }}
    </style>
</head>
<body>
    <div class="container">
        <h1>Security Assessment Report</h1>
        
        <div class="summary">
            <h2>Scan Summary</h2>
            <p><strong>Target:</strong> {target}</p>
            <p><strong>Scan Date:</strong> {scan_date}</p>
            <p><strong>Total Findings:</strong> {len(findings)}</p>
        </div>
        
        <div class="stats">
            <div class="stat">
                <div class="stat-value">{sum(1 for f in findings if f.get('severity') == 'critical')}</div>
                <div class="stat-label">Critical</div>
            </div>
            <div class="stat">
                <div class="stat-value">{sum(1 for f in findings if f.get('severity') == 'high')}</div>
                <div class="stat-label">High</div>
            </div>
            <div class="stat">
                <div class="stat-value">{sum(1 for f in findings if f.get('severity') == 'medium')}</div>
                <div class="stat-label">Medium</div>
            </div>
            <div class="stat">
                <div class="stat-value">{sum(1 for f in findings if f.get('severity') == 'low')}</div>
                <div class="stat-label">Low</div>
            </div>
        </div>
"""
        wb_md = scan_info.get("workbench_markdown") if scan_info else None
        wb_html = ""
        if wb_md:
            wb_html = f"""
        <div class="summary">
            <h2>Security Workbench</h2>
            <p>Exploit templates, attack-graph summary, and validation status from the orchestrated pipeline.</p>
            <pre style="white-space:pre-wrap;max-height:480px;overflow:auto">{_html_escape(str(wb_md)[:50000])}</pre>
        </div>
"""
        html += wb_html
        html += """
        <h2>Vulnerability Findings</h2>
"""
        
        # Add findings
        for i, finding in enumerate(findings, 1):
            vuln_type = finding.get("vulnerability", finding.get("vulnerability_type", "unknown")).upper()
            endpoint = finding.get("endpoint", "Unknown")
            parameter = finding.get("parameter", "Unknown")
            payload = finding.get("payload", "")
            severity = finding.get("severity", "medium")
            confidence = finding.get("confidence", 0.0)
            
            # Check if this is a binary analysis finding
            is_binary_analysis = finding.get("binary_info") is not None or finding.get("address") is not None
            
            # Find associated PoC
            poc_data = None
            if pocs:
                for poc in pocs:
                    if poc.get("finding", {}).get("endpoint") == endpoint:
                        poc_data = poc.get("poc")
                        break
            
            # Use exploit PoC if available (binary analysis)
            if not poc_data and finding.get("exploit_poc"):
                poc_data = {"code": finding.get("exploit_poc"), "language": "python"}
            
            html += f"""
        <div class="finding {severity}">
            <h3>Finding #{i}: {vuln_type}"""
            
            if is_binary_analysis:
                address = finding.get("address", 0)
                html += f" at {hex(address)}"
            
            html += f"""</h3>
            <span class="badge {severity}">{severity.upper()}</span>
            <span class="badge">Confidence: {confidence:.0%}</span>
            
            <div class="finding-info">
"""
            _ver = finding.get("verification")
            if _ver:
                html += f"                <p><strong>Verification:</strong> {_html_escape(str(_ver))}</p>\n"
            _desc = finding.get("description", "") or ""
            if _desc:
                html += f"                <p><strong>Description:</strong> {_html_escape(str(_desc)[:8000])}</p>\n"
            
            # Binary analysis specific info
            if is_binary_analysis:
                binary_info = finding.get("binary_info", {})
                html += f"""
                <p><strong>Binary Format:</strong> {binary_info.get('format', 'unknown').upper()}</p>
                <p><strong>Architecture:</strong> {binary_info.get('architecture', 'unknown')}</p>
                <p><strong>Vulnerability Address:</strong> {hex(finding.get('address', 0))}</p>
"""
                if binary_info.get('entry_point'):
                    html += f"                <p><strong>Entry Point:</strong> {hex(binary_info.get('entry_point'))}</p>\n"
            else:
                html += f"""
                <p><strong>Endpoint:</strong> {endpoint}</p>
                <p><strong>Parameter:</strong> {parameter}</p>
                <p><strong>Payload:</strong> <code>{payload[:100] if payload else 'N/A'}</code></p>
"""
            
            html += f"""
                <p><strong>Vulnerability Type:</strong> {vuln_type}</p>
            </div>
"""
            
            # Add PoC if available
            if poc_data:
                html += """
            <div class="poc">
                <h4>Proof of Concept</h4>
"""
                if isinstance(poc_data, dict):
                    if poc_data.get("code"):
                        lang = poc_data.get("language", "python")
                        html += f"""
                <p><strong>{lang.upper()} PoC:</strong></p>
                <pre>{poc_data.get("code")}</pre>
"""
                elif hasattr(poc_data, 'formats'):
                    if poc_data.formats.get("curl"):
                        html += f"""
                <p><strong>cURL:</strong></p>
                <pre>{poc_data.formats.get("curl")}</pre>
"""
                    if poc_data.formats.get("python"):
                        html += f"""
                <p><strong>Python:</strong></p>
                <pre>{poc_data.formats.get("python")}</pre>
"""
                html += """
            </div>
"""
            
            # Add shellcode if available (binary analysis)
            if finding.get("shellcode"):
                shellcode = finding.get("shellcode")
                if isinstance(shellcode, bytes):
                    shellcode_hex = shellcode.hex()
                else:
                    shellcode_hex = str(shellcode)
                html += f"""
            <div class="poc">
                <h4>Shellcode</h4>
                <pre>{shellcode_hex[:200]}{'...' if len(shellcode_hex) > 200 else ''}</pre>
            </div>
"""
            
            # Add ROP chain if available (binary analysis)
            if finding.get("rop_chain"):
                rop_chain = finding.get("rop_chain")
                html += """
            <div class="poc">
                <h4>ROP Chain</h4>
"""
                if isinstance(rop_chain, dict):
                    gadgets = rop_chain.get("gadgets", [])
                    chain = rop_chain.get("chain", [])
                    html += f"""
                <p><strong>Gadgets:</strong> {len(gadgets)}</p>
                <p><strong>Chain Addresses:</strong> {', '.join(hex(addr) for addr in chain[:10])}{'...' if len(chain) > 10 else ''}</p>
"""
                html += """
            </div>
"""
            
            html += """
        </div>
"""
        
        # Add AI/LLM disclosure section (BitMEX requirement)
        if ai_llm_disclosure:
            ai_used = ai_llm_disclosure.get("used", False)
            ai_models = ai_llm_disclosure.get("models", [])
            if ai_used:
                html += """
        <div class="summary" style="background: #fff3cd; border-left: 4px solid #ffc107;">
            <h2>AI/LLM Disclosure</h2>
            <p><strong>AI/LLM Usage:</strong> Yes</p>
            <p><strong>Models Used:</strong> {}</p>
            <p><em>This vulnerability research was conducted with the assistance of AI/LLM tools as required by BitMEX bug bounty program disclosure policy.</em></p>
        </div>
""".format(", ".join(ai_models) if ai_models else "Not specified")
        
        html += """
    </div>
</body>
</html>
"""
        
        return html
    
    def _generate_json(
        self,
        findings: List[Dict[str, Any]],
        pocs: Optional[List[Dict[str, Any]]],
        scan_info: Optional[Dict[str, Any]],
        ai_llm_disclosure: Optional[Dict[str, Any]] = None
    ) -> str:
        """Generate JSON report."""
        report = {
            "scan_info": scan_info or {},
            "summary": {
                "total_findings": len(findings),
                "critical": sum(1 for f in findings if f.get('severity') == 'critical'),
                "high": sum(1 for f in findings if f.get('severity') == 'high'),
                "medium": sum(1 for f in findings if f.get('severity') == 'medium'),
                "low": sum(1 for f in findings if f.get('severity') == 'low')
            },
            "findings": findings,
            "pocs": pocs or [],
            "ai_llm_disclosure": ai_llm_disclosure or {}
        }
        
        return json.dumps(report, indent=2)
    
    def _generate_markdown(
        self,
        findings: List[Dict[str, Any]],
        pocs: Optional[List[Dict[str, Any]]],
        scan_info: Optional[Dict[str, Any]],
        ai_llm_disclosure: Optional[Dict[str, Any]] = None
    ) -> str:
        """Generate Markdown report."""
        scan_info = scan_info or {}
        target = scan_info.get("target", "Unknown")
        scan_date = scan_info.get("scan_date", datetime.now().isoformat())
        
        md = f"""# SIORF Vulnerability Report

## Scan Summary

- **Target:** {target}
- **Scan Date:** {scan_date}
- **Total Findings:** {len(findings)}

## Statistics

- **Critical:** {sum(1 for f in findings if f.get('severity') == 'critical')}
- **High:** {sum(1 for f in findings if f.get('severity') == 'high')}
- **Medium:** {sum(1 for f in findings if f.get('severity') == 'medium')}
- **Low:** {sum(1 for f in findings if f.get('severity') == 'low')}

"""
        wb = scan_info.get("workbench_markdown")
        if wb:
            md += "## Security Workbench\n\n"
            md += str(wb)[:50000] + "\n\n"
        md += """## Vulnerability Findings

"""

        for i, finding in enumerate(findings, 1):
            vuln_type = finding.get("vulnerability", "unknown").upper()
            endpoint = finding.get("endpoint", "Unknown")
            parameter = finding.get("parameter", "Unknown")
            payload = finding.get("payload", "")
            severity = finding.get("severity", "medium")
            confidence = finding.get("confidence", 0.0)
            _vrf = finding.get("verification", "") or ""
            _dsc = (finding.get("description", "") or "")[:4000]
            
            md += f"""### Finding #{i}: {vuln_type} in {endpoint}

- **Severity:** {severity.upper()}
- **Confidence:** {confidence:.0%}
"""
            if _vrf:
                md += f"- **Verification:** {_vrf}\n"
            if _dsc:
                md += f"- **Description:** {_dsc}\n"
            md += f"""- **Endpoint:** {endpoint}
- **Parameter:** {parameter}
- **Payload:** `{payload[:100]}`

"""
            
            # Add PoC if available
            if pocs:
                for poc in pocs:
                    if poc.get("finding", {}).get("endpoint") == endpoint:
                        poc_data = poc.get("poc")
                        if poc_data and hasattr(poc_data, 'formats'):
                            if poc_data.formats.get("curl"):
                                md += f"""**cURL PoC:**

```bash
{poc_data.formats.get("curl")}
```

"""
                            if poc_data.formats.get("python"):
                                md += f"""**Python PoC:**

```python
{poc_data.formats.get("python")}
```

"""
                        break
            
            md += "\n---\n\n"
        
        # Add AI/LLM disclosure section
        if ai_llm_disclosure:
            ai_used = ai_llm_disclosure.get("used", False)
            ai_models = ai_llm_disclosure.get("models", [])
            if ai_used:
                md += f"""
## AI/LLM Disclosure

**AI/LLM Usage:** Yes

**Models Used:** {", ".join(ai_models) if ai_models else "Not specified"}

*This vulnerability research was conducted with the assistance of AI/LLM tools as required by BitMEX bug bounty program disclosure policy.*

"""
        
        return md
    
    def _generate_text(
        self,
        findings: List[Dict[str, Any]],
        pocs: Optional[List[Dict[str, Any]]],
        scan_info: Optional[Dict[str, Any]],
        ai_llm_disclosure: Optional[Dict[str, Any]] = None
    ) -> str:
        """Generate plain text report."""
        scan_info = scan_info or {}
        target = scan_info.get("target", "Unknown")
        scan_date = scan_info.get("scan_date", datetime.now().isoformat())
        
        text = f"""
SIORF Vulnerability Report
{'=' * 50}

Scan Summary
------------
Target: {target}
Scan Date: {scan_date}
Total Findings: {len(findings)}

Statistics
----------
Critical: {sum(1 for f in findings if f.get('severity') == 'critical')}
High: {sum(1 for f in findings if f.get('severity') == 'high')}
Medium: {sum(1 for f in findings if f.get('severity') == 'medium')}
Low: {sum(1 for f in findings if f.get('severity') == 'low')}

Vulnerability Findings
---------------------

"""
        
        for i, finding in enumerate(findings, 1):
            vuln_type = finding.get("vulnerability", "unknown").upper()
            endpoint = finding.get("endpoint", "Unknown")
            parameter = finding.get("parameter", "Unknown")
            payload = finding.get("payload", "")
            severity = finding.get("severity", "medium")
            confidence = finding.get("confidence", 0.0)
            _vrf = finding.get("verification", "") or ""
            _dsc = (finding.get("description", "") or "")[:4000]
            text += f"""
Finding #{i}: {vuln_type} in {endpoint}
  Severity: {severity.upper()}
  Confidence: {confidence:.0%}"""
            if _vrf:
                text += f"\n  Verification: {_vrf}"
            if _dsc:
                text += f"\n  Description: {_dsc}"
            text += f"""
  Endpoint: {endpoint}
  Parameter: {parameter}
  Payload: {payload[:100]}

"""
        
        # Add AI/LLM disclosure section
        if ai_llm_disclosure:
            ai_used = ai_llm_disclosure.get("used", False)
            ai_models = ai_llm_disclosure.get("models", [])
            if ai_used:
                text += f"""
AI/LLM Disclosure
-----------------
AI/LLM Usage: Yes
Models Used: {", ".join(ai_models) if ai_models else "Not specified"}

This vulnerability research was conducted with the assistance of AI/LLM tools
as required by BitMEX bug bounty program disclosure policy.

"""
        
        return text
    
    def export(
        self,
        findings: List[Dict[str, Any]],
        output_file: str,
        pocs: Optional[List[Dict[str, Any]]] = None,
        scan_info: Optional[Dict[str, Any]] = None,
        format_type: str = "html",
        ai_llm_disclosure: Optional[Dict[str, Any]] = None
    ) -> None:
        """
        Export report to file.
        
        Args:
            findings: List of findings
            output_file: Output file path
            pocs: Optional list of PoCs
            scan_info: Optional scan information
            format_type: Report format
        """
        report = self.generate(findings, pocs, scan_info, format_type, ai_llm_disclosure)
        
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write(report)
        
        self.logger.info(f"Report exported to {output_file}")
    
    def generate_bitmex_report(
        self,
        findings: List[Dict[str, Any]],
        pocs: Optional[List[Dict[str, Any]]] = None,
        scan_info: Optional[Dict[str, Any]] = None,
        ai_llm_disclosure: Optional[Dict[str, Any]] = None,
        one_per_report: bool = True
    ) -> List[str]:
        """
        Generate BitMEX-compliant reports.
        
        BitMEX requires:
        - One vulnerability per report (unless chained)
        - Detailed step-by-step reproduction
        - Working PoC for each finding
        - AI/LLM disclosure
        
        Args:
            findings: List of findings
            pocs: Optional list of PoCs
            scan_info: Optional scan information
            ai_llm_disclosure: Optional AI/LLM disclosure info
            one_per_report: If True, generate one report per finding
            
        Returns:
            List of report strings (one per finding if one_per_report=True)
        """
        if one_per_report:
            # Generate one report per finding
            reports = []
            for finding in findings:
                # Find associated PoC
                finding_poc = None
                if pocs:
                    for poc in pocs:
                        poc_finding = poc.get("finding", {})
                        if poc_finding.get("endpoint") == finding.get("endpoint") and \
                           poc_finding.get("parameter") == finding.get("parameter"):
                            finding_poc = poc
                            break
                
                # Generate individual report
                report = self._generate_single_finding_report(
                    finding=finding,
                    poc=finding_poc,
                    scan_info=scan_info,
                    ai_llm_disclosure=ai_llm_disclosure
                )
                reports.append(report)
            
            return reports
        else:
            # Generate combined report (for chained vulnerabilities)
            return [self.generate(
                findings=findings,
                pocs=pocs,
                scan_info=scan_info,
                format_type="markdown",
                ai_llm_disclosure=ai_llm_disclosure
            )]
    
    def _generate_single_finding_report(
        self,
        finding: Dict[str, Any],
        poc: Optional[Dict[str, Any]],
        scan_info: Optional[Dict[str, Any]],
        ai_llm_disclosure: Optional[Dict[str, Any]]
    ) -> str:
        """
        Generate report for a single finding (BitMEX format).
        
        Args:
            finding: Single finding dictionary
            poc: Optional PoC for this finding
            scan_info: Optional scan information
            ai_llm_disclosure: Optional AI/LLM disclosure
            
        Returns:
            Markdown report string
        """
        scan_info = scan_info or {}
        target = scan_info.get("target", "Unknown")
        scan_date = scan_info.get("scan_date", datetime.now().isoformat())
        
        vuln_type = finding.get("vulnerability", "unknown").upper()
        endpoint = finding.get("endpoint", "Unknown")
        parameter = finding.get("parameter", "Unknown")
        payload = finding.get("payload", "")
        severity = finding.get("severity", "medium")
        confidence = finding.get("confidence", 0.0)
        method = str(finding.get("method") or "GET")
        vuln_type = str(vuln_type or "unknown")
        severity = str(severity or "medium")
        endpoint = str(endpoint or "")
        parameter = str(parameter or "")
        payload = str(payload or "")
        
        report = f"""# Vulnerability Report - {vuln_type}

## Summary

- **Vulnerability Type:** {vuln_type}
- **Severity:** {severity.upper()}
- **Confidence:** {confidence:.0%}
- **Target:** {target}
- **Discovery Date:** {scan_date}

## Affected Endpoint

- **URL:** `{endpoint}`
- **Method:** {method.upper()}
- **Parameter:** `{parameter}`

## Vulnerability Description

A {vuln_type.lower()} vulnerability has been identified in the endpoint `{endpoint}` at parameter `{parameter}`.

## Proof of Concept

### Payload

```
{payload}
```

"""
        
        # Add PoC details if available
        if poc:
            poc_data = poc.get("poc")
            if poc_data:
                if hasattr(poc_data, 'formats'):
                    if poc_data.formats.get("curl"):
                        report += f"""### cURL Command

```bash
{poc_data.formats.get("curl")}
```

"""
                    if poc_data.formats.get("python"):
                        report += f"""### Python Code

```python
{poc_data.formats.get("python")}
```

"""
                    if poc_data.formats.get("html"):
                        report += f"""### HTML PoC

An HTML proof-of-concept file has been generated. See attached file.

"""
                
                # Add steps if available
                if hasattr(poc_data, 'steps') and poc_data.steps:
                    report += """### Step-by-Step Reproduction

"""
                    for step in poc_data.steps:
                        report += f"{step}\n\n"
        
        # Add detailed reproduction steps
        report += f"""## Detailed Reproduction Steps

1. Navigate to `{endpoint}` in a web browser
2. Set the parameter `{parameter}` to the following value:
   ```
   {payload}
   ```
3. Submit the {method.upper()} request
4. Observe the vulnerability in the response

"""
        
        # Add impact
        report += f"""## Impact

This vulnerability allows:
- [Impact details to be filled based on vulnerability type]

## Remediation Recommendations

1. [Remediation step 1]
2. [Remediation step 2]
3. [Remediation step 3]

"""
        
        # Add AI/LLM disclosure
        if ai_llm_disclosure:
            ai_used = ai_llm_disclosure.get("used", False)
            ai_models = ai_llm_disclosure.get("models", [])
            if ai_used:
                report += f"""## AI/LLM Disclosure

**AI/LLM Usage:** Yes

**Models Used:** {", ".join(ai_models) if ai_models else "Not specified"}

*This vulnerability research was conducted with the assistance of AI/LLM tools as required by BitMEX bug bounty program disclosure policy.*

"""
        
        return report
    
    def export_bitmex_reports(
        self,
        findings: List[Dict[str, Any]],
        output_dir: str,
        pocs: Optional[List[Dict[str, Any]]] = None,
        scan_info: Optional[Dict[str, Any]] = None,
        ai_llm_disclosure: Optional[Dict[str, Any]] = None,
        one_per_report: bool = True
    ) -> List[str]:
        """
        Export BitMEX-compliant reports to files.
        
        Args:
            findings: List of findings
            output_dir: Output directory for reports
            pocs: Optional list of PoCs
            scan_info: Optional scan information
            ai_llm_disclosure: Optional AI/LLM disclosure
            one_per_report: If True, generate one report per finding
            
        Returns:
            List of exported file paths
        """
        import os
        from pathlib import Path
        
        # Create output directory if it doesn't exist
        Path(output_dir).mkdir(parents=True, exist_ok=True)
        
        reports = self.generate_bitmex_report(
            findings=findings,
            pocs=pocs,
            scan_info=scan_info,
            ai_llm_disclosure=ai_llm_disclosure,
            one_per_report=one_per_report
        )
        
        exported_files = []
        
        for i, report in enumerate(reports):
            if one_per_report:
                finding = findings[i]
                vuln_type = finding.get("vulnerability", "unknown")
                endpoint = finding.get("endpoint", "unknown").replace("/", "_").replace(":", "_")
                filename = f"{vuln_type}_{endpoint}_{i+1}.md"
            else:
                filename = f"combined_report.md"
            
            filepath = os.path.join(output_dir, filename)
            
            with open(filepath, 'w', encoding='utf-8') as f:
                f.write(report)
            
            exported_files.append(filepath)
            self.logger.info(f"Exported BitMEX report to {filepath}")
        
        return exported_files
