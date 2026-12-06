"""
Formatter - Report format conversion

Converts reports between formats, pretty printing, and template rendering.
"""

import json
from typing import Optional, Dict, Any
from siorf.utils.logger import Logger


class Formatter:
    """
    Formatter for SIORF reports.
    
    Multiple format support with template-based rendering.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """Initialize formatter."""
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
    
    def format(self, report: Dict[str, Any], format_type: str) -> str:
        """
        Format report to requested format type.
        """
        fmt = (format_type or "json").lower()

        if fmt in ("json", "application/json"):
            return json.dumps(report, indent=2, ensure_ascii=True)

        if fmt in ("markdown", "md", "text/markdown"):
            return self._to_markdown(report)

        if fmt in ("html", "text/html"):
            markdown = self._to_markdown(report)
            escaped = markdown.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            return f"<pre>{escaped}</pre>"

        if fmt in ("text", "txt", "plain", "text/plain"):
            return self._to_markdown(report)

        self.logger.warning(f"Unknown format type '{format_type}', defaulting to JSON")
        return json.dumps(report, indent=2, ensure_ascii=True)

    def _to_markdown(self, report: Dict[str, Any]) -> str:
        lines = []
        title = report.get("title") or report.get("summary", {}).get("title") or "Scan Report"
        lines.append(f"# {title}")

        summary = report.get("summary", {})
        if summary:
            lines.append("")
            lines.append("## Summary")
            for key, value in summary.items():
                lines.append(f"- {key}: {value}")

        findings = report.get("findings", []) or report.get("vulnerabilities", [])
        if findings:
            lines.append("")
            lines.append("## Findings")
            for idx, finding in enumerate(findings, start=1):
                title = finding.get("title") or finding.get("vulnerability") or finding.get("type") or f"Finding {idx}"
                lines.append(f"{idx}. {title}")
                details = []
                for key in ("severity", "confidence", "verification", "endpoint", "parameter", "payload"):
                    if key in finding and finding.get(key) is not None and finding.get(key) != "":
                        details.append(f"{key}: {finding.get(key)}")
                if details:
                    lines.append(f"   - " + "; ".join(details))

        return "\n".join(lines) + "\n"

