"""
Code Audit PDF Exporter - Builds a downloadable report from a completed audit.

Mirrors siorf/reporting/pdf_exporter.py's optional-reportlab-with-fallback
pattern: if reportlab isn't installed, falls back to a plain Markdown byte
string instead of failing the request.
"""

import io
from datetime import datetime
from typing import Any, Dict, Tuple

from siorf.utils.logger import Logger


class CodeAuditPDFExporter:
    """Builds a PDF (or Markdown fallback) report for a completed code audit."""

    def __init__(self) -> None:
        self.logger = Logger.get_logger(__name__)

        try:
            from reportlab.lib.pagesizes import letter
            from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
            from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
            from reportlab.lib import colors
            from reportlab.lib.units import inch

            self.reportlab_available = True
            self.letter = letter
            self.getSampleStyleSheet = getSampleStyleSheet
            self.SimpleDocTemplate = SimpleDocTemplate
            self.Paragraph = Paragraph
            self.Spacer = Spacer
            self.Table = Table
            self.TableStyle = TableStyle
            self.colors = colors
            self.inch = inch
            self.ParagraphStyle = ParagraphStyle
        except ImportError:
            self.reportlab_available = False
            self.logger.warning("reportlab not available, code audit PDF export will use Markdown fallback")

    def build_report(self, audit: Dict[str, Any]) -> Tuple[bytes, str, str]:
        """
        Returns (content_bytes, media_type, file_extension).
        """
        if self.reportlab_available:
            try:
                return self._build_pdf(audit), "application/pdf", "pdf"
            except Exception as exc:  # noqa: BLE001
                self.logger.error("PDF export failed, falling back to Markdown: %s", exc)

        return self._build_markdown(audit), "text/markdown", "md"

    def _build_pdf(self, audit: Dict[str, Any]) -> bytes:
        results = audit.get("results") or {}
        buffer = io.BytesIO()
        doc = self.SimpleDocTemplate(buffer, pagesize=self.letter)
        styles = self.getSampleStyleSheet()
        story = []
        navy = self.colors.HexColor("#0B1220")
        blue = self.colors.HexColor("#1769FF")
        teal = self.colors.HexColor("#0F766E")
        mist = self.colors.HexColor("#F4F7FB")
        line = self.colors.HexColor("#D9E2EC")
        title_style = self.ParagraphStyle(
            "AnaveshakCodeAuditTitle",
            parent=styles["Title"],
            fontName="Helvetica-Bold",
            fontSize=24,
            leading=29,
            textColor=navy,
            spaceAfter=10,
        )
        normal = self.ParagraphStyle(
            "AnaveshakCodeAuditNormal",
            parent=styles["Normal"],
            fontSize=9,
            leading=13,
            textColor=self.colors.HexColor("#273449"),
        )

        header = self.Table(
            [[
                self.Paragraph("<b>Anaveshak</b><br/><font size='8'>Security Intelligence Platform</font>", normal),
                self.Paragraph("<b>Code Audit Evidence Report</b><br/><font size='8'>Static analysis summary and remediation context</font>", normal),
            ]],
            colWidths=[2.1 * self.inch, 4.8 * self.inch],
        )
        header.setStyle(self.TableStyle([
            ("BACKGROUND", (0, 0), (0, 0), navy),
            ("TEXTCOLOR", (0, 0), (0, 0), self.colors.white),
            ("BACKGROUND", (1, 0), (1, 0), self.colors.HexColor("#EAF2FF")),
            ("BOX", (0, 0), (-1, -1), 0.75, line),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("LEFTPADDING", (0, 0), (-1, -1), 12),
            ("RIGHTPADDING", (0, 0), (-1, -1), 12),
            ("TOPPADDING", (0, 0), (-1, -1), 10),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
        ]))
        story.append(header)
        story.append(self.Spacer(1, 0.18 * self.inch))
        story.append(self.Paragraph("Code Audit Report", title_style))
        story.append(self.Spacer(1, 0.15 * self.inch))
        story.append(self.Paragraph(f"<b>File:</b> {audit.get('file_path', 'unknown')}", normal))
        story.append(
            self.Paragraph(
                f"<b>Generated:</b> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", normal
            )
        )
        story.append(self.Spacer(1, 0.2 * self.inch))

        score = results.get("honesty_score")
        band = results.get("honesty_band")
        if score is not None:
            story.append(
                self.Paragraph(f"<b>Honesty Score:</b> {score}/100 ({band})", styles["Heading2"])
            )
            story.append(self.Spacer(1, 0.1 * self.inch))

        summary = results.get("summary", "")
        if summary:
            story.append(self.Paragraph(str(summary), normal))
            story.append(self.Spacer(1, 0.2 * self.inch))

        findings = [f for f in (results.get("findings") or []) if f.get("confidence_tier") != "suppressed"]
        by_category: Dict[str, list] = {}
        for f in findings:
            by_category.setdefault(f.get("category", "unknown"), []).append(f)

        for category, items in by_category.items():
            story.append(self.Paragraph(f"<b>{category}</b> ({len(items)})", styles["Heading2"]))
            story.append(self.Spacer(1, 0.05 * self.inch))

            table_data = [["File", "Line", "Severity", "Description"]]
            for item in items:
                table_data.append([
                    str(item.get("file", "")),
                    str(item.get("line", "")),
                    str(item.get("severity", "")),
                    str(item.get("description", ""))[:120],
                ])

            table = self.Table(table_data, colWidths=[1.8 * self.inch, 0.5 * self.inch, 0.7 * self.inch, 3.0 * self.inch])
            table.setStyle(self.TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), navy),
                ("TEXTCOLOR", (0, 0), (-1, 0), self.colors.white),
                ("BACKGROUND", (0, 1), (-1, -1), mist),
                ("FONTSIZE", (0, 0), (-1, -1), 7),
                ("GRID", (0, 0), (-1, -1), 0.5, line),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]))
            story.append(table)
            story.append(self.Spacer(1, 0.2 * self.inch))

        doc.build(story)
        return buffer.getvalue()

    def _build_markdown(self, audit: Dict[str, Any]) -> bytes:
        results = audit.get("results") or {}
        lines = [
            "# Code Audit Report",
            "",
            f"**File:** {audit.get('file_path', 'unknown')}",
            f"**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            "",
        ]

        score = results.get("honesty_score")
        band = results.get("honesty_band")
        if score is not None:
            lines.append(f"**Honesty Score:** {score}/100 ({band})")
            lines.append("")

        summary = results.get("summary", "")
        if summary:
            lines.append(summary)
            lines.append("")

        findings = [f for f in (results.get("findings") or []) if f.get("confidence_tier") != "suppressed"]
        by_category: Dict[str, list] = {}
        for f in findings:
            by_category.setdefault(f.get("category", "unknown"), []).append(f)

        for category, items in by_category.items():
            lines.append(f"## {category} ({len(items)})")
            lines.append("")
            for item in items:
                lines.append(
                    f"- `{item.get('file', '')}:{item.get('line', '')}` "
                    f"[{item.get('severity', '')}] {item.get('description', '')}"
                )
                snippet = item.get("snippet")
                if snippet:
                    lines.append(f"  ```\n  {snippet}\n  ```")
            lines.append("")

        return "\n".join(lines).encode("utf-8")
