"""Professional PDF report generation for Anaveshak."""

from __future__ import annotations

import io
from datetime import datetime
from html import escape
from typing import Any, Dict, List, Optional

from siorf.utils.logger import Logger


class PDFExporter:
    """Build client-ready PDF reports from scan findings."""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)

        try:
            from reportlab.lib import colors
            from reportlab.lib.pagesizes import A4, letter
            from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
            from reportlab.lib.units import inch
            from reportlab.platypus import (
                KeepTogether,
                PageBreak,
                Paragraph,
                SimpleDocTemplate,
                Spacer,
                Table,
                TableStyle,
            )

            self.reportlab_available = True
            self.A4 = A4
            self.letter = letter
            self.colors = colors
            self.inch = inch
            self.getSampleStyleSheet = getSampleStyleSheet
            self.ParagraphStyle = ParagraphStyle
            self.SimpleDocTemplate = SimpleDocTemplate
            self.Paragraph = Paragraph
            self.Spacer = Spacer
            self.Table = Table
            self.TableStyle = TableStyle
            self.KeepTogether = KeepTogether
            self.PageBreak = PageBreak
        except ImportError:
            self.reportlab_available = False
            self.logger.warning("reportlab not available, PDF export will use text fallback")

    @staticmethod
    def _finding_display_fields(finding: Any) -> Dict[str, Any]:
        """Normalize dict or Finding-like objects into display fields."""
        if isinstance(finding, dict):
            title = (
                finding.get("vulnerability")
                or finding.get("vulnerability_type")
                or finding.get("title")
                or finding.get("type")
                or finding.get("rule_id")
                or finding.get("package")
                or "Security finding"
            )
            confidence = finding.get("confidence", finding.get("score", 0.0))
            try:
                confidence_text = f"{float(confidence or 0.0):.2f}"
            except (TypeError, ValueError):
                confidence_text = str(confidence or "N/A")
            return {
                "title": str(title),
                "severity": str(finding.get("severity") or finding.get("risk") or "medium"),
                "verification": str(finding.get("verification") or finding.get("evidence") or ""),
                "endpoint": str(
                    finding.get("endpoint")
                    or finding.get("file")
                    or finding.get("path")
                    or finding.get("resource")
                    or finding.get("package")
                    or "N/A"
                ),
                "parameter": str(
                    finding.get("parameter")
                    or finding.get("line")
                    or finding.get("version")
                    or finding.get("key")
                    or "N/A"
                ),
                "payload": str(finding.get("payload") or finding.get("cve") or finding.get("value_preview") or ""),
                "confidence": confidence_text,
                "description": str(
                    finding.get("description")
                    or finding.get("message")
                    or finding.get("detail")
                    or finding.get("summary")
                    or ""
                ),
                "remediation": str(
                    finding.get("remediation")
                    or finding.get("recommendation")
                    or finding.get("fix")
                    or ""
                ),
                "source": str(finding.get("source") or finding.get("module") or ""),
            }

        title = getattr(finding, "vulnerability", None) or getattr(finding, "vuln_type", None) or "Security finding"
        return {
            "title": str(title),
            "severity": str(getattr(finding, "severity", "medium") or "medium"),
            "verification": str(getattr(finding, "verification", "") or ""),
            "endpoint": str(getattr(finding, "endpoint", "N/A") or "N/A"),
            "parameter": str(getattr(finding, "parameter", "N/A") or "N/A"),
            "payload": str(getattr(finding, "payload", "") or ""),
            "confidence": f"{float(getattr(finding, 'confidence', 0.0) or 0.0):.2f}",
            "description": str(getattr(finding, "description", "") or ""),
            "remediation": str(getattr(finding, "remediation", "") or ""),
            "source": str(getattr(finding, "source", "") or ""),
        }

    def export_to_pdf(self, report_data: Dict[str, Any], output_path: str) -> bool:
        """Export report data to a PDF file."""
        if not self.reportlab_available:
            return self._export_text_fallback(report_data, output_path)

        try:
            with open(output_path, "wb") as handle:
                handle.write(self.export_to_pdf_bytes(report_data))
            self.logger.info("PDF report exported to %s", output_path)
            return True
        except Exception as exc:  # noqa: BLE001
            self.logger.error("PDF export failed: %s", exc)
            return False

    def export_to_pdf_bytes(self, report_data: Dict[str, Any]) -> bytes:
        """Build a polished, client-ready Anaveshak PDF and return bytes."""
        if not self.reportlab_available:
            return self._build_text_bytes(report_data)

        palette = self._palette()
        styles = self._styles(palette)
        summary = report_data.get("summary", {}) or {}
        scan_info = report_data.get("scan_info", {}) or {}
        findings = report_data.get("findings", []) or []
        target = report_data.get("target") or scan_info.get("target") or "Authorized target"
        module_name = scan_info.get("module") or report_data.get("module") or "Security Assessment"
        generated = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        normalized = [self._finding_display_fields(item) for item in findings]
        normalized.sort(key=lambda item: self._severity_rank(item["severity"]))
        counts = self._severity_counts(normalized, summary)
        total = int(summary.get("total_findings", len(normalized)))
        risk_score, risk_band = self._risk_posture(counts, total)
        risk_color = self._severity_color(risk_band, palette)

        buffer = io.BytesIO()
        doc = self.SimpleDocTemplate(
            buffer,
            pagesize=self.A4,
            rightMargin=38,
            leftMargin=38,
            topMargin=46,
            bottomMargin=38,
            title="Anaveshak Security Report",
            author="Anaveshak",
        )

        story: List[Any] = []
        story.extend(self._cover_page(target, module_name, generated, counts, risk_score, risk_band, risk_color, palette, styles))
        story.append(self.PageBreak())
        story.extend(self._executive_section(target, generated, total, risk_score, risk_band, risk_color, counts, normalized, palette, styles))
        story.extend(self._recommendations(report_data, normalized, palette, styles))
        story.append(self.PageBreak())
        story.extend(self._finding_details(normalized, module_name, palette, styles))
        story.extend(self._methodology(target, palette, styles))

        def footer(canvas, document):
            width, _ = document.pagesize
            canvas.saveState()
            canvas.setStrokeColor(palette["line"])
            canvas.line(38, 28, width - 38, 28)
            canvas.setFont("Helvetica", 7)
            canvas.setFillColor(palette["muted"])
            canvas.drawString(38, 16, "Anaveshak Security Report | Confidential")
            canvas.drawCentredString(width / 2, 16, str(target)[:62])
            canvas.drawRightString(width - 38, 16, f"Page {document.page}")
            canvas.restoreState()

        doc.build(story, onFirstPage=footer, onLaterPages=footer)
        return buffer.getvalue()

    def _palette(self) -> Dict[str, Any]:
        return {
            "navy": self.colors.HexColor("#0B1220"),
            "ink": self.colors.HexColor("#172033"),
            "muted": self.colors.HexColor("#526071"),
            "line": self.colors.HexColor("#D9E2EC"),
            "mist": self.colors.HexColor("#F4F7FB"),
            "pale_blue": self.colors.HexColor("#EAF2FF"),
            "pale_teal": self.colors.HexColor("#E7F6F2"),
            "blue": self.colors.HexColor("#1D4ED8"),
            "teal": self.colors.HexColor("#0F766E"),
            "green": self.colors.HexColor("#067647"),
            "amber": self.colors.HexColor("#B7791F"),
            "orange": self.colors.HexColor("#D97706"),
            "red": self.colors.HexColor("#B42318"),
            "white": self.colors.white,
        }

    def _styles(self, palette: Dict[str, Any]) -> Dict[str, Any]:
        base = self.getSampleStyleSheet()
        return {
            "cover_title": self.ParagraphStyle(
                "CoverTitle",
                parent=base["Title"],
                fontName="Helvetica-Bold",
                fontSize=28,
                leading=33,
                textColor=palette["white"],
                spaceAfter=8,
            ),
            "cover_text": self.ParagraphStyle(
                "CoverText",
                parent=base["Normal"],
                fontSize=9.5,
                leading=14,
                textColor=self.colors.HexColor("#D9E8FF"),
            ),
            "h2": self.ParagraphStyle(
                "SectionHeading",
                parent=base["Heading2"],
                fontName="Helvetica-Bold",
                fontSize=14,
                leading=18,
                textColor=palette["navy"],
                spaceBefore=12,
                spaceAfter=8,
            ),
            "normal": self.ParagraphStyle(
                "ReportNormal",
                parent=base["Normal"],
                fontSize=8.7,
                leading=12.5,
                textColor=palette["ink"],
            ),
            "small": self.ParagraphStyle(
                "ReportSmall",
                parent=base["Normal"],
                fontSize=7.4,
                leading=9.6,
                textColor=palette["muted"],
            ),
            "tiny": self.ParagraphStyle(
                "ReportTiny",
                parent=base["Normal"],
                fontSize=6.8,
                leading=8.3,
                textColor=palette["muted"],
            ),
            "code": self.ParagraphStyle(
                "ReportCode",
                parent=base["Code"],
                fontName="Courier",
                fontSize=7,
                leading=9,
                textColor=self.colors.HexColor("#263244"),
            ),
        }

    @staticmethod
    def _clean(value: Any, limit: int = 1800) -> str:
        text = str(value if value is not None else "")
        if len(text) > limit:
            text = text[:limit] + "..."
        return escape(text).replace("\n", "<br/>")

    @staticmethod
    def _severity_rank(severity: str) -> int:
        return {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4, "info": 4}.get(
            str(severity or "").lower(),
            5,
        )

    def _severity_color(self, severity: str, palette: Dict[str, Any]) -> Any:
        sev = str(severity or "").lower()
        if sev in {"critical", "critical risk"}:
            return palette["red"]
        if sev in {"high", "high risk"}:
            return palette["orange"]
        if sev in {"medium", "elevated"}:
            return palette["amber"]
        if sev in {"low", "no findings"}:
            return palette["green"]
        return palette["blue"]

    @staticmethod
    def _severity_counts(findings: List[Dict[str, Any]], summary: Dict[str, Any]) -> Dict[str, int]:
        return {
            "critical": int(summary.get("critical_severity", summary.get("critical", sum(1 for f in findings if f["severity"].lower() == "critical")))),
            "high": int(summary.get("high_severity", summary.get("high", sum(1 for f in findings if f["severity"].lower() == "high")))),
            "medium": int(summary.get("medium_severity", summary.get("medium", sum(1 for f in findings if f["severity"].lower() == "medium")))),
            "low": int(summary.get("low_severity", summary.get("low", sum(1 for f in findings if f["severity"].lower() == "low")))),
        }

    @staticmethod
    def _risk_posture(counts: Dict[str, int], total: int) -> tuple[int, str]:
        score = min(100, counts["critical"] * 25 + counts["high"] * 15 + counts["medium"] * 7 + counts["low"] * 2)
        if counts["critical"]:
            return score, "Critical"
        if counts["high"]:
            return score, "High"
        if counts["medium"]:
            return score, "Elevated"
        if total:
            return score, "Low"
        return 0, "No Findings"

    def _cover_page(
        self,
        target: str,
        module_name: str,
        generated: str,
        counts: Dict[str, int],
        risk_score: int,
        risk_band: str,
        risk_color: Any,
        palette: Dict[str, Any],
        styles: Dict[str, Any],
    ) -> List[Any]:
        story: List[Any] = []
        cover = self.Table(
            [
                [
                    self.Paragraph("<font size='15'><b>Anaveshak</b></font><br/><font size='8'>Security Intelligence Platform</font>", styles["cover_text"]),
                    self.Paragraph("<b>CONFIDENTIAL</b><br/><font size='8'>Authorized client evidence package</font>", styles["cover_text"]),
                ],
                [
                    self.Paragraph("Security Assessment Report", styles["cover_title"]),
                    self.Paragraph(f"<font size='24'><b>{self._clean(risk_band, 40)}</b></font><br/><font size='8'>Risk posture: {risk_score}/100</font>", styles["cover_text"]),
                ],
                [
                    self.Paragraph(
                        f"Module<br/><font size='12'><b>{self._clean(module_name, 120)}</b></font><br/><br/>"
                        f"Target<br/><font size='12'><b>{self._clean(target, 300)}</b></font>",
                        styles["cover_text"],
                    ),
                    self.Paragraph(
                        f"Generated<br/><b>{generated}</b><br/><br/>Prepared for executive review, technical triage, and remediation planning.",
                        styles["cover_text"],
                    ),
                ],
            ],
            colWidths=[4.65 * self.inch, 2.45 * self.inch],
            rowHeights=[0.72 * self.inch, 1.18 * self.inch, 1.05 * self.inch],
        )
        cover.setStyle(
            self.TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, -1), palette["navy"]),
                    ("BACKGROUND", (1, 1), (1, 1), risk_color),
                    ("LINEBELOW", (0, 0), (-1, 0), 0.5, self.colors.HexColor("#31415C")),
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 18),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 18),
                    ("TOPPADDING", (0, 0), (-1, -1), 12),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 12),
                ]
            )
        )
        story.append(cover)
        story.append(self.Spacer(1, 0.22 * self.inch))

        cells = []
        for label in ["critical", "high", "medium", "low"]:
            cells.append(
                self.Paragraph(
                    f"<font color='white' size='15'><b>{counts[label]}</b></font><br/>"
                    f"<font color='white' size='7'>{label.upper()}</font>",
                    styles["small"],
                )
            )
        severity_bar = self.Table([cells], colWidths=[1.72 * self.inch] * 4)
        severity_bar.setStyle(
            self.TableStyle(
                [
                    ("BACKGROUND", (0, 0), (0, 0), palette["red"]),
                    ("BACKGROUND", (1, 0), (1, 0), palette["orange"]),
                    ("BACKGROUND", (2, 0), (2, 0), palette["amber"]),
                    ("BACKGROUND", (3, 0), (3, 0), palette["green"]),
                    ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                    ("INNERGRID", (0, 0), (-1, -1), 0.75, palette["white"]),
                    ("TOPPADDING", (0, 0), (-1, -1), 10),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
                ]
            )
        )
        story.append(severity_bar)
        story.append(self.Spacer(1, 0.18 * self.inch))
        story.append(
            self.Paragraph(
                "This document is generated from Anaveshak scan telemetry, evidence mapping, and module-specific security findings. "
                "It is designed as a client-facing decision pack and engineering remediation guide.",
                styles["normal"],
            )
        )
        return story

    def _executive_section(
        self,
        target: str,
        generated: str,
        total: int,
        risk_score: int,
        risk_band: str,
        risk_color: Any,
        counts: Dict[str, int],
        findings: List[Dict[str, Any]],
        palette: Dict[str, Any],
        styles: Dict[str, Any],
    ) -> List[Any]:
        story: List[Any] = []
        header = self.Table(
            [[
                self.Paragraph("<b>Anaveshak</b><br/><font size='8'>Security Intelligence Platform</font>", styles["normal"]),
                self.Paragraph("<b>Professional Security Report</b><br/><font size='8'>Executive summary, evidence, and remediation guidance</font>", styles["normal"]),
            ]],
            colWidths=[2.2 * self.inch, 4.8 * self.inch],
        )
        header.setStyle(
            self.TableStyle(
                [
                    ("BACKGROUND", (0, 0), (0, 0), palette["navy"]),
                    ("TEXTCOLOR", (0, 0), (0, 0), palette["white"]),
                    ("BACKGROUND", (1, 0), (1, 0), palette["pale_blue"]),
                    ("BOX", (0, 0), (-1, -1), 0.75, palette["line"]),
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 12),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 12),
                    ("TOPPADDING", (0, 0), (-1, -1), 10),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
                ]
            )
        )
        story.append(header)
        story.append(self.Spacer(1, 0.18 * self.inch))

        metrics = self.Table(
            [
                [
                    self.Paragraph("<b>Total Findings</b>", styles["small"]),
                    self.Paragraph("<b>Risk Score</b>", styles["small"]),
                    self.Paragraph("<b>Risk Band</b>", styles["small"]),
                    self.Paragraph("<b>Target</b>", styles["small"]),
                ],
                [
                    self.Paragraph(f"<font size='18'><b>{total}</b></font>", styles["normal"]),
                    self.Paragraph(f"<font size='18'><b>{risk_score}/100</b></font>", styles["normal"]),
                    self.Paragraph(f"<font color='white'><b>{self._clean(risk_band, 40)}</b></font>", styles["normal"]),
                    self.Paragraph(f"{self._clean(target, 170)}<br/><font size='7'>{generated}</font>", styles["small"]),
                ],
            ],
            colWidths=[1.35 * self.inch, 1.35 * self.inch, 1.35 * self.inch, 2.95 * self.inch],
        )
        metrics.setStyle(
            self.TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), palette["mist"]),
                    ("BACKGROUND", (2, 1), (2, 1), risk_color),
                    ("BOX", (0, 0), (-1, -1), 0.75, palette["line"]),
                    ("INNERGRID", (0, 0), (-1, -1), 0.5, palette["line"]),
                    ("ALIGN", (0, 1), (2, 1), "CENTER"),
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 10),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                    ("TOPPADDING", (0, 0), (-1, -1), 8),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
                ]
            )
        )
        story.append(metrics)
        story.append(self.Paragraph("Executive Summary", styles["h2"]))
        if findings:
            highest = findings[0]["severity"].upper()
            story.append(
                self.Paragraph(
                    f"Anaveshak identified <b>{total}</b> finding(s) for this assessment. "
                    f"The highest observed severity is <b>{self._clean(highest, 40)}</b>. "
                    "Prioritize remediation by severity, exploitability, exposure, and business criticality.",
                    styles["normal"],
                )
            )
        else:
            story.append(self.Paragraph("No findings were recorded in this scan result. Continue scheduled validation as the system changes.", styles["normal"]))

        story.append(self.Paragraph("Prioritized Findings", styles["h2"]))
        if not findings:
            story.append(self.Paragraph("No vulnerability findings available for this report.", styles["normal"]))
            return story

        rows = [[
            self.Paragraph("<b>#</b>", styles["small"]),
            self.Paragraph("<b>Severity</b>", styles["small"]),
            self.Paragraph("<b>Finding</b>", styles["small"]),
            self.Paragraph("<b>Asset / Location</b>", styles["small"]),
            self.Paragraph("<b>Confidence</b>", styles["small"]),
        ]]
        for index, item in enumerate(findings[:18], 1):
            sev_color = self._severity_color(item["severity"], palette).hexval()
            rows.append([
                self.Paragraph(str(index), styles["small"]),
                self.Paragraph(f"<font color='{sev_color}'><b>{self._clean(item['severity'].upper(), 30)}</b></font>", styles["small"]),
                self.Paragraph(self._clean(item["title"], 180), styles["small"]),
                self.Paragraph(self._clean(item["endpoint"], 220), styles["small"]),
                self.Paragraph(self._clean(item["confidence"], 20), styles["small"]),
            ])
        table = self.Table(rows, colWidths=[0.32 * self.inch, 0.72 * self.inch, 2.0 * self.inch, 3.24 * self.inch, 0.72 * self.inch], repeatRows=1)
        table.setStyle(
            self.TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), palette["navy"]),
                    ("TEXTCOLOR", (0, 0), (-1, 0), palette["white"]),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [palette["white"], palette["mist"]]),
                    ("BOX", (0, 0), (-1, -1), 0.75, palette["line"]),
                    ("INNERGRID", (0, 0), (-1, -1), 0.35, palette["line"]),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 6),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                    ("TOPPADDING", (0, 0), (-1, -1), 6),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ]
            )
        )
        story.append(table)
        if len(findings) > 18:
            story.append(self.Paragraph(f"{len(findings) - 18} additional finding(s) are included in the detailed evidence section.", styles["small"]))
        return story

    def _recommendations(self, report_data: Dict[str, Any], findings: List[Dict[str, Any]], palette: Dict[str, Any], styles: Dict[str, Any]) -> List[Any]:
        actions = report_data.get("recommendations") or report_data.get("scan_info", {}).get("recommendations") or []
        if not actions:
            actions = self._default_actions(findings)
        story = [self.Paragraph("Recommended Actions", styles["h2"])]
        rows = []
        for index, action in enumerate(actions[:8], 1):
            rows.append([self.Paragraph(str(index), styles["small"]), self.Paragraph(self._clean(action, 700), styles["normal"])])
        table = self.Table(rows, colWidths=[0.36 * self.inch, 6.64 * self.inch])
        table.setStyle(
            self.TableStyle(
                [
                    ("BACKGROUND", (0, 0), (0, -1), palette["pale_teal"]),
                    ("BOX", (0, 0), (-1, -1), 0.75, palette["line"]),
                    ("INNERGRID", (0, 0), (-1, -1), 0.35, palette["line"]),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 8),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                    ("TOPPADDING", (0, 0), (-1, -1), 7),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
                ]
            )
        )
        story.append(table)
        return story

    @staticmethod
    def _default_actions(findings: List[Dict[str, Any]]) -> List[str]:
        if not findings:
            return [
                "Keep periodic scans enabled and rerun validation after any application or infrastructure release.",
                "Maintain the authorized target allow-list and preserve evidence for audit traceability.",
            ]
        return [
            "Triage critical and high findings first, then validate exploitability with the owning engineering team.",
            "Patch vulnerable components or apply compensating controls, then rerun the scan to verify closure.",
            "Review exposed endpoints, secrets, permissions, and configuration drift against production policy.",
            "Track remediation ownership and target dates for every confirmed finding.",
        ]

    def _finding_details(self, findings: List[Dict[str, Any]], module_name: str, palette: Dict[str, Any], styles: Dict[str, Any]) -> List[Any]:
        story = [self.Paragraph("Detailed Evidence", styles["h2"])]
        if not findings:
            story.append(self.Paragraph("No vulnerability findings available for this report.", styles["normal"]))
            return story

        for index, item in enumerate(findings, 1):
            sev_color = self._severity_color(item["severity"], palette)
            rows = [
                [
                    self.Paragraph(f"<b>#{index} {self._clean(item['title'], 240)}</b>", styles["normal"]),
                    self.Paragraph(f"<font color='white'><b>{self._clean(item['severity'].upper(), 40)}</b></font>", styles["small"]),
                ],
                [self.Paragraph("<b>Source</b>", styles["small"]), self.Paragraph(self._clean(item.get("source") or module_name, 120), styles["small"])],
                [self.Paragraph("<b>Asset / Location</b>", styles["small"]), self.Paragraph(self._clean(item["endpoint"], 900), styles["small"])],
                [self.Paragraph("<b>Parameter</b>", styles["small"]), self.Paragraph(self._clean(item["parameter"], 240), styles["small"])],
                [self.Paragraph("<b>Payload / Evidence</b>", styles["small"]), self.Paragraph(self._clean(item.get("payload") or "N/A", 700), styles["code"])],
                [self.Paragraph("<b>Confidence</b>", styles["small"]), self.Paragraph(self._clean(item["confidence"], 40), styles["small"])],
                [self.Paragraph("<b>Verification</b>", styles["small"]), self.Paragraph(self._clean(item.get("verification") or "N/A", 900), styles["small"])],
                [self.Paragraph("<b>Description</b>", styles["small"]), self.Paragraph(self._clean(item.get("description") or "N/A", 1400), styles["small"])],
                [
                    self.Paragraph("<b>Remediation</b>", styles["small"]),
                    self.Paragraph(
                        self._clean(
                            item.get("remediation")
                            or "Validate the affected component, apply the vendor or framework-specific fix, and retest the control.",
                            1000,
                        ),
                        styles["small"],
                    ),
                ],
            ]
            table = self.Table(rows, colWidths=[1.25 * self.inch, 5.55 * self.inch])
            table.setStyle(
                self.TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (0, 0), palette["pale_blue"]),
                        ("BACKGROUND", (1, 0), (1, 0), sev_color),
                        ("BACKGROUND", (0, 1), (0, -1), palette["mist"]),
                        ("BOX", (0, 0), (-1, -1), 0.75, palette["line"]),
                        ("INNERGRID", (0, 1), (-1, -1), 0.4, palette["line"]),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                        ("LEFTPADDING", (0, 0), (-1, -1), 8),
                        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                        ("TOPPADDING", (0, 0), (-1, -1), 7),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
                    ]
                )
            )
            story.append(self.KeepTogether([table, self.Spacer(1, 0.12 * self.inch)]))
        return story

    def _methodology(self, target: str, palette: Dict[str, Any], styles: Dict[str, Any]) -> List[Any]:
        story = [self.Paragraph("Methodology & Safety", styles["h2"])]
        rows = [
            [self.Paragraph("<b>Scope</b>", styles["small"]), self.Paragraph("All testing and evidence generation is intended only for explicitly authorized targets.", styles["normal"])],
            [self.Paragraph("<b>Evidence Handling</b>", styles["small"]), self.Paragraph("Sensitive payloads, secrets, and exploit material are summarized where possible to keep reports shareable.", styles["normal"])],
            [self.Paragraph("<b>Validation</b>", styles["small"]), self.Paragraph("Where the engine cannot safely verify impact, the finding is presented as a candidate for manual confirmation.", styles["normal"])],
            [self.Paragraph("<b>PoC Execution</b>", styles["small"]), self.Paragraph("Exploit execution remains gated by authorized target checks, preview, and confirmation token requirements.", styles["normal"])],
        ]
        table = self.Table(rows, colWidths=[1.2 * self.inch, 5.8 * self.inch])
        table.setStyle(
            self.TableStyle(
                [
                    ("BACKGROUND", (0, 0), (0, -1), palette["pale_blue"]),
                    ("BOX", (0, 0), (-1, -1), 0.75, palette["line"]),
                    ("INNERGRID", (0, 0), (-1, -1), 0.35, palette["line"]),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 8),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                    ("TOPPADDING", (0, 0), (-1, -1), 7),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
                ]
            )
        )
        story.append(table)
        story.append(self.Spacer(1, 0.1 * self.inch))
        story.append(
            self.Paragraph(
                f"This report for {self._clean(target, 200)} is confidential and should be shared only with stakeholders responsible for validating, remediating, or governing the assessed system.",
                styles["tiny"],
            )
        )
        return story

    def _build_text_bytes(self, report_data: Dict[str, Any]) -> bytes:
        summary = report_data.get("summary", {})
        lines = [
            "Anaveshak Security Report",
            "=" * 72,
            f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            f"Total Findings: {summary.get('total_findings', len(report_data.get('findings', [])))}",
            "",
        ]
        for i, raw in enumerate(report_data.get("findings", []), 1):
            fd = PDFExporter._finding_display_fields(raw)
            lines.extend(
                [
                    f"Finding #{i}: {fd['title']}",
                    f"Severity: {fd['severity']}",
                    f"Endpoint: {fd['endpoint']}",
                    f"Parameter: {fd['parameter']}",
                    f"Confidence: {fd['confidence']}",
                    f"Description: {fd['description'] or 'N/A'}",
                    f"Remediation: {fd['remediation'] or 'N/A'}",
                    "",
                ]
            )
        return "\n".join(lines).encode("utf-8")

    def _export_text_fallback(self, report_data: Dict[str, Any], output_path: str) -> bool:
        try:
            txt_path = output_path.replace(".pdf", ".txt")
            with open(txt_path, "w", encoding="utf-8") as handle:
                handle.write(self._build_text_bytes(report_data).decode("utf-8"))
            self.logger.info("Text report exported to %s", txt_path)
            return True
        except Exception as exc:  # noqa: BLE001
            self.logger.error("Text export failed: %s", exc)
            return False
