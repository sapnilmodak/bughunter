"""Shared professional report helpers for module-specific result downloads."""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional
from xml.sax.saxutils import escape

from siorf.reporting.report_generator import ReportGenerator

EVIDENCE_PACK_MAX_ROWS = 200


def _one_line(value: Any) -> str:
    """Collapse whitespace and drop control characters from caller-supplied text."""
    text = " ".join(str(value if value is not None else "").split())
    return "".join(c for c in text if c.isprintable())


def _markup(value: Any) -> str:
    """Caller-supplied text made safe for ReportLab Paragraph, which parses markup
    (``<img src=...>`` there makes the server fetch the URL)."""
    return escape(_one_line(value))


def _md_cell(value: Any) -> str:
    return escape(_one_line(value)).replace("|", "\\|")


def _chain_status(chain: Dict[str, Any]) -> "tuple[str, str]":
    """(label, colour). Never VERIFIED unless at least one entry was actually checked."""
    if not chain.get("valid"):
        return "INTEGRITY VIOLATION DETECTED", "#B91C1C"
    if not chain.get("entries_verified"):
        return "NOT VERIFIED - no hash-chained entries were available to check", "#B45309"
    if chain.get("legacy_unverified_count"):
        return "PARTIALLY VERIFIED - legacy entries could not be checked", "#B45309"
    return "VERIFIED - no tampering detected", "#0F766E"


def _audit_scope_note(shown: int, total: Optional[int], actor: Optional[str]) -> str:
    total = max(shown, total or 0)
    who = f"entries by actor '{_one_line(actor)}'" if actor else "entries from all actors"
    note = (
        f"Platform-wide audit log, NOT filtered by target: {who}. "
        f"Showing the {shown} most recent of {total} matching entries."
    )
    if total > shown:
        note += f" {total - shown} older matching entries are NOT included in this document."
    return note


def _unavailable_line(summary: Dict[str, Any]) -> str:
    return (
        f"{summary.get('scan_type', '')}: comparison unavailable "
        f"(baseline {summary.get('baseline_scan_id', '')}, current {summary.get('current_scan_id', '')}) - "
        f"{summary.get('unavailable_reason', '')}"
    )


def _as_list(value: Any) -> List[Any]:
    return value if isinstance(value, list) else []


def _collect_items(node: Any, keys: Iterable[str], limit: int = 5000) -> List[Dict[str, Any]]:
    found: List[Dict[str, Any]] = []
    keyset = set(keys)

    def walk(value: Any) -> None:
        if len(found) >= limit:
            return
        if isinstance(value, dict):
            for key, child in value.items():
                if key in keyset and isinstance(child, list):
                    for item in child:
                        if isinstance(item, dict):
                            found.append(item)
                            if len(found) >= limit:
                                return
                elif isinstance(child, (dict, list)):
                    walk(child)
        elif isinstance(value, list):
            for child in value:
                if isinstance(child, (dict, list)):
                    walk(child)

    walk(node)
    return found[:limit]


def _severity(item: Dict[str, Any]) -> str:
    raw = str(item.get("severity") or item.get("risk") or item.get("level") or "medium").lower()
    if raw in {"critical", "high", "medium", "low", "informational"}:
        return raw
    if raw in {"error", "danger"}:
        return "high"
    if raw in {"warning", "warn"}:
        return "medium"
    return "medium"


def _normalize_finding(item: Dict[str, Any], module_name: str, fallback_target: str) -> Dict[str, Any]:
    title = (
        item.get("vulnerability")
        or item.get("title")
        or item.get("type")
        or item.get("rule_id")
        or item.get("package")
        or item.get("secret_type")
        or item.get("category")
        or f"{module_name} finding"
    )
    endpoint = (
        item.get("endpoint")
        or item.get("file")
        or item.get("path")
        or item.get("filename")
        or item.get("resource")
        or item.get("package")
        or fallback_target
    )
    parameter = item.get("parameter") or item.get("line") or item.get("version") or item.get("key") or "N/A"
    description = (
        item.get("description")
        or item.get("message")
        or item.get("detail")
        or item.get("summary")
        or item.get("evidence")
        or ""
    )
    return {
        "vulnerability": str(title),
        "endpoint": str(endpoint),
        "parameter": str(parameter),
        "payload": str(item.get("payload") or item.get("cve") or item.get("value_preview") or ""),
        "confidence": float(item.get("confidence") or item.get("score") or 0.75) if str(item.get("confidence") or item.get("score") or "0.75").replace(".", "", 1).isdigit() else 0.75,
        "severity": _severity(item),
        "description": str(description)[:4000],
        "verification": str(item.get("verification") or item.get("remediation") or item.get("fix") or ""),
        "source": module_name,
    }


def build_module_report_pdf(
    *,
    module_name: str,
    target: str,
    result: Dict[str, Any],
    item_keys: Iterable[str] = ("findings", "vulnerabilities", "issues", "secrets", "misconfigurations"),
) -> bytes:
    """Create a branded PDF for any scan-like module result."""
    candidates = _collect_items(result, item_keys)
    if not candidates:
        candidates = _as_list(result.get("findings")) or _as_list(result.get("results", {}).get("findings"))
    # Drop suppressed findings (keyword-only / duplicate signals) from reports.
    # Items without a confidence_tier are left untouched for modules that do
    # not tier their findings.
    candidates = [
        item for item in candidates
        if not (isinstance(item, dict) and item.get("confidence_tier") == "suppressed")
    ]
    findings = [_normalize_finding(item, module_name, target) for item in candidates if isinstance(item, dict)]
    summary = {
        "targets_scanned": 1,
        "total_findings": len(findings),
        "critical_severity": sum(1 for f in findings if f["severity"] == "critical"),
        "high_severity": sum(1 for f in findings if f["severity"] == "high"),
        "medium_severity": sum(1 for f in findings if f["severity"] == "medium"),
        "low_severity": sum(1 for f in findings if f["severity"] == "low"),
    }
    return ReportGenerator().pdf_exporter.export_to_pdf_bytes(
        {
            "target": target,
            "scan_info": {"target": target, "module": module_name},
            "findings": findings,
            "summary": summary,
        }
    )


def build_compliance_evidence_pack_pdf(
    *,
    target: str,
    audit_entries: List[Dict[str, Any]],
    chain_verification: Dict[str, Any],
    scan_summaries: List[Dict[str, Any]],
    audit_total: Optional[int] = None,
    actor: Optional[str] = None,
) -> "tuple[bytes, str, str]":
    """
    Cover page + platform audit trail table + "what was found and
    fixed" scan-diff summary + "chain of custody" hash appendix.

    audit_total is the number of audit entries matching the filter, so that
    truncation is stated in the document.

    Deliberately NOT built on export_to_pdf_bytes()/_normalize_finding() -
    those are shaped around vulnerability findings (severity/endpoint/
    payload columns), which an audit-trail/attestation document is not.
    Follows siorf/code_audit/pdf_export.py's optional-reportlab-with-
    Markdown-fallback pattern instead, reusing the same branding colors
    for visual consistency with the rest of the platform's exports.

    Returns (content_bytes, media_type, file_extension) - mirrors
    CodeAuditPDFExporter.build_report()'s contract, since the media type
    genuinely differs (application/pdf vs text/markdown) depending on
    whether reportlab is installed on this server.
    """
    from datetime import datetime

    try:
        from reportlab.lib.pagesizes import letter
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
        from reportlab.lib import colors
        from reportlab.lib.units import inch
        import io

        reportlab_available = True
    except ImportError:
        reportlab_available = False

    shown = audit_entries[:EVIDENCE_PACK_MAX_ROWS]
    scope_note = _audit_scope_note(len(shown), max(len(audit_entries), audit_total or 0), actor)
    compared = [s for s in scan_summaries if not s.get("unavailable_reason")]
    unavailable = [s for s in scan_summaries if s.get("unavailable_reason")]

    if not reportlab_available:
        md_bytes = _build_evidence_pack_markdown(target, shown, chain_verification, scan_summaries, scope_note)
        return md_bytes, "text/markdown", "md"

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter)
    styles = getSampleStyleSheet()
    story: List[Any] = []

    navy = colors.HexColor("#0B1220")
    mist = colors.HexColor("#F4F7FB")
    line = colors.HexColor("#D9E2EC")
    title_style = ParagraphStyle(
        "AnaveshakEvidencePackTitle", parent=styles["Title"], fontName="Helvetica-Bold",
        fontSize=24, leading=29, textColor=navy, spaceAfter=10,
    )
    normal = ParagraphStyle(
        "AnaveshakEvidencePackNormal", parent=styles["Normal"], fontSize=9, leading=13,
        textColor=colors.HexColor("#273449"),
    )

    header = Table(
        [[
            Paragraph("<b>Anaveshak</b><br/><font size='8'>Security Intelligence Platform</font>", normal),
            Paragraph("<b>Compliance Evidence Pack</b><br/><font size='8'>Chain of custody and audit attestation</font>", normal),
        ]],
        colWidths=[2.1 * inch, 4.8 * inch],
    )
    header.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, 0), navy),
        ("TEXTCOLOR", (0, 0), (0, 0), colors.white),
        ("BACKGROUND", (1, 0), (1, 0), colors.HexColor("#EAF2FF")),
        ("BOX", (0, 0), (-1, -1), 0.75, line),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 12), ("RIGHTPADDING", (0, 0), (-1, -1), 12),
        ("TOPPADDING", (0, 0), (-1, -1), 10), ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
    ]))
    story.append(header)
    story.append(Spacer(1, 0.18 * inch))
    story.append(Paragraph("Compliance Evidence Pack", title_style))
    story.append(Spacer(1, 0.1 * inch))
    story.append(Paragraph(f"<b>Target:</b> {_markup(target)}", normal))
    story.append(Paragraph(f"<b>Generated:</b> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", normal))

    chain_label, chain_color_hex = _chain_status(chain_verification)
    story.append(Spacer(1, 0.1 * inch))
    story.append(Paragraph(
        f'<b>Audit chain status (whole audit log):</b> <font color="{chain_color_hex}">{chain_label}</font> '
        f'({chain_verification.get("entries_verified", 0)} entries verified, '
        f'{chain_verification.get("legacy_unverified_count", 0)} legacy/unverifiable)',
        normal,
    ))
    story.append(Spacer(1, 0.25 * inch))

    story.append(Paragraph("Platform Audit Trail", styles["Heading2"]))
    story.append(Paragraph(_markup(scope_note) + " Detail is cut to 100 characters.", normal))
    story.append(Spacer(1, 0.05 * inch))
    audit_table_data = [["Timestamp", "Actor", "Action", "Detail"]]
    for entry in shown:
        ts = entry.get("created_at")
        ts_str = datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S") if ts else ""
        detail = entry.get("detail") or {}
        audit_table_data.append([
            ts_str, _one_line(entry.get("actor", ""))[:60], _one_line(entry.get("action", ""))[:60],
            _one_line(detail)[:100],
        ])
    audit_table = Table(audit_table_data, colWidths=[1.4 * inch, 1.2 * inch, 1.4 * inch, 2.9 * inch])
    audit_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), navy), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("BACKGROUND", (0, 1), (-1, -1), mist), ("FONTSIZE", (0, 0), (-1, -1), 7),
        ("GRID", (0, 0), (-1, -1), 0.5, line), ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6), ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(audit_table)
    story.append(Spacer(1, 0.25 * inch))

    if scan_summaries:
        story.append(Paragraph("What Was Found and Fixed", styles["Heading2"]))
        story.append(Spacer(1, 0.05 * inch))
        scan_table_data = [["Scan Type", "Newly Introduced", "Fixed", "Persisted"]]
        for s in compared:
            summary = s.get("summary") or {}
            scan_table_data.append([
                _one_line(s.get("scan_type", "")),
                str(summary.get("newly_introduced_count", "-")),
                str(summary.get("fixed_count", "-")),
                str(summary.get("persisted_count", "-")),
            ])
        for s in unavailable:
            scan_table_data.append([_one_line(s.get("scan_type", ""))[:30], "unavailable", "unavailable", "unavailable"])
        scan_table = Table(scan_table_data, colWidths=[2.0 * inch, 1.6 * inch, 1.6 * inch, 1.6 * inch])
        scan_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), navy), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("BACKGROUND", (0, 1), (-1, -1), mist), ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.5, line), ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 6), ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ]))
        story.append(scan_table)
        for s in compared:
            if s.get("scanned_target"):
                story.append(Paragraph(
                    _markup(f"{s.get('scan_type', '')}: scanned {s['scanned_target']} "
                            f"(baseline {s.get('baseline_scan_id', '')}, current {s.get('current_scan_id', '')})"),
                    normal,
                ))
        for s in unavailable:
            story.append(Paragraph(_markup(_unavailable_line(s)), normal))
        story.append(Spacer(1, 0.25 * inch))

    story.append(Paragraph("Chain of Custody", styles["Heading2"]))
    story.append(Spacer(1, 0.05 * inch))
    story.append(Paragraph(_CUSTODY_NOTE, normal))
    story.append(Spacer(1, 0.1 * inch))
    custody_table_data = [["Entry ID", "Entry Hash", "Previous Hash"]]
    for entry in shown:
        custody_table_data.append([
            str(entry.get("id", "")),
            (entry.get("entry_hash") or "unverifiable (legacy)")[:16],
            (entry.get("previous_hash") or "genesis")[:16],
        ])
    custody_table = Table(custody_table_data, colWidths=[1.0 * inch, 2.9 * inch, 2.9 * inch])
    custody_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), navy), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("BACKGROUND", (0, 1), (-1, -1), mist), ("FONTSIZE", (0, 0), (-1, -1), 7),
        ("FONTNAME", (1, 1), (2, -1), "Courier"),
        ("GRID", (0, 0), (-1, -1), 0.5, line), ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6), ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(custody_table)

    doc.build(story)
    return buffer.getvalue(), "application/pdf", "pdf"


_CUSTODY_NOTE = (
    "Entries listed above, with the first 16 characters of each SHA-256 chain hash. Entries marked "
    "legacy carry no hash and cannot be verified. These shortened values identify entries; "
    "recomputing the chain (siorf.utils.audit_chain.verify_chain()) needs the full audit log."
)


def _build_evidence_pack_markdown(
    target: str,
    audit_entries: List[Dict[str, Any]],
    chain_verification: Dict[str, Any],
    scan_summaries: List[Dict[str, Any]],
    scope_note: str = "",
) -> bytes:
    """Fallback when reportlab isn't installed - matches CodeAuditPDFExporter's fallback contract."""
    from datetime import datetime

    lines = [
        "# Compliance Evidence Pack",
        f"**Target:** {_md_cell(target)}",
        f"**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        "",
        f"**Audit chain status (whole audit log):** {_chain_status(chain_verification)[0]} "
        f"({chain_verification.get('entries_verified', 0)} entries verified, "
        f"{chain_verification.get('legacy_unverified_count', 0)} legacy/unverifiable)",
        "",
        "## Platform Audit Trail",
        "",
        _md_cell(scope_note),
        "",
        "| Timestamp | Actor | Action | Detail |",
        "|---|---|---|---|",
    ]
    for entry in audit_entries[:200]:
        ts = entry.get("created_at")
        ts_str = datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S") if ts else ""
        lines.append(
            f"| {ts_str} | {_md_cell(entry.get('actor', ''))} | {_md_cell(entry.get('action', ''))} | "
            f"{_md_cell(str(entry.get('detail') or {})[:100])} |"
        )

    if scan_summaries:
        lines += ["", "## What Was Found and Fixed", "", "| Scan Type | Newly Introduced | Fixed | Persisted |", "|---|---|---|---|"]
        for s in scan_summaries:
            summary = s.get("summary") or {}
            if s.get("unavailable_reason"):
                lines.append(f"| {_md_cell(s.get('scan_type', ''))} | unavailable | unavailable | unavailable |")
                continue
            lines.append(
                f"| {_md_cell(s.get('scan_type', ''))} | {summary.get('newly_introduced_count', '-')} | "
                f"{summary.get('fixed_count', '-')} | {summary.get('persisted_count', '-')} |"
            )
        for s in scan_summaries:
            if s.get("unavailable_reason"):
                lines += ["", _md_cell(_unavailable_line(s))]
            elif s.get("scanned_target"):
                lines += ["", _md_cell(f"{s.get('scan_type', '')}: scanned {s['scanned_target']}")]

    lines += ["", "## Chain of Custody", "", _CUSTODY_NOTE, "", "| Entry ID | Entry Hash | Previous Hash |", "|---|---|---|"]
    for entry in audit_entries[:200]:
        lines.append(
            f"| {entry.get('id', '')} | {(entry.get('entry_hash') or 'unverifiable (legacy)')[:16]} | "
            f"{(entry.get('previous_hash') or 'genesis')[:16]} |"
        )

    return "\n".join(lines).encode("utf-8")
