"""
Client-facing PDF and Excel reports for code audit and repo review results.

Both formats keep proven findings (confidence "confirmed") apart from items
that still need a reviewer, say how much of each list they show, and treat all
scanned content as untrusted: it is escaped in the PDF and never becomes a
formula in the workbook.
"""

from __future__ import annotations

import io
import json
import re
import textwrap
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Dict, List, Sequence, Tuple
from xml.sax.saxutils import escape

from openpyxl import Workbook
from openpyxl.chart import BarChart, Reference
from openpyxl.cell.cell import ILLEGAL_CHARACTERS_RE
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.datavalidation import DataValidation

from siorf.code_audit.deep_review import ci_gate, to_sarif
from siorf.code_audit.report_i18n import guidance_ja, language, report_language, tr

BRAND = "Anaveshak"
BRAND_LINE = "Security Intelligence Platform"
CLASSIFICATION = "CONFIDENTIAL"
SEVERITIES = ("critical", "high", "medium", "low", "info")
_PRIORITY = {"critical": "P1", "high": "P2", "medium": "P3", "low": "P4", "info": "P4"}

NAVY, ACCENT, INK, MUTED, RULE, MIST = "0B1F3A", "0F766E", "1F2937", "64748B", "D7DEE8", "F4F6F9"
# severity -> (fill, font)
_SEV_STYLE = {
    "critical": ("8B1E1E", "FFFFFF"), "high": ("C2410C", "FFFFFF"), "medium": ("F2B705", "1F2937"),
    "low": ("2563A8", "FFFFFF"), "info": ("94A3B8", "1F2937"),
}
_VERDICT_COLOR = {
    "Not production ready": "8B1E1E", "Needs remediation": "B45309",
    "No proven issues - review pending": "334155", "No blocking issues found": "0F766E",
    "Production ready": "0F766E",
}

CONFIDENCE_DEFINITIONS = (
    ("Proven", "The scanner holds direct evidence, such as a fully traced source-to-sink path, a recognised "
               "credential format or a fact decidable from the code. Static analysis can still be wrong: "
               "confirm before acting on a high-impact item."),
    ("Needs review", "A signal worth a reviewer's decision. It is not proven, does not by itself block a "
                     "release and may be a false positive."),
)
SEVERITY_DEFINITIONS = (
    ("Critical", "Full system or data compromise is plausible."),
    ("High", "Sensitive data or functionality is exposed."),
    ("Medium", "The security or reliability posture is weakened."),
    ("Low", "Hardening or hygiene item."),
    ("Info", "Observation with no direct risk claimed."),
)
LIMITATIONS = (
    "This is a static review of the uploaded snapshot. The code was not executed.",
    "No result here shows that the code is free of defects; classes of weakness exist that static "
    "analysis does not detect.",
    "Runtime configuration, infrastructure and third-party services outside the snapshot were not assessed.",
    "This report is not a penetration test or a compliance certification.",
)


# ───────────────────────────── shared data model ─────────────────────────────

def _clean(value: Any, limit: int = 32000) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        value = json.dumps(value, default=str)
    return ILLEGAL_CHARACTERS_RE.sub("", str(value))[:limit]


def _comments(results: Dict[str, Any]) -> List[Dict[str, Any]]:
    items = results.get("pr_comments")
    if items is None:
        items = [f for f in (results.get("findings") or []) if f.get("confidence_tier") != "suppressed"]
    out = []
    for item in items:
        if not isinstance(item, dict):
            continue
        row = dict(item)
        severity = str(row.get("severity") or "info").lower()
        row["severity"] = severity if severity in SEVERITIES else "info"
        row["proven"] = str(row.get("confidence") or row.get("confidence_tier") or "").lower() == "confirmed"
        row["issue"] = row.get("issue") or row.get("description") or row.get("rule_id") or "Finding"
        row["fix_suggestion"] = row.get("fix_suggestion") or row.get("fix") or ""
        out.append(row)
    out.sort(key=lambda r: (not r["proven"], SEVERITIES.index(r["severity"]), str(r.get("file")),
                            int(r["line"]) if str(r.get("line") or "").isdigit() else 0))
    for number, row in enumerate(out, start=1):
        row["evidence_id"] = row.get("evidence_id") or f"E-{number:04d}"
    return out


def _model(results: Dict[str, Any], title: str) -> Dict[str, Any]:
    comments = _comments(results)
    proven = [c for c in comments if c["proven"]]
    review = [c for c in comments if not c["proven"]]
    # tier_counts covers every finding; pr_comments may be a capped list.
    tiers = results.get("tier_counts") or {}
    def total(tier: str, shown: list) -> int:
        counted = tiers.get(tier)
        return max(len(shown), sum(counted.values()) if isinstance(counted, dict) else 0)
    now = datetime.now(timezone.utc)
    verdict = str(results.get("final_verdict") or "Verdict not recorded")
    statement = str(results.get("buyer_ready_statement") or results.get("summary") or "")
    proven_total, review_total = total("confirmed", proven), total("needs_review", review)
    if language() == "ja":
        # The stored statement is English: say the same from the counts.
        statement = tr("{proven} proven finding(s), of which {severe} critical or high. {review} item(s) need a "
                       "reviewer decision. This static review does not show that the code is free of defects.",
                       proven=proven_total, review=review_total,
                       severe=sum(1 for c in proven if c["severity"] in ("critical", "high")))
        for row in comments:
            name, impact, fix, check = guidance_ja(row)
            row.update(original=row["issue"], issue=f"{name}: {row['issue']}", impact=impact,
                       fix_suggestion=fix, test_suggestion=check,
                       confidence_reason=tr("Direct evidence held by the scanner.") if row["proven"]
                       else tr("Needs review"))
    return {
        "title": tr(title),
        "subject": str(results.get("filename") or results.get("repo") or tr("Uploaded source snapshot")),
        "reference": str(results.get("resolved_ref") or ""),
        "generated": now.strftime("%Y年%m月%d日 %H:%M UTC" if language() == "ja" else "%d %B %Y, %H:%M UTC"),
        "report_id": f"ANV-CA-{now.strftime('%Y%m%d-%H%M%S')}",
        "verdict": tr(verdict),
        "verdict_color": _VERDICT_COLOR.get(verdict, "334155"),
        "statement": statement,
        "proven": proven, "review": review,
        "proven_total": proven_total, "review_total": review_total,
        "proven_by_sev": Counter(c["severity"] for c in proven),
        "review_by_sev": Counter(c["severity"] for c in review),
        "dependencies": (results.get("dependency_risk") or {}).get("findings") or [],
        "gaps": (results.get("workflow_graph") or {}).get("broken_edges") or [],
        "build": results.get("build_test_evidence") or {},
        "gate": ci_gate(results),
        "scope": _scope(results),
    }


def _scope(results: Dict[str, Any]) -> List[Tuple[str, str]]:
    ingestion = results.get("repo_ingestion") or {}
    rows: List[Tuple[str, str]] = []
    for label, value in (
        ("Files analysed", results.get("files_scanned") or ingestion.get("files_seen")),
        ("Files skipped", results.get("files_skipped")),
        ("Reviewer mode", results.get("reviewer_mode")),
    ):
        if value is not None:
            rows.append((label, str(len(value) if isinstance(value, list) else value)))
    languages = results.get("language_breakdown") or ingestion.get("language_extensions") or {}
    if languages:
        top = sorted(languages.items(), key=lambda kv: -kv[1])[:12]
        rows.append(("Languages", ", ".join(f"{name} ({count})" for name, count in top)))
    if results.get("truncated"):
        rows.append(("Completeness", "The finding list was truncated at the engine limit."))
    return rows


def _location(item: Dict[str, Any]) -> str:
    line = item.get("line")
    return f"{item.get('file') or 'repository'}" + (f":{line}" if line else "")


def _shown_note(shown: int, total: int) -> str:
    return "" if shown >= total else tr("Showing {shown} of {total}. The full list is available in the platform "
                                        "and in the SARIF export.", shown=shown, total=total)


# ───────────────────────────── PDF ─────────────────────────────

PDF_PROVEN_LIMIT = 100
PDF_REVIEW_LIMIT = 200


def _runs(text: str) -> List[Tuple[bool, str]]:
    """Split text into (needs the Japanese font, part). A character neither font can draw becomes "?"."""
    runs: List[Tuple[bool, str]] = []
    for char in text:
        japanese = False
        try:
            char.encode("cp1252")
        except UnicodeEncodeError:
            try:
                char.encode("cp932")
                japanese = True
            except UnicodeEncodeError:
                char = "?"
        if runs and runs[-1][0] == japanese:
            runs[-1] = (japanese, runs[-1][1] + char)
        else:
            runs.append((japanese, char))
    return runs


def _latin(text: Any, limit: int = 1500, *, mixed: bool = False) -> str:
    """Escaped paragraph markup the built-in PDF fonts can draw. ``mixed`` marks the
    Japanese parts even in a Japanese report, for text set in a Latin font."""
    runs = _runs(_clean(text, limit))
    if language() == "ja" and not mixed:
        return escape("".join(part for _, part in runs))
    return "".join(f'<font name="{_JA_FONT}">{escape(part)}</font>' if japanese else escape(part)
                   for japanese, part in runs)


def build_professional_pdf(results: Dict[str, Any], *, title: str = "Unified Repo Review",
                           lang: str = "en") -> Tuple[bytes, str, str]:
    with report_language(lang):
        return _pdf(results, title)


def _pdf(results: Dict[str, Any], title: str) -> Tuple[bytes, str, str]:
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import ParagraphStyle
        from reportlab.lib.units import mm
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.cidfonts import UnicodeCIDFont
        from reportlab.pdfgen import canvas as pdfcanvas
        from reportlab.platypus import (BaseDocTemplate, CondPageBreak, Frame, KeepTogether, LongTable,
                                        NextPageTemplate, PageBreak, PageTemplate, Paragraph, Spacer, Table,
                                        TableStyle)
        from reportlab.platypus.tableofcontents import TableOfContents
    except ImportError:
        return build_markdown(results, title=title), "text/markdown", "md"

    pdfmetrics.registerFont(UnicodeCIDFont(_JA_FONT))
    pdfmetrics.registerFontFamily(_JA_FONT, normal=_JA_FONT, bold=_JA_FONT, italic=_JA_FONT, boldItalic=_JA_FONT)
    japanese = language() == "ja"
    regular, bold = (_JA_FONT,) * 2 if japanese else ("Helvetica", "Helvetica-Bold")
    model = _model(results, title)
    hexc = lambda value: colors.HexColor("#" + value)  # noqa: E731
    page_w, page_h = A4
    margin = 18 * mm
    width = page_w - 2 * margin

    def style(name: str, **kw):
        base = {"fontName": regular, "fontSize": 9, "leading": 13, "textColor": hexc(INK)}
        base.update(kw)
        if japanese:  # one weight only, and lines may break between any two characters
            base.update(fontName=_JA_FONT, wordWrap="CJK")
        return ParagraphStyle(name, **base)

    body = style("body")
    small = style("small", fontSize=7.6, leading=10)
    muted = style("muted", fontSize=7.6, leading=10, textColor=hexc(MUTED))
    head = style("th", fontName=bold, fontSize=7.6, leading=10, textColor=colors.white)
    code = style("code", fontSize=7.2, leading=9.2)
    code.fontName, code.wordWrap = "Courier", None  # both languages: keep the spacing of the source
    h1 = style("H1", fontName=bold, fontSize=15, leading=19, textColor=hexc(NAVY), spaceAfter=3 * mm)
    h2 = style("H2", fontName=bold, fontSize=10.5, leading=14, textColor=hexc(NAVY),
               spaceBefore=3 * mm, spaceAfter=2 * mm)

    def P(text: Any, st=body, limit: int = 1500):
        return Paragraph(_latin(tr(text) if isinstance(text, str) else text, limit), st)

    def H(text: str, st):
        return Paragraph(_latin(tr(text)), st)

    def badge(severity: str):
        font = _SEV_STYLE[severity][1]
        label = tr(severity.title()) if japanese else severity.upper()
        return Paragraph(f'<font color="#{font}"><b>{label}</b></font>',
                         style("badge", fontSize=7.4, leading=9, alignment=1))

    def grid(rows: Sequence[Sequence[Any]], widths: Sequence[float], severity_col: int | None = None,
             severities: Sequence[str] = ()):
        table = LongTable([[P(c, head) for c in rows[0]],
                           *[[c if hasattr(c, "wrap") else P(c, small, 600) for c in row] for row in rows[1:]]],
                          colWidths=[w * width for w in widths], repeatRows=1)
        commands = [
            ("BACKGROUND", (0, 0), (-1, 0), hexc(NAVY)),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, hexc(MIST)]),
            ("LINEBELOW", (0, 0), (-1, -1), 0.4, hexc(RULE)),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 5), ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]
        if severity_col is not None:
            commands += [("BACKGROUND", (severity_col, i), (severity_col, i), hexc(_SEV_STYLE[sev][0]))
                         for i, sev in enumerate(severities, start=1)]
        table.setStyle(TableStyle(commands))
        return table

    class Doc(BaseDocTemplate):
        def afterFlowable(self, flowable):
            if isinstance(flowable, Paragraph) and flowable.style.name == "H1":
                self.notify("TOCEntry", (0, flowable.getPlainText(), self.page))

    class NumberedCanvas(pdfcanvas.Canvas):
        """Draws "Page X of Y" once the page count is known."""

        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self._pages: list = []

        def showPage(self):
            self._pages.append(dict(self.__dict__))
            self._startPage()

        def save(self):
            for state in self._pages:
                self.__dict__.update(state)
                if self._pageNumber > 1:
                    self.setFont(regular, 7.5)
                    self.setFillColor(hexc(MUTED))
                    self.drawRightString(page_w - margin, 11 * mm, tr("Page {page} of {pages}", page=self._pageNumber, pages=len(self._pages)))
                super().showPage()
            super().save()

    def cover(c, _doc):
        c.saveState()
        c.setFillColor(hexc(NAVY))
        c.rect(0, page_h - 105 * mm, page_w, 105 * mm, stroke=0, fill=1)
        c.setFillColor(hexc(ACCENT))
        c.rect(0, page_h - 108 * mm, page_w, 3 * mm, stroke=0, fill=1)
        c.setFillColor(colors.white)
        c.setFont(bold, 16)
        c.drawString(margin, page_h - 28 * mm, BRAND)
        c.setFont(regular, 9)
        c.drawString(margin, page_h - 34 * mm, tr(BRAND_LINE))
        c.drawRightString(page_w - margin, page_h - 28 * mm, tr(CLASSIFICATION))
        c.setFont(bold, 26)
        for index, text in enumerate(textwrap.wrap(_clean(model["title"], 90), 18 if japanese else 34)[:2]):
            c.drawString(margin, page_h - (62 + 12 * index) * mm, text)
        c.setFillColor(hexc(MUTED))
        c.setFont(regular, 7.5)
        c.drawString(margin, 14 * mm, tr("Distribution is limited to the intended recipient. "
                                         "Findings describe the reviewed snapshot only."))
        c.restoreState()

    def page(c, _doc):
        c.saveState()
        c.setStrokeColor(hexc(RULE))
        c.line(margin, page_h - 14 * mm, page_w - margin, page_h - 14 * mm)
        c.line(margin, 15 * mm, page_w - margin, 15 * mm)
        c.setFont(bold, 7.5)
        c.setFillColor(hexc(NAVY))
        c.drawString(margin, page_h - 11.5 * mm, f"{BRAND}  |  {_clean(model['title'], 70)}")
        c.setFont(regular, 7.5)
        c.setFillColor(hexc(MUTED))
        c.drawRightString(page_w - margin, page_h - 11.5 * mm, tr(CLASSIFICATION))
        c.drawString(margin, 11 * mm, model["report_id"])
        c.restoreState()

    buffer = io.BytesIO()
    doc = Doc(buffer, pagesize=A4, title=model["title"], author=BRAND, subject=_clean(model["subject"], 200))
    doc.addPageTemplates([
        PageTemplate("cover", [Frame(margin, 22 * mm, width, page_h - 138 * mm, id="cover",
                                     leftPadding=0, rightPadding=0)], onPage=cover),
        PageTemplate("page", [Frame(margin, 19 * mm, width, page_h - 37 * mm, id="body",
                                    leftPadding=0, rightPadding=0)], onPage=page),
    ])

    def banner(height_pad: int = 9):
        table = Table([[Paragraph(f'<font color="#FFFFFF"><b>{_latin(model["verdict"])}</b></font>',
                                  style("verdict", fontSize=14, leading=18))]], colWidths=[width])
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), hexc(model["verdict_color"])),
            ("LEFTPADDING", (0, 0), (-1, -1), 12), ("TOPPADDING", (0, 0), (-1, -1), height_pad),
            ("BOTTOMPADDING", (0, 0), (-1, -1), height_pad),
        ]))
        return table

    def facts(rows):
        table = Table([[P(k, style("k", fontName=bold, fontSize=8.4)), P(v, body, 600)] for k, v in rows],
                      colWidths=[0.27 * width, 0.73 * width])
        table.setStyle(TableStyle([("LINEBELOW", (0, 0), (-1, -1), 0.4, hexc(RULE)),
                                   ("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 0),
                                   ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]))
        return table

    cover_rows = [("Subject", model["subject"]), ("Report ID", model["report_id"]), ("Generated", model["generated"])]
    if model["reference"]:
        cover_rows.insert(1, ("Revision", model["reference"]))
    story: list = [banner(), Spacer(1, 8 * mm), facts(cover_rows), NextPageTemplate("page"), PageBreak()]

    toc = TableOfContents()
    toc.levelStyles = [style("toc", fontSize=10, leading=19)]
    story += [H("Contents", style("contents", fontName=bold, fontSize=15, leading=22,
                                          textColor=hexc(NAVY))), toc, PageBreak()]

    # 1 Executive summary
    story += [H("1. Executive summary", h1), banner(7), Spacer(1, 3 * mm), P(model["statement"]),
              Spacer(1, 4 * mm)]
    tiles = [("PROVEN FINDINGS", model["proven_total"]),
             ("PROVEN CRITICAL + HIGH", model["proven_by_sev"]["critical"] + model["proven_by_sev"]["high"]),
             ("NEEDS REVIEW", model["review_total"]), ("CI GATE", tr(str(model["gate"]["verdict"]).upper()))]
    tile_table = Table(
        [[Paragraph(f"<b>{value}</b>", style("num", fontSize=19, leading=23, textColor=hexc(NAVY), alignment=1))
          for _, value in tiles],
         [P(label, style("lab", fontSize=6.8, leading=9, textColor=hexc(MUTED), alignment=1)) for label, _ in tiles]],
        colWidths=[width / 4] * 4)
    tile_table.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), hexc(MIST)),
                                    ("LINEAFTER", (0, 0), (-2, -1), 3, colors.white),
                                    ("TOPPADDING", (0, 0), (-1, 0), 8), ("BOTTOMPADDING", (0, 1), (-1, 1), 8)]))
    story += [tile_table, H("Findings by severity", h2)]
    story.append(grid(
        [["Severity", "Proven (listed)", "Needs review (listed)"],
         *[[badge(s), model["proven_by_sev"][s], model["review_by_sev"][s]] for s in SEVERITIES]],
        [0.3, 0.35, 0.35], severity_col=0, severities=SEVERITIES))
    note = " ".join(filter(None, (_shown_note(len(model["proven"]), model["proven_total"]),
                                  _shown_note(len(model["review"]), model["review_total"]))))
    if note:
        story.append(P(note, muted))
    story.append(H("Priority actions", h2))
    priority = model["proven"][:5]
    if priority:
        story.append(grid(
            [["ID", "Severity", "Location", "Action"],
             *[[c["evidence_id"], badge(c["severity"]), _location(c), c["fix_suggestion"] or c["issue"]]
               for c in priority]],
            [0.09, 0.12, 0.31, 0.48], severity_col=1, severities=[c["severity"] for c in priority]))
    else:
        story.append(P("No finding was proven, so no action is mandated by this review. Work through the review "
                       "items before treating the code as clear."))

    # 2 Scope
    story += [CondPageBreak(80 * mm), Spacer(1, 4 * mm), H("2. Scope and methodology", h1),
              facts([("Subject", model["subject"]), *model["scope"]]), H("Confidence levels", h2),
              grid([["Level", "Meaning"], *CONFIDENCE_DEFINITIONS], [0.2, 0.8]),
              H("Severity levels", h2), grid([["Severity", "Meaning"], *SEVERITY_DEFINITIONS], [0.2, 0.8]),
              H("Limitations", h2), *[Paragraph(_latin(tr(t)), body, bulletText="•") for t in LIMITATIONS],
              *([P("Scanner messages, file names and code are shown in their original language.", muted)]
                if japanese else [])]

    # 3 Proven findings
    story += [CondPageBreak(90 * mm), Spacer(1, 4 * mm), H("3. Proven findings", h1)]
    if not model["proven"]:
        story.append(P("No proven findings. This does not show that the code is free of defects."))
    for item in model["proven"][:PDF_PROVEN_LIMIT]:
        title_bar = Table([[badge(item["severity"]),
                            P(f"{item['evidence_id']}   {item['issue']}",
                              style("ft", fontName=bold, fontSize=9, leading=12), 240)]],
                          colWidths=[0.13 * width, 0.87 * width])
        title_bar.setStyle(TableStyle([("BACKGROUND", (0, 0), (0, 0), hexc(_SEV_STYLE[item["severity"]][0])),
                                       ("BACKGROUND", (1, 0), (1, 0), hexc(MIST)),
                                       ("VALIGN", (0, 0), (-1, -1), "MIDDLE")]))
        meta = [("Location", _location(item))]
        meta += [(label, item[key]) for label, key in (
            ("Weakness", "cwe"), ("Rule", "rule_id"), ("Engine", "engine"),
            ("Evidence basis", "confidence_reason"), ("Impact", "impact"),
            ("Remediation", "fix_suggestion"), ("Verification", "test_suggestion")) if item.get(key)]
        if len(_clean(item["issue"])) > 240:  # longer than the title bar shows
            meta.insert(1, ("Description", item["issue"]))
        block = [title_bar, facts(meta)]
        snippet = _clean(item.get("snippet"), 900)
        if snippet.strip():
            lines = [part for line in snippet.splitlines()[:10] for part in (textwrap.wrap(
                line, 105, replace_whitespace=False, drop_whitespace=False) or [""])][:14]
            box = Table([[Paragraph("<br/>".join(_latin(l, mixed=True).replace(" ", "&nbsp;").replace('<font&nbsp;name=', "<font name=") for l in lines), code)]],
                        colWidths=[width])
            box.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), hexc(MIST)),
                                     ("BOX", (0, 0), (-1, -1), 0.4, hexc(RULE))]))
            block += [P("Evidence", muted), box]
        steps = [s for s in (item.get("dataflow_steps") or []) if isinstance(s, dict)][:10]
        if steps:
            block += [P("Data flow", muted), grid(
                [["Step", "Location", "Detail"],
                 *[[n, f"{s.get('file') or item.get('file')}:{s.get('line') or ''}",
                    s.get("message") or s.get("content") or s.get("role") or ""] for n, s in enumerate(steps, 1)]],
                [0.08, 0.36, 0.56])]
        story += [CondPageBreak(55 * mm), KeepTogether(block[:2]), *block[2:], Spacer(1, 5 * mm)]
    proven_note = _shown_note(min(len(model["proven"]), PDF_PROVEN_LIMIT), model["proven_total"])
    if proven_note:
        story.append(P(proven_note, muted))

    # 4 Review items
    story += [PageBreak(), H("4. Items needing review", h1),
              P("Not proven. Each item needs a reviewer decision and may be a false positive.", muted),
              Spacer(1, 2 * mm)]
    review = model["review"][:PDF_REVIEW_LIMIT]
    if review:
        story.append(grid(
            [["ID", "Severity", "Location", "Observation"],
             *[[c["evidence_id"], badge(c["severity"]), _location(c), c["issue"]] for c in review]],
            [0.09, 0.12, 0.31, 0.48], severity_col=1, severities=[c["severity"] for c in review]))
        review_note = _shown_note(len(review), model["review_total"])
        if review_note:
            story.append(P(review_note, muted))
    else:
        story.append(P("No review items."))

    # 5 Dependencies, workflow, build
    story += [CondPageBreak(60 * mm), Spacer(1, 4 * mm), H("5. Supply chain, workflow and build evidence", h1)]
    deps = model["dependencies"][:60]
    story.append(H("Dependency observations", h2))
    story.append(grid([["Severity", "Source", "Observation"],
                       *[[tr(str(d.get("severity") or "info").title()), _location(d),
                          d.get("description") or d.get("rule_id")] for d in deps]], [0.12, 0.33, 0.55])
                 if deps else P("None recorded."))
    if len(model["dependencies"]) > len(deps):
        story.append(P(_shown_note(len(deps), len(model["dependencies"])), muted))
    gaps = model["gaps"][:60]
    story.append(H("Workflow gaps to verify", h2))
    story.append(grid([["Location", "Observation"], *[[_location(g), g.get("issue")] for g in gaps]], [0.35, 0.65])
                 if gaps else P("None recorded."))
    warnings = model["build"].get("warnings") or []
    story.append(H("Build and test warnings", h2))
    story += [Paragraph(_latin(w, 300), body, bulletText="•") for w in warnings[:40]] or [P("None recorded.")]
    gate = model["gate"]
    story += [H("Release gate", h2), facts([
        ("Result", tr(str(gate["verdict"]).upper())),
        ("Threshold", tr("proven findings at {level} or above", level=tr(str(gate["fail_on"]).title()))),
        ("Blocking findings", gate["blocking_count"]), ("Review items at threshold", gate["needs_review_count"])])]

    doc.multiBuild(story, canvasmaker=NumberedCanvas)
    return buffer.getvalue(), "application/pdf", "pdf"


# ───────────────────────────── Excel ─────────────────────────────

_THIN = Side(style="thin", color=RULE)
_BORDER = Border(left=_THIN, right=_THIN, top=_THIN, bottom=_THIN)
_STATUSES = ("Open", "In progress", "Fixed - pending verification", "Verified", "Risk accepted", "False positive")
_JA_FONT = "HeiseiKakuGo-W5"  # built into reportlab; no font file needed


def _fill(color: str) -> PatternFill:
    return PatternFill("solid", fgColor=color)


def _xlsx_font() -> str:
    return "Meiryo" if language() == "ja" else "Calibri"


def _put(ws, row: int, column: int, value: Any, **font):
    """Write one cell. Text from scanned code is stored as text, never as a formula."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        cell = ws.cell(row=row, column=column, value=value)
    else:
        text = _clean(value)
        cell = ws.cell(row=row, column=column, value=tr(text) if text else text)
        cell.data_type = "s"
    cell.font = Font(name=_xlsx_font(), size=font.pop("size", 10), color=font.pop("color", INK), **font)
    return cell


def _banner(ws, text: str, subtitle: str, columns: int) -> None:
    for row, value, size, height in ((1, text, 16, 30), (2, subtitle, 9, 18)):
        for column in range(1, columns + 1):
            ws.cell(row=row, column=column).fill = _fill(NAVY)
        _put(ws, row, 1, value, size=size, color="FFFFFF", bold=row == 1).alignment = Alignment(vertical="center")
        ws.row_dimensions[row].height = height
    ws.sheet_view.showGridLines = False


def _page_setup(ws, landscape: bool = True) -> None:
    ws.page_setup.orientation = "landscape" if landscape else "portrait"
    ws.page_setup.paperSize = ws.PAPERSIZE_A4
    ws.page_setup.fitToWidth = 1
    ws.page_setup.fitToHeight = 0
    ws.sheet_properties.pageSetUpPr.fitToPage = True
    ws.oddFooter.left.text = f"{BRAND} - {tr(CLASSIFICATION)}"
    ws.oddFooter.right.text = tr("Page {page} of {pages}", page="&P", pages="&N")


def _table_sheet(wb: Workbook, name: str, subtitle: str, columns: Sequence[Tuple[str, int]],
                 rows: Sequence[Sequence[Any]], *, severity_col: int | None = None, empty: str = "None recorded."):
    ws = wb.create_sheet(tr(name))
    _banner(ws, name, subtitle, len(columns))
    for index, (header, width) in enumerate(columns, start=1):
        cell = _put(ws, 4, index, header, bold=True, color="FFFFFF")
        cell.fill = _fill(ACCENT)
        cell.border = _BORDER
        cell.alignment = Alignment(vertical="center", wrap_text=True)
        ws.column_dimensions[get_column_letter(index)].width = width
    for offset, row in enumerate(rows):
        for index, value in enumerate(row, start=1):
            cell = _put(ws, 5 + offset, index, value)
            cell.border = _BORDER
            cell.alignment = Alignment(vertical="top", wrap_text=True)
            if offset % 2:
                cell.fill = _fill(MIST)
            if index == severity_col and str(value).lower() in _SEV_STYLE:
                background, color = _SEV_STYLE[str(value).lower()]
                cell.fill, cell.font = _fill(background), Font(name=_xlsx_font(), size=10, bold=True, color=color)
    if not rows:
        _put(ws, 5, 1, empty, italic=True, color=MUTED)
    ws.freeze_panes = "B5"
    ws.auto_filter.ref = f"A4:{get_column_letter(len(columns))}{max(4, 4 + len(rows))}"
    ws.print_title_rows = "4:4"
    _page_setup(ws)
    return ws


def build_professional_xlsx(results: Dict[str, Any], *, title: str = "Unified Repo Review",
                            lang: str = "en") -> Tuple[bytes, str, str]:
    with report_language(lang):
        return _xlsx(results, title)


def _xlsx(results: Dict[str, Any], title: str) -> Tuple[bytes, str, str]:
    model = _model(results, title)
    wb = Workbook()

    # Summary
    ws = wb.active
    ws.title = tr("Summary")
    _banner(ws, f"{BRAND} | {model['title']}",
            f"{tr(CLASSIFICATION)}  -  {model['report_id']}  -  {model['generated']}", 6)
    for column, width in zip("ABCDEF", (26, 16, 18, 16, 16, 28)):
        ws.column_dimensions[column].width = width
    ws.merge_cells("A4:F4")
    cell = _put(ws, 4, 1, model["verdict"], size=15, bold=True, color="FFFFFF")
    cell.fill = _fill(model["verdict_color"])
    cell.alignment = Alignment(vertical="center", indent=1)
    ws.row_dimensions[4].height = 30
    ws.merge_cells("A5:F5")
    _put(ws, 5, 1, model["statement"]).alignment = Alignment(wrap_text=True, vertical="top")
    ws.row_dimensions[5].height = 48
    row = 7
    for label, value in [("Subject", model["subject"]), ("Revision", model["reference"] or "Not recorded"),
                         *model["scope"], ("Proven findings", model["proven_total"]),
                         ("Needs review", model["review_total"]),
                         ("CI GATE", str(model["gate"]["verdict"]).upper())]:
        _put(ws, row, 1, label, bold=True).border = _BORDER
        ws.merge_cells(start_row=row, start_column=2, end_row=row, end_column=6)
        value_cell = _put(ws, row, 2, value)
        value_cell.alignment = Alignment(horizontal="left", vertical="top", wrap_text=True)
        row += 1
    row += 1
    table_top = row
    for index, header in enumerate(("Severity", "Proven", "Needs review", "Total"), start=1):
        header_cell = _put(ws, row, index, header, bold=True, color="FFFFFF")
        header_cell.fill, header_cell.border = _fill(ACCENT), _BORDER
    last_proven = max(5, 4 + len(model["proven"]))
    last_review = max(5, 4 + len(model["review"]))
    for severity in SEVERITIES:
        row += 1
        label = _put(ws, row, 1, severity.title(), bold=True, color=_SEV_STYLE[severity][1])
        label.fill = _fill(_SEV_STYLE[severity][0])
        # Live counts over the listed findings, so filtering or editing the sheets stays consistent.
        ws.cell(row=row, column=2, value=f"=COUNTIF('{tr('Proven Findings')}'!$B$5:$B${last_proven},A{row})")
        ws.cell(row=row, column=3, value=f"=COUNTIF('{tr('Review Items')}'!$B$5:$B${last_review},A{row})")
        ws.cell(row=row, column=4, value=f"=B{row}+C{row}")
        for column in range(1, 5):
            ws.cell(row=row, column=column).border = _BORDER
    chart = BarChart()
    chart.title = tr("Listed findings by severity")
    chart.add_data(Reference(ws, min_col=2, max_col=3, min_row=table_top, max_row=row), titles_from_data=True)
    chart.set_categories(Reference(ws, min_col=1, min_row=table_top + 1, max_row=row))
    chart.height, chart.width = 7, 18
    chart.x_axis.delete = chart.y_axis.delete = False
    ws.add_chart(chart, f"A{row + 2}")
    notes = " ".join(filter(None, (_shown_note(len(model["proven"]), model["proven_total"]),
                                   _shown_note(len(model["review"]), model["review_total"]))))
    if notes:
        ws.merge_cells(start_row=row + 17, start_column=1, end_row=row + 17, end_column=6)
        _put(ws, row + 17, 1, notes, italic=True, color=MUTED).alignment = Alignment(wrap_text=True)
        ws.row_dimensions[row + 17].height = 30
    _page_setup(ws, landscape=False)

    finding_columns = [("ID", 10), ("Severity", 11), ("CWE", 11), ("File", 42), ("Line", 7), ("Finding", 54),
                       ("Impact", 46), ("Remediation", 46), ("Verification", 36), ("Code evidence", 50),
                       ("Evidence basis", 34), ("Engine", 12), ("Rule", 30)]

    def finding_row(c):
        return [c["evidence_id"], c["severity"].title(), c.get("cwe"), c.get("file"), c.get("line"), c["issue"],
                c.get("impact"), c["fix_suggestion"], c.get("test_suggestion"), _clean(c.get("snippet"), 2000),
                c.get("confidence_reason"), c.get("engine"), c.get("rule_id")]

    _table_sheet(wb, "Proven Findings", CONFIDENCE_DEFINITIONS[0][1], finding_columns,
                 [finding_row(c) for c in model["proven"]], severity_col=2,
                 empty="No proven findings. This does not show that the code is free of defects.")
    _table_sheet(wb, "Review Items", CONFIDENCE_DEFINITIONS[1][1], finding_columns,
                 [finding_row(c) for c in model["review"]], severity_col=2)

    tracker = _table_sheet(
        wb, "Remediation Tracker", "Proven findings only. Priority follows severity; owner and dates are yours to set.",
        [("ID", 10), ("Priority", 10), ("Severity", 11), ("Location", 44), ("Action", 62), ("Status", 28),
         ("Owner", 20), ("Target date", 14), ("Notes", 36)],
        [[c["evidence_id"], _PRIORITY[c["severity"]], c["severity"].title(), _location(c),
          c["fix_suggestion"] or c["issue"], "Open", "", "", ""] for c in model["proven"]],
        severity_col=3, empty="No proven findings to track.")
    if model["proven"]:
        validation = DataValidation(type="list", formula1='"' + ",".join(tr(s) for s in _STATUSES) + '"', allow_blank=False)
        validation.showErrorMessage = True
        tracker.add_data_validation(validation)
        validation.add(f"F5:F{4 + len(model['proven'])}")
        for number in range(5, 5 + len(model["proven"])):
            tracker.cell(row=number, column=8).number_format = "yyyy-mm-dd"

    _table_sheet(wb, "Dependencies", "Dependency and supply-chain observations.",
                 [("Severity", 11), ("Confidence", 15), ("Source", 42), ("Observation", 70), ("Remediation", 55)],
                 [[str(d.get("severity") or "info").title(),
                   "Proven" if d.get("confidence_tier") == "confirmed" else "Needs review", _location(d),
                   d.get("description") or d.get("rule_id"), (d.get("evidence") or {}).get("fix_direction")]
                  for d in model["dependencies"]], severity_col=1)
    _table_sheet(wb, "Workflow Gaps", "Heuristic observations that need verification.",
                 [("Location", 48), ("Observation", 70), ("Evidence", 70)],
                 [[_location(g), g.get("issue"), g.get("evidence")] for g in model["gaps"]])
    build = model["build"]
    _table_sheet(wb, "Build and Test", "Manifests, tests and warnings seen in the snapshot.",
                 [("Type", 14), ("Evidence", 110)],
                 [[kind, value] for kind, key in (("Warning", "warnings"), ("Manifest", "manifests"),
                                                  ("Test file", "test_files_detected"))
                  for value in build.get(key) or []])
    gate = model["gate"]
    _table_sheet(wb, "Methodology", "How to read this report.", [("Item", 26), ("Detail", 110)],
                 [*[[f"{tr('Confidence')}: {tr(k)}", v] for k, v in CONFIDENCE_DEFINITIONS],
                  *[[f"{tr('Severity')}: {tr(k)}", v] for k, v in SEVERITY_DEFINITIONS],
                  *[["Limitation", text] for text in LIMITATIONS],
                  *([["Limitation", "Scanner messages, file names and code are shown in their original language."]]
                    if language() == "ja" else []),
                  ["CI GATE", tr("{verdict}: {blocking} proven finding(s) at {level} or above; {review} review "
                                 "item(s) at that level.", verdict=tr(str(gate["verdict"]).upper()),
                                 blocking=gate["blocking_count"], level=tr(str(gate["fail_on"]).title()),
                                 review=gate["needs_review_count"])]])
    wb.properties.title = model["title"]
    wb.properties.creator = BRAND
    buffer = io.BytesIO()
    wb.save(buffer)
    return buffer.getvalue(), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "xlsx"


# ───────────────────────────── other formats ─────────────────────────────

def build_professional_sarif(results: Dict[str, Any]) -> Tuple[bytes, str, str]:
    return json.dumps(to_sarif(results), indent=2).encode("utf-8"), "application/sarif+json", "sarif"


def build_markdown(results: Dict[str, Any], *, title: str) -> bytes:
    """Plain-text fallback when the PDF library is not installed."""
    model = _model(results, title)
    lines = [f"# {model['title']}", "", f"Generated: {model['generated']}", "", "## Verdict", model["verdict"], "",
             model["statement"], ""]
    for heading, items in (("Proven findings", model["proven"]), ("Items needing review", model["review"])):
        lines.append(f"## {heading} ({len(items)})")
        lines += [f"- `{_location(c)}` [{c['severity']}] {c['issue']} Fix: {c['fix_suggestion']}" for c in items[:80]]
        lines.append("")
    return "\n".join(lines).encode("utf-8")
